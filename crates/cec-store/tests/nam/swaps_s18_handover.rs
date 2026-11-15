// One genuine offline component. Native contexts are maintained staking-derived
// inputs; the separate live journey owns signed consensus and protected owners.
#[test]
#[ignore = "S18 genuine Swap Fund proof, original Reserve and four durable handover stores"]
fn s18_original_swap_reserve_crosses_real_power_handover() {
    use cec_core::handover::{Capacity, Completion, Manifest};
    use cec_nam::dpos::{Action, Artifacts as DposArtifacts, Witness};

    let directory = Directory::new();
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = identities
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let prover = swap::Prover::new(swap::Artifacts::shared(artifacts.clone()).unwrap()).unwrap();
    let mut f = super::financial_handover::fixture_with_shared(&public, artifacts);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-swaps-s18-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::SwapsS18Local::identity()
    ));
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    let engine_genesis = synthetic_genesis(&f);
    let initial = bind(&f, &engine_genesis);
    assert!(initial.descriptor().swaps_s18_local());
    assert!(!initial.descriptor().network_admission_allowed());
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                identity,
                initial.clone(),
                limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let advance = |entries: &[Vec<u8>]| super::financial_handover::advance(&writers, entries);

    // Independent liquid fee/principal notes and an operator-owned delegation
    // are real admitted monetary operations, rather than authority mutation.
    let start = initial.tree_size();
    let (boot, outputs) = bootstrap(&f, &initial);
    advance(&[certified(&writers, &boot)]);
    let dpos_artifacts = DposArtifacts::derive().unwrap();
    let ledger = writers[0].snapshot().unwrap();
    let state = ledger.staking().unwrap();
    let entitlement = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement.identity,
        field(77).field(),
        state.initial_metadata(entitlement.identity).unwrap(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let retained = adoption.output_claims()[0].clone();
    let raw = f
        .prover
        .fund_claim(
            ledger.descriptor().nam_context(),
            &dpos_artifacts,
            &adoption,
            vec![],
            &[],
            0,
        )
        .unwrap()
        .encode()
        .unwrap();
    advance(&[certified(&writers, &raw)]);
    let ledger = writers[0].snapshot().unwrap();
    let state = ledger.staking().unwrap();
    let request = retained
        .nullifier(state.binding(), DposArtifacts::profile(), field(77).field())
        .unwrap()
        .bytes();
    let metadata = state
        .requested_metadata(&retained.metadata, retained.metadata.units, request)
        .unwrap();
    let tree = cec_nam::proof::NoteTree::new(state.commitments()).unwrap();
    let commitment = retained
        .commitment(state.binding(), DposArtifacts::profile())
        .unwrap();
    let position = state
        .commitments()
        .iter()
        .position(|cm| *cm == commitment)
        .unwrap();
    let request_exit = Witness::continuation(
        state.binding(),
        state.checkpoint(),
        tree.root(),
        &[retained],
        vec![tree.membership(position as u32).unwrap()],
        field(77).field(),
        metadata,
        Action::RequestExit,
        None,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let request_exit = f
        .prover
        .fund_claim(
            ledger.descriptor().nam_context(),
            &dpos_artifacts,
            &request_exit,
            vec![],
            &[],
            0,
        )
        .unwrap()
        .encode()
        .unwrap();

    // Hold exactly one original Fund after real Reserve, before Publish. The
    // second proof is an offline conflicting candidate, never a second trade.
    let original_escrow = escrow(&ledger, NATIVE, 100, 91);
    let original = funding(&f, &ledger, &prover, &original_escrow, &outputs, start);
    let conflict = funding(
        &f,
        &ledger,
        &prover,
        &escrow(&ledger, NATIVE, 100, 92),
        &outputs,
        start,
    );
    let original_bytes = original.encode().unwrap();
    let conflict_bytes = conflict.encode().unwrap();
    assert!(original.body.nullifiers == conflict.body.nullifiers);
    assert_ne!(original.identity().unwrap(), conflict.identity().unwrap());
    ledger
        .verify_payment(&NativeCrypto::new(), &original_bytes)
        .unwrap();
    ledger
        .verify_payment(&NativeCrypto::new(), &conflict_bytes)
        .unwrap();
    let old = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let old_votes = writers
        .iter()
        .map(|writer| vote(writer.reserve(&original_bytes).unwrap()))
        .collect::<Vec<_>>();
    let reserve = certificate(&ledger, &old, Phase::Reserve, &old_votes);
    let reserve_bytes = reserve.encode().unwrap();
    for writer in &writers {
        writer
            .learn_reservation(&original_bytes, &reserve_bytes)
            .unwrap();
    }
    advance(&[certified(&writers, &request_exit)]);
    while writers[0].financial_handover_status().unwrap().ready {
        assert!(writers[0].snapshot().unwrap().height() < 7);
        advance(&[]);
    }
    let boundary = writers[0].snapshot().unwrap();
    let target = boundary.cec_roster_at(boundary.height() + 1).unwrap();
    assert_eq!(
        old.keys().collect::<Vec<_>>(),
        target.keys().collect::<Vec<_>>()
    );
    assert!((0..4).any(|slot| old.power(slot) != target.power(slot)));
    let transition = writers[0].handover_transition().unwrap();
    let capacity = Capacity::DposS06Local;
    let reports = writers
        .iter()
        .map(|writer| writer.seal_financial(&transition).unwrap())
        .collect::<Vec<_>>();
    assert!(Manifest::new_with_capacity(reports[..3].to_vec(), &old, &target, capacity).is_err());
    let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
    let acks = writers
        .iter()
        .map(|writer| writer.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    let incomplete = Completion {
        manifest: manifest.clone(),
        acks: acks[..3].to_vec(),
    };
    for writer in &writers {
        assert!(writer.release_financial(&incomplete).is_err());
        assert!(!writer.financial_handover_status().unwrap().ready);
        assert!(
            writer
                .continue_financial(Phase::Publish, &original_bytes, Some(&reserve_bytes))
                .is_err()
        );
    }
    // Native progress cannot substitute for the withheld fourth real ACK.
    advance(&[]);
    advance(&[]);
    let completion = Completion { manifest, acks };
    completion
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    for writer in &writers {
        writer.release_financial(&completion).unwrap();
        assert!(writer.financial_handover_status().unwrap().ready);
        let status = writer
            .financial_candidate_status(original.identity().unwrap())
            .unwrap();
        assert!(status.payment_known && status.fact_known && status.restriction_count > 0);
        assert!(
            writer
                .artifacts(
                    ArtifactKind::ReservationCertificate,
                    original.identity().unwrap(),
                    8
                )
                .unwrap()
                .contains(&reserve_bytes)
        );
        let before = writer.status().unwrap();
        assert!(matches!(
            writer.reserve(&conflict_bytes),
            Err(StoreError::Core(
                cec_core::Error::ReservationConflict | cec_core::Error::CertifiedConflict
            ))
        ));
        assert_eq!(writer.status().unwrap(), before);
        assert!(
            writer
                .continue_financial(Phase::Publish, &conflict_bytes, Some(&reserve_bytes))
                .is_err()
        );
    }
    let publish_votes = writers
        .iter()
        .map(|writer| {
            vote(
                writer
                    .continue_financial(Phase::Publish, &original_bytes, Some(&reserve_bytes))
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let publish = certificate(&boundary, &target, Phase::Publish, &publish_votes);
    // Mixed-authority receipt retains the exact original proof/candidate and
    // original Reserve. New authority signs only the continuation Publish.
    let receipt =
        Receipt::encode_selected(&original_bytes, &reserve, &publish, ReceiptProfile::Nam).unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &receipt).unwrap();
    let first_output = writers[0].snapshot().unwrap().tree_size();
    advance(&[entry]);
    assert_eq!(original.encode().unwrap(), original_bytes);
    assert_eq!(reserve.encode().unwrap(), reserve_bytes);
    for writer in &writers {
        let settled = writer.snapshot().unwrap();
        assert!(
            settled
                .applied()
                .contains_key(&original.identity().unwrap())
        );
        assert!(
            !settled
                .applied()
                .contains_key(&conflict.identity().unwrap())
        );
        for nullifier in &original.body.nullifiers {
            assert_eq!(
                settled.spends().get(&nullifier.bytes()),
                Some(&original.identity().unwrap())
            );
        }
        assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 7);
        assert_eq!(
            settled.commitments()[first_output as usize],
            original_escrow.commitment().unwrap().bytes()
        );
    }
    let settled_hash = writers[0].snapshot().unwrap().state_hash();
    drop(writers);
    // Reconstruct from each original private history: a public report is never
    // imported as a substitute for a signer's retained guard.
    for i in 0..4 {
        let reopened =
            DurableWriter::open_nam_with_limits(config(&directory.0, i), initial.clone(), limits())
                .unwrap();
        assert_eq!(reopened.snapshot().unwrap().state_hash(), settled_hash);
        assert_eq!(
            reopened
                .financial_handover_status()
                .unwrap()
                .completed_handovers,
            1
        );
    }
}
