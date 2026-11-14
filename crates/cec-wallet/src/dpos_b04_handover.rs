//! Private signed-prefix administration and genuine all-old handover. This
//! module never grants financial authority. Its writer arguments must already
//! carry the owning native host's independently verified exact current trust.
use super::*;
use cec_core::handover::{Capacity, Completion, Manifest};
use cec_nam::{
    dpos::admin::{ControlAction, ControlRequest},
    note::FieldBytes,
    operation::Kind,
};
use ed25519_dalek::Signer;

/// Pause only the moved-descendant exit claim's actual origin pool. The one
/// original validator is denied during recovery, leaving three active financial
/// validators and preserving the retained entry-source half's lawful rights.
/// This is a fresh-duty boundary: a partial original must be reconciled from
/// these retained requests instead of calling this function to create another.
pub(super) fn pause_origin_pools(prefix: &mut Prefix<'_>, exit: &economics::ExitStage) -> Value {
    assert_eq!(selected_cut(), 30);
    assert!(Instant::now() < prefix.deadline);
    let directory = root().join("native/pause-original-pools");
    assert!(
        !directory.exists(),
        "preserve and reconcile original admin duties"
    );
    mkdir(&directory);
    let ledger = prefix.current.ledger();
    let state = ledger.staking().unwrap();
    let pools = [exit.movement.entry.destination_pool];
    assert_ne!(exit.movement.entry.source_pool, pools[0]);
    let prover = cec_nam::proof::Prover::new(ledger.descriptor().nam_artifacts()).unwrap();
    let mut entries = Vec::new();
    let mut observations = Vec::new();
    for (position, pool) in pools.into_iter().enumerate() {
        let candidate_row = state.candidate(pool).unwrap();
        assert!(!candidate_row.paused && !candidate_row.retired);
        let operator_public = state.registration(pool).unwrap().operator;
        let mut operator = None;
        for index in 0..4 {
            let path = root().join(format!("native/producer-custody/operator-{index}"));
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            let seed = Zeroizing::new(fs::read(path).unwrap());
            let key = SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
            if key.verifying_key().to_bytes() == operator_public {
                assert!(operator.replace(key).is_none());
            }
        }
        let operator = operator.expect("retained exact original administrator");
        let request = ControlRequest {
            context: ledger.descriptor().retirement_context(state),
            nam_context: ledger.descriptor().nam_context().identity(),
            pool,
            request_id: fresh_seed(&directory, &format!("request-id-{position}")),
            sequence: candidate_row.sequence.checked_add(1).unwrap(),
            action: ControlAction::Pause,
        };
        let request_bytes = request.encode().unwrap();
        put(
            &directory.join(format!("control-{position}")),
            &request_bytes,
        );
        let mut candidate = prover
            .funded(
                ledger.descriptor().nam_context(),
                Kind::DposAdmin {
                    statement: request_bytes,
                },
                vec![],
                &[],
                0,
                FieldBytes::new(ledger.root()).unwrap(),
            )
            .unwrap();
        let message = candidate.authorization_message().unwrap();
        // Full unsigned proof-bearing bytes and exact signing message are
        // fsynced BEFORE the administrator's signature is generated.
        put(
            &directory.join(format!("unsigned-body-{position}")),
            &candidate.body.encode().unwrap(),
        );
        put(
            &directory.join(format!("unsigned-proof-{position}")),
            &candidate.proof,
        );
        put(
            &directory.join(format!("signing-request-{position}")),
            &message,
        );
        let signature = operator.sign(&message).to_bytes();
        put(
            &directory.join(format!("signing-response-{position}")),
            &signature,
        );
        candidate.signature = Some(signature);
        let bytes = candidate.encode().unwrap();
        put(&directory.join(format!("candidate-{position}")), &bytes);
        ledger
            .validate_retained_payment(&cec_crypto::NativeCrypto::new(), &bytes)
            .unwrap();
        let label = format!("pause-origin-{position}");
        entries.push(certify_candidate(prefix.fixture, ledger, &bytes, &label));
        observations.push(json!({"pool":hex::encode(pool),"operator":hex::encode(operator_public),
            "sequence":request.sequence,"request":hex::encode(request.request_id),
            "transaction":hex::encode(candidate.identity().unwrap()),"candidate_sha256":hex::encode(sha(&bytes))}));
    }
    // The one origin control uses genuine H31. H35 emits E37; H38 authenticates
    // its inactive state and all-old handover before that validator is denied.
    prefix.append(31, entries);
    while selected_cut() < 38 {
        prefix.append(selected_cut() + 1, vec![]);
    }
    for pool in pools {
        economics::assert_inactive(prefix.current.ledger(), pool);
    }
    let writers = bound_writers(prefix.fixture, prefix.current.ledger(), prefix.deadline);
    let handovers = complete_until_ready(
        prefix.current.ledger(),
        &writers,
        "after-pauses",
        prefix.deadline,
    );
    let result = json!({"schema":"cec-dpos-b04-original-pools-inactive-v1",
        "accepted_height":31,"snapshot_height":35,"effective_height":37,"authenticated_by":38,
        "pools":observations,"entry_source_pool":hex::encode(exit.movement.entry.source_pool),
        "exit_origin_pool":hex::encode(exit.movement.entry.destination_pool),"handovers":handovers,
        "all_old_financial_handover_complete":true});
    save(&directory.join("observed-inactive.json"), &result);
    result
}

/// Complete one ACTUAL current transition through the genuine guarded writers.
/// Writer authority is supplied by the native fixture's checked host and must
/// validate current context/state/root and clock at every sensitive operation.
/// This helper does not install a no-op authority or reopen private histories.
pub(super) fn complete_all_old(
    ledger: &cec_ledger::Ledger,
    writers: &[cec_store::DurableWriter],
    label: &str,
    deadline: Instant,
) -> Value {
    assert!(Instant::now() < deadline);
    assert!(
        !label.is_empty()
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    );
    let directory = root().join("native").join(format!("handover-{label}"));
    assert!(
        !directory.exists(),
        "reconcile the retained original transition before continuation"
    );
    mkdir(&directory);
    let capacity = Capacity::DposB03Local;
    let serving = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let transition = writers
        .iter()
        .filter(|writer| {
            serving.keys().enumerate().any(|(slot, key)| {
                key == writer.public_key().unwrap() && serving.power(slot as u32) > 0
            })
        })
        .find_map(|writer| writer.handover_transition().ok())
        .unwrap();
    let old = ledger
        .cec_roster_at(transition.old.tag.effective_height)
        .unwrap();
    let target = ledger
        .cec_roster_at(transition.target.tag.effective_height)
        .unwrap();
    assert_eq!(transition.context, ledger.context());
    transition
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let raw = transition.encode_with_capacity(capacity).unwrap();
    put(&directory.join("transition"), &raw);
    let writer_for = |key: Id| {
        writers
            .iter()
            .find(|writer| writer.public_key().unwrap() == key)
            .unwrap()
    };
    let old_slots = transition.old.active_signers().collect::<Vec<_>>();
    let target_slots = transition.target.active_signers().collect::<Vec<_>>();
    assert!(!old_slots.is_empty() && !target_slots.is_empty());
    for snapshot in [&transition.old, &transition.target] {
        for slot in snapshot.active_signers() {
            let writer = writer_for(snapshot.members[slot as usize].0);
            let current = writer.snapshot().unwrap();
            assert_eq!(current.height(), ledger.height());
            assert_eq!(current.state_hash(), ledger.state_hash());
            assert_eq!(writer.signer_index().unwrap(), slot);
        }
    }
    let mut reports = Vec::new();
    for slot in &old_slots {
        assert!(Instant::now() < deadline);
        let writer = writer_for(transition.old.members[*slot as usize].0);
        assert_eq!(writer.handover_transition().unwrap(), transition);
        put(&directory.join(format!("seal-{slot}-request")), &raw);
        let report = writer.seal_financial(&transition).unwrap();
        assert_eq!(report.signer, *slot);
        assert_eq!(report.transition, transition);
        put(
            &directory.join(format!("seal-{slot}-response")),
            &report.encode_with_capacity(capacity).unwrap(),
        );
        reports.push(report);
    }
    let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
    manifest
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let manifest_bytes = manifest.encode_with_capacity(capacity).unwrap();
    put(&directory.join("manifest"), &manifest_bytes);
    let mut acks = Vec::new();
    for slot in &target_slots {
        assert!(Instant::now() < deadline);
        let writer = writer_for(transition.target.members[*slot as usize].0);
        put(
            &directory.join(format!("install-{slot}-request")),
            &manifest_bytes,
        );
        let ack = writer.install_financial(&manifest).unwrap();
        assert_eq!(ack.signer, *slot);
        put(
            &directory.join(format!("install-{slot}-response")),
            &ack.encode_with_capacity(capacity).unwrap(),
        );
        acks.push(ack);
    }
    let completion = Completion { manifest, acks };
    completion
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let completion_bytes = completion.encode_with_capacity(capacity).unwrap();
    put(&directory.join("completion"), &completion_bytes);
    for slot in &target_slots {
        assert!(Instant::now() < deadline);
        let writer = writer_for(transition.target.members[*slot as usize].0);
        put(
            &directory.join(format!("release-{slot}-request")),
            &completion_bytes,
        );
        writer.release_financial(&completion).unwrap();
        put(
            &directory.join(format!("release-{slot}-response")),
            b"completed",
        );
        let status = writer.financial_handover_status().unwrap();
        assert!(!status.sealed);
        assert_eq!(status.financial, Some(transition.target.tag));
        assert_eq!(
            status.installed,
            Some(completion.manifest.root_with_capacity(capacity).unwrap())
        );
    }
    for slot in old_slots
        .iter()
        .filter(|slot| !transition.target.contains_signer(**slot))
    {
        assert!(Instant::now() < deadline);
        let writer = writer_for(transition.old.members[*slot as usize].0);
        put(
            &directory.join(format!("observe-excluded-{slot}-request")),
            &completion_bytes,
        );
        writer.observe_financial_completion(&completion).unwrap();
        put(
            &directory.join(format!("observe-excluded-{slot}-response")),
            b"completed without target signing authority",
        );
        let status = writer.financial_handover_status().unwrap();
        assert!(!status.ready && !status.sealed);
    }
    let result = json!({"schema":"cec-dpos-b04-all-old-financial-handover-v1",
        "height":ledger.height(),"state_hash":hex::encode(ledger.state_hash()),
        "transition":hex::encode(transition.id_with_capacity(capacity).unwrap()),
        "old_effective_height":transition.old.tag.effective_height,
        "target_effective_height":transition.target.tag.effective_height,
        "old_reports":old_slots,"target_acks":target_slots,
        "manifest_root":hex::encode(completion.manifest.root_with_capacity(capacity).unwrap()),
        "completion_root":hex::encode(completion.root_with_capacity(capacity).unwrap()),
        "all_old_complete":true,"all_target_complete":true});
    save(&directory.join("completed.json"), &result);
    result
}

/// Reconcile only distinct already-required chronological cuts, stopping as
/// soon as the actual surviving set is ready. This is not a retry loop: a
/// repeated/nonadvancing transition is an error and its retained duties remain.
pub(super) fn complete_until_ready(
    ledger: &cec_ledger::Ledger,
    writers: &[cec_store::DurableWriter],
    label: &str,
    deadline: Instant,
) -> Value {
    let effective = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let serving = writers
        .iter()
        .filter(|writer| {
            effective.keys().enumerate().any(|(slot, key)| {
                key == writer.public_key().unwrap() && effective.power(slot as u32) > 0
            })
        })
        .collect::<Vec<_>>();
    assert!(!serving.is_empty());
    let mut completed = Vec::new();
    let mut last = None;
    for _ in 0..=ledger.height() {
        assert!(Instant::now() < deadline);
        if serving
            .iter()
            .all(|writer| writer.financial_handover_status().unwrap().ready)
        {
            return json!({"current_survivors_ready":true,"completed":completed});
        }
        let transition = serving
            .iter()
            .find_map(|writer| writer.handover_transition().ok())
            .unwrap();
        assert!(
            last.is_none_or(|previous| transition.target.tag.effective_height > previous),
            "an original pending duty cannot be overwritten or blindly repeated"
        );
        last = Some(transition.target.tag.effective_height);
        let identity = transition.id_with_capacity(Capacity::DposB03Local).unwrap();
        completed.push(complete_all_old(
            ledger,
            writers,
            &format!("{label}-{}", hex::encode(identity)),
            deadline,
        ));
    }
    panic!("required financial chronology did not reach current authority");
}
