//! Real encrypted adapter pressure and atomic financial replay, without a
//! synthetic quota precharge. Native evidence in this component is injected.
use super::*;
use crate::public_policy::{CLOCK, Fixture, T0, TEST_CLOCK, clock};
use cec_swap_core::public_store::{
    PublicJournal, RoleLease, SharedRoleBudget, Update, Usage, Watermark,
};
use std::{fs, os::unix::fs::PermissionsExt, sync::atomic::Ordering};

#[test]
fn actual_unbound_native_guard_refuses_before_eth_read_nonce_or_signature() {
    actual_unbound_native_guard_refuses_before_eth_read_nonce_or_signature_for(PolicyVersion::V1)
}
fn actual_unbound_native_guard_refuses_before_eth_read_nonce_or_signature_for(
    version: PolicyVersion,
) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let root = std::env::current_dir()
        .unwrap()
        .join(".local/eth-public-policy-v1/adapter-native-guard")
        .join(hex::encode(f.recovery.account.address));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        version.digest(),
        Usage::default(),
        RoleLease::acquire(SEPOLIA, f.recovery.account.address).unwrap(),
        f.recovery.agreement,
    )
    .unwrap();
    let persistence = PublicAdapterPersistence::create(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        &serde_json::to_vec(&f.recovery).unwrap(),
        Usage::default(),
        budget.clone(),
    )
    .unwrap();
    assert!(!persistence.exposure_capacity().unwrap());
    let mut adapter = PublicPairAdapter::candidate(
        f.native,
        f.rpc.clone(),
        persistence,
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    assert_eq!(
        adapter.public_submission_audit(Action::ClaimCec),
        PublicSubmissionAudit::EngineRequired
    );
    assert_eq!(
        adapter.public_submission_audit(Action::ClaimExternal),
        PublicSubmissionAudit::ProtectedAdapterJournal
    );
    let before = adapter.recovery_bytes().unwrap();
    let usage = budget.usage().unwrap();
    let calls = f.rpc.0.lock().unwrap().calls;
    assert_eq!(
        adapter.refresh_public_exposure_census(&f.agreement, &budget),
        Err(Error::ProductionDisabled)
    );
    assert_eq!(adapter.recovery_bytes().unwrap(), before);
    assert_eq!(budget.usage().unwrap(), usage);
    assert!(adapter.recovery.account.prepared.is_empty());
    assert_eq!(adapter.recovery.account.latest_nonce, 0);
    assert_eq!(f.rpc.0.lock().unwrap().calls, calls);
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
}

#[test]
fn actual_encrypted_financial_snapshots_atomic_routine_cap_preserves_public_cec_recovery() {
    actual_encrypted_financial_snapshots_atomic_routine_cap_preserves_public_cec_recovery_for(
        PolicyVersion::V1,
    )
}
fn actual_encrypted_financial_snapshots_atomic_routine_cap_preserves_public_cec_recovery_for(
    version: PolicyVersion,
) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let mut f = Fixture::new_for(version);
    let root = std::env::current_dir()
        .unwrap()
        .join(".local/eth-public-policy-v1/adapter-pressure")
        .join(hex::encode(f.recovery.account.address));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let forecast = Usage {
        snapshots: 256,
        snapshot_bytes: 256 * 4 * 1024 * 1024,
        ..Usage::default()
    };
    let lease = RoleLease::acquire(SEPOLIA, f.recovery.account.address).unwrap();
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        version.digest(),
        forecast,
        lease,
        f.recovery.agreement,
    )
    .unwrap();
    let mut persistence = PublicAdapterPersistence::create(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        &serde_json::to_vec(&f.recovery).unwrap(),
        forecast,
        budget.clone(),
    )
    .unwrap();
    // This ETH-only fixture has no authenticated native-history census. Even
    // before pressure, it cannot admit funding or a first private disclosure.
    assert!(!persistence.exposure_capacity().unwrap());
    // Valid complete provision observations create genuine encrypted financial
    // snapshots. The reviewed 256 routine snapshot counter is actually reached.
    for _ in 1..256 {
        f.recovery.initial_provision_verified = !f.recovery.initial_provision_verified;
        persistence
            .transition_with_class(
                &serde_json::to_vec(&f.recovery).unwrap(),
                cec_swap_core::public_store::WriteClass::Routine,
            )
            .unwrap();
    }
    assert_eq!(budget.usage().unwrap().snapshots, 256);
    assert_eq!(
        budget.usage().unwrap().watermark().unwrap(),
        Watermark::RecoveryOnly
    );
    assert!(!persistence.exposure_capacity().unwrap());
    let before = budget.usage().unwrap();
    let old = persistence.recovery_bytes().unwrap();
    let mut refused = f.recovery.clone();
    refused.initial_provision_verified = !refused.initial_provision_verified;
    assert_eq!(
        persistence.transition_with_class(
            &serde_json::to_vec(&refused).unwrap(),
            cec_swap_core::public_store::WriteClass::Routine
        ),
        Err(Error::Limit)
    );
    assert_eq!(persistence.recovery_bytes().unwrap(), old);
    assert_eq!(budget.usage().unwrap(), before);
    f.recovery.retained_safety_high_water += 1;
    f.recovery.finalized_progress_at += 1;
    persistence
        .transition(&serde_json::to_vec(&f.recovery).unwrap())
        .unwrap();
    assert_eq!(persistence.recovery_bytes().unwrap(), old);
    assert_eq!(budget.usage().unwrap(), before);
    // Real adapter collection discovers public bytes, persists through reserve,
    // and retains independent mature CEC recovery while ETH current is stale.
    let tx = [0x91; 32];
    let input = claim_calldata(
        f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
        &[11; 32],
    )
    .unwrap();
    f.rpc.0.lock().unwrap().pending_transactions.push(json!({"hash":hx(&tx),"to":hx(&f.recovery.pins.escrow),"input":hx(&input),"from":hx(&[0x92;20]),"value":"0x0"}));
    f.native.state = LegState::Funded(FundedLeg {
        agreement_digest: f.recovery.agreement,
        locator: vec![1],
        assurance: Assurance::CanonicalFinalized,
        block_hash: crate::public_policy::block_hash(f.native.height),
        cec_branches: Some([[2; 32], [3; 32]]),
    });
    f.rpc.0.lock().unwrap().fail = Some(RpcMethod::GetCode);
    CLOCK.store(f.agreement.cec_expiry, Ordering::SeqCst);
    let mut adapter = PublicPairAdapter::candidate(
        f.native,
        f.rpc.clone(),
        persistence,
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    let observation = adapter.observe_public(&f.agreement).unwrap();
    assert!(observation.public_disclosure.is_some());
    assert!(observation.eth.is_none());
    assert!(!observation.health.exposure_capacity);
    let policy = PublicPolicy {
        cec_genesis: f.agreement.cec_genesis,
        cec_network: f.agreement.cec_network,
        cec_configuration: f.agreement.cec_configuration,
        native_profile: f.agreement.native_profile,
        external: f.agreement.external.clone(),
    };
    assert!(
        authorize(
            &policy,
            &f.agreement,
            Role::CecContributor,
            Action::RefundCec,
            &observation,
            true
        )
        .is_ok()
    );
    assert!(budget.usage().unwrap().snapshots > 256);
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    drop(adapter);
    let mut state = Value::Null;
    let mut restored_financial = 0;
    let journal = PublicJournal::open(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        version.digest(),
        |record| {
            match &record.update {
                Update::FullSnapshot { state: bytes } => {
                    assert_eq!(
                        record.class,
                        if restored_financial < 256 {
                            cec_swap_core::public_store::WriteClass::Routine
                        } else {
                            cec_swap_core::public_store::WriteClass::EssentialRecovery
                        }
                    );
                    state = serde_json::from_slice(bytes).map_err(|_| Error::Rollback)?;
                    let restored: AdapterRecovery =
                        serde_json::from_value(state["recovery"].clone())
                            .map_err(|_| Error::Rollback)?;
                    restored.account.validate_restore()?;
                    assert_eq!(restored.schema, 2);
                    restored_financial += 1;
                }
                Update::ObservationUpdate { observation } => {
                    let delta: AdapterDelta =
                        serde_json::from_slice(observation).map_err(|_| Error::Rollback)?;
                    apply_delta(&mut state, &delta)?;
                }
                Update::RetainedObject { .. } => {}
            }
            Ok(digest(
                &serde_json::to_vec(&state).map_err(|_| Error::Rollback)?,
            ))
        },
        budget.clone(),
    )
    .unwrap();
    assert_eq!(restored_financial, budget.usage().unwrap().snapshots);
    drop(journal);
    let (restored, _) = PublicAdapterPersistence::open(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        budget.clone(),
    )
    .unwrap();
    let recovery: AdapterRecovery =
        serde_json::from_slice(&restored.recovery_bytes().unwrap()).unwrap();
    assert!(recovery.public_disclosure.is_some());
    assert!(!restored.exposure_capacity().unwrap());
    println!(
        "ACTUAL_ADAPTER_PRESSURE snapshots={} observation_records={} encrypted_total={} cutoff=routine_snapshot_256 native_component=injected",
        budget.usage().unwrap().snapshots,
        budget.usage().unwrap().observation_records,
        budget.usage().unwrap().total_bytes().unwrap()
    );
    let _ = T0;
}

// Fresh v1.1 bindings exercise the same original component tables.
#[test]
fn policy_v11_actual_unbound_native_guard_refuses_before_eth_read_nonce_or_signature() {
    actual_unbound_native_guard_refuses_before_eth_read_nonce_or_signature_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_actual_encrypted_financial_snapshots_atomic_routine_cap_preserves_public_cec_recovery()
 {
    actual_encrypted_financial_snapshots_atomic_routine_cap_preserves_public_cec_recovery_for(
        PolicyVersion::V1_1,
    )
}
