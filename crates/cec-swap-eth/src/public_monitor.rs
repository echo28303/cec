//! ETH-facing exports of the shared engine scheduler; public execution stays disabled.
pub use cec_swap_core::public_monitor::*;

#[cfg(test)]
mod tests {
    use super::*;
    use cec_swap_core::{
        Error,
        public_store::{SharedRoleBudget, Usage},
    };
    use std::os::unix::fs::PermissionsExt;
    use std::{
        fs,
        path::{Path, PathBuf},
    };
    fn plan() -> RecoveryPlan {
        RecoveryPlan {
            swap: [1; 32],
            agreement_digest: [2; 32],
            policy_digest: [3; 32],
            chain: 11155111,
            account: [4; 20],
            beneficiary: [5; 20],
            cec_refund: true,
            eth_refund: true,
            public_protective_claims: true,
            beneficiary_withdrawal: true,
            bounded_replacements: true,
            exact_nonce_retirement: true,
        }
    }
    fn fixture(name: &str) -> PathBuf {
        let root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/eth-public-policy-v1");
        fs::create_dir_all(&root).unwrap();
        let dir = root.join(format!(
            "monitor-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    fn fixture_plan(dir: &Path) -> RecoveryPlan {
        let mut p = plan();
        p.account = crate::digest(dir.as_os_str().as_encoded_bytes())[..20]
            .try_into()
            .unwrap();
        p
    }
    #[test]
    fn actual_adapter_retry_after_preserves_cec_observation_and_public_gate_stays_closed() {
        use crate::public_adapter::PublicPairAdapter;
        use crate::public_policy::{Fixture, MemoryPersistence, T0, TEST_CLOCK, clock};
        use cec_swap_core::{
            adapter::ChainAdapter,
            engine::SwapEngine,
            public_policy::{PublicPolicy, policy_digest},
        };
        let _clock_guard = TEST_CLOCK.lock().unwrap();
        let f = Fixture::new();
        let rpc = f.rpc.clone();
        let agreement = f.agreement.clone();
        let policy = PublicPolicy {
            cec_genesis: agreement.cec_genesis,
            cec_network: agreement.cec_network,
            cec_configuration: agreement.cec_configuration,
            native_profile: agreement.native_profile,
            external: agreement.external.clone(),
        };
        let mut adapter = PublicPairAdapter::candidate(
            f.native,
            f.rpc,
            MemoryPersistence::default(),
            f.recovery,
            f.certificates,
            clock,
        )
        .unwrap();
        adapter.configure_eth_not_before(T0, Some(T0 + 301));
        let calls = rpc.0.lock().unwrap().calls;
        let observation = adapter.observe_public(&agreement).unwrap();
        assert!(observation.cec_verified.is_some());
        assert!(observation.eth.is_none());
        assert_eq!(
            rpc.0.lock().unwrap().calls,
            calls,
            "ETH RetryAfter must not be rounded down"
        );
        // Retain a previous coherent head, then lose the endpoint. Saved heads
        // must not cause extras RPC to suppress the independently valid CEC leg.
        adapter.configure_eth_not_before(T0, None);
        assert!(adapter.observe_public(&agreement).unwrap().eth.is_some());
        rpc.0.lock().unwrap().fail = Some(crate::public_rpc::RpcMethod::GetBlockByNumber);
        let unavailable = adapter.observe_public(&agreement).unwrap();
        assert!(unavailable.eth.is_none());
        assert!(unavailable.cec_verified.is_some());
        let calls = rpc.0.lock().unwrap().calls;
        assert!(adapter.monitor_extra_candidates(T0).unwrap().is_empty());
        assert_eq!(rpc.0.lock().unwrap().calls, calls);
        rpc.0.lock().unwrap().fail = None;
        adapter.configure_eth_not_before(T0, Some(T0 + 301));
        let calls = rpc.0.lock().unwrap().calls;
        assert!(
            adapter
                .observe_public(&agreement)
                .unwrap()
                .cec_verified
                .is_some()
        );
        assert!(adapter.monitor_extra_candidates(T0).unwrap().is_empty());
        assert_eq!(
            rpc.0.lock().unwrap().calls,
            calls,
            "retained head cannot bypass RetryAfter"
        );
        let dir = fixture("actual-disabled-bridge");
        let mut p = fixture_plan(&dir);
        p.agreement_digest = agreement.digest().unwrap();
        p.policy_digest = policy_digest();
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let shared = SharedRoleBudget::create(
            &dir,
            &dir.join("budget"),
            &dir.join("budget-keyring"),
            p.policy_digest,
            Usage::default(),
            lease.role_lease(),
            p.agreement_digest,
        )
        .unwrap();
        assert!(matches!(
            SwapEngine::create_public(
                &dir.join("engine"),
                &dir.join("engine-keyring"),
                policy,
                shared
            ),
            Err(Error::ProductionDisabled)
        ));
        assert_eq!(rpc.0.lock().unwrap().submissions, 0);
        // The active cross-crate engine constructor is cfg(test)-private. This
        // proves adapter timer isolation and the shipped gate, not active bridge acceptance.
    }
}
