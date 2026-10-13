//! Actual RPC requests from the production fee helper; injected responses only.
use super::*;
use crate::public_policy::{Fixture, MockRpc, TEST_CLOCK, clock, header};
use crate::public_rpc::RpcError;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct Capture {
    rpc: MockRpc,
    requests: Arc<Mutex<Vec<(RpcMethod, Value)>>>,
    history: Arc<Mutex<Option<Value>>>,
}
impl RpcTransport for Capture {
    fn request(
        &self,
        method: RpcMethod,
        params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, RpcError> {
        self.requests.lock().unwrap().push((method, params.clone()));
        if method == RpcMethod::FeeHistory {
            if let Some(value) = self.history.lock().unwrap().clone() {
                return Ok(value);
            }
        }
        self.rpc.request(method, params, deadline, guard)
    }
}

#[test]
fn actual_private_claim_and_withdrawal_fee_reads_never_estimate_calldata() {
    actual_private_claim_and_withdrawal_fee_reads_never_estimate_calldata_for(PolicyVersion::V1)
}
fn actual_private_claim_and_withdrawal_fee_reads_never_estimate_calldata_for(
    version: PolicyVersion,
) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    f.rpc.advance(5, header(5).timestamp);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let rpc = Capture {
        rpc: f.rpc.clone(),
        requests: requests.clone(),
        history: Arc::new(Mutex::new(Some(json!({
            "oldestBlock":"0x1",
            "baseFeePerGas":["0x3b9aca00","0x3b9aca00","0x3b9aca00","0x3b9aca00","0x3b9aca00","0x3b9aca00"],
            "reward":[["0x3b9aca00"],["0x3b9aca00"],["0x3b9aca00"],["0x3b9aca00"],["0x3b9aca00"]]
        })))),
    };
    let adapter = PublicPairAdapter::candidate(
        f.native,
        rpc,
        crate::public_policy::MemoryPersistence::default(),
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    assert_eq!(
        adapter.public_submission_audit(Action::ClaimExternal),
        PublicSubmissionAudit::EngineRequired
    );
    let h = header(5);
    for action in [
        Action::ClaimExternal,
        Action::WithdrawExternal {
            destination: [0x52; 20],
        },
    ] {
        requests.lock().unwrap().clear();
        let fees = adapter
            .fees(action, &h, Instant::now() + Duration::from_secs(30))
            .unwrap();
        assert_eq!(
            fees.0,
            if action == Action::ClaimExternal {
                200_000
            } else {
                360_000
            }
        );
        let calls = requests.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0],
            (RpcMethod::FeeHistory, json!(["0x5", "0x5", [50]]))
        );
        assert_eq!(calls[1].0, RpcMethod::GetBlockByNumber);
        assert!(
            !calls
                .iter()
                .any(|(method, _)| *method == RpcMethod::EstimateGas)
        );
        let serialized =
            serde_json::to_string(&calls.iter().map(|(_, params)| params).collect::<Vec<_>>())
                .unwrap();
        assert!(!serialized.contains(&hex::encode([11; 32])));
        assert!(!serialized.contains("data") && !serialized.contains("input"));
    }
}

#[test]
fn actual_five_fee_samples_and_secret_safe_failure_classes() {
    actual_five_fee_samples_and_secret_safe_failure_classes_for(PolicyVersion::V1)
}
fn actual_five_fee_samples_and_secret_safe_failure_classes_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    f.rpc.advance(5, header(5).timestamp);
    let history = Arc::new(Mutex::new(Some(
        json!({"oldestBlock":"0x1","baseFeePerGas":["0x1","0x1","0x1","0x1","0x3b9aca00","0x1"],"reward":[["0x77359400"],["0x3b9aca00"],["0x11e1a300"],["0xb2d05e00"],["0xee6b2800"]]}),
    )));
    let rpc = Capture {
        rpc: f.rpc.clone(),
        requests: Arc::default(),
        history: history.clone(),
    };
    let adapter = PublicPairAdapter::candidate(
        f.native,
        rpc,
        crate::public_policy::MemoryPersistence::default(),
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    let h = header(5);
    assert_eq!(
        adapter
            .fees(
                Action::ClaimExternal,
                &h,
                Instant::now() + Duration::from_secs(30)
            )
            .unwrap(),
        (200_000, 4_000_000_000, 2_000_000_000)
    );
    let original = history.lock().unwrap().clone().unwrap();
    for mutation in 0..4 {
        let mut value = original.clone();
        match mutation {
            0 => value["oldestBlock"] = json!("0x2"),
            1 => value["reward"]
                .as_array_mut()
                .unwrap()
                .pop()
                .map(|_| ())
                .unwrap(),
            2 => value["reward"][0] = json!(["0x1", "0x2"]),
            _ => value["baseFeePerGas"][4] = json!(format!("0x{:x}", u128::MAX)),
        }
        *history.lock().unwrap() = Some(value);
        assert!(
            adapter
                .fees(
                    Action::ClaimExternal,
                    &h,
                    Instant::now() + Duration::from_secs(30)
                )
                .is_err()
        );
    }
    *history.lock().unwrap() = None;
    f.rpc.0.lock().unwrap().fail = Some(RpcMethod::FeeHistory);
    let error = adapter
        .fees(
            Action::ClaimExternal,
            &h,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap_err();
    assert_eq!(error, Error::Adapter);
    assert!(!error.to_string().contains(&hex::encode([11; 32])));
}

// Fresh v1.1 bindings exercise the same original component tables.
#[test]
fn policy_v11_actual_private_claim_and_withdrawal_fee_reads_never_estimate_calldata() {
    actual_private_claim_and_withdrawal_fee_reads_never_estimate_calldata_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_actual_five_fee_samples_and_secret_safe_failure_classes() {
    actual_five_fee_samples_and_secret_safe_failure_classes_for(PolicyVersion::V1_1)
}
