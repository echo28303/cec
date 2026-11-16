#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one authorized A2 reserve-01; frozen roles, economics/resource preflight and current invocation required"]
async fn genuine_retained_positive_reserve_native_payout() {
    crate::dpos_b10_p4_tests::run_retained_reserve_primary().await;
}

#[test]
#[ignore = "bounded stopped A2 original read/quote only; no native signer or financial effect"]
fn a2_stopped_capture_capacity_diagnosis() {
    crate::dpos_b10_p4_tests::diagnose_retained_reserve();
}
