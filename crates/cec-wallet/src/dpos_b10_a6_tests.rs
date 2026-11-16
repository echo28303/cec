#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "A6 fresh retained Target original; isolated finite invocation"]
async fn genuine_retained_target_native_payout() {
    crate::dpos_b10_p4_tests::run_retained_target_primary().await;
}
