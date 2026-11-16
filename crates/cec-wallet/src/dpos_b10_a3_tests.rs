#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one authorized fresh A3 partial-exit-01; independently frozen roles and finite invocation"]
async fn genuine_retained_partial_delegation_native_payout() {
    crate::dpos_b10_p4_tests::run_retained_partial_primary().await;
}
