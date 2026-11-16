#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "exact one authorized fresh A1 retained-01; requires frozen roles and all financial gates"]
async fn genuine_retained_segment_commission_payout_and_original_completion() {
    crate::dpos_b10_p4_tests::run_retained_primary().await;
}
