#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one authorized A5 move-descendants-01; independent roles and finite invocation"]
async fn genuine_retained_move_descendants_dual_payout() {
    crate::dpos_b10_p4_tests::run_retained_move_descendants_primary().await;
}
