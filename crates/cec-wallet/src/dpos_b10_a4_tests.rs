#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one authorized A4 move-01; independent immutable roles and finite invocation"]
async fn genuine_retained_cross_pool_move() {
    crate::dpos_b10_p4_tests::run_retained_move_primary().await;
}
