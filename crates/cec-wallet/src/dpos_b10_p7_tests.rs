//! Exact fresh prospective P7 primary. Historical custody is never an input.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one exact authorized fresh P7 lifetime primary and pinned normal roles"]
async fn genuine_lifetime_boundary_and_original_completion() {
    crate::dpos_b10_p4_tests::run_lifetime_primary().await;
}
