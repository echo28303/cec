#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one exact owner-authorized P6 primary and pinned current roles"]
async fn genuine_integrated_capacity_continuity_and_signed_replay() {
    crate::dpos_b10_p4_tests::run_integrated_primary().await;
}

#[test]
#[ignore = "stopped public F20/H21 only; no keys, wallets, writers or financial effects"]
fn saved_signed_history_current_trust_and_refusals() {
    crate::dpos_b10_p4_tests::collect_integrated_current_trust();
}
