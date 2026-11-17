#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one authorized fresh A3 partial-exit-01; independently frozen roles and finite invocation"]
async fn genuine_retained_partial_delegation_native_payout() {
    crate::dpos_b10_p4_tests::run_retained_partial_primary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "completed A3 only: normal owner payout reopen; no native invocation or financial command"]
async fn completed_normal_owner_payout_reopen() {
    crate::dpos_b10_p4_tests::completed_retained_partial_owner_payout_reopen();
}
