#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "A6 fresh retained Target original; isolated finite invocation"]
async fn genuine_retained_target_native_payout() {
    crate::dpos_b10_p4_tests::run_retained_target_primary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "A6 fresh owner-frontier v2 Target original; independent finite invocation and custody"]
async fn genuine_retained_target_native_payout_owner_frontier() {
    crate::dpos_b10_p4_tests::run_retained_target_owner_frontier_primary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "completed target-02 separate-process read-only owner/Guard/replay audit; no native signing or proof generation"]
async fn completed_target_v2_cold_process_owner_guard_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_cold_process().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh wide-01 whole commission native family with 65 origins and finite independent custody"]
async fn genuine_retained_wide_commission_native_payout() {
    crate::dpos_b10_p4_tests::run_retained_wide_primary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh enrollment-01 V2 signed component; exact native+financial prefixes, actual currentB06, no payout"]
async fn genuine_retained_enrolled_writer_bootstrap() {
    crate::dpos_b10_p4_tests::run_retained_enrollment_primary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh target-03, exact successor cache and real renewing currentB06; independent invocation"]
async fn genuine_retained_target_native_payout_current_authority() {
    crate::dpos_b10_p4_tests::run_retained_target_current_primary().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "completed target-03 separate cold process, no keys/proofs/money or signatures"]
async fn completed_target_v3_cold_process_owner_guard_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_current_cold_process().await;
}

#[test]
#[ignore = "retained target03 H1/H2 public-only current-bootstrap diagnosis; no signing/proofs/writer or key opens"]
fn retained_target_v3_public_current_bootstrap_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_current_public_bootstrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh target-04, currentB06 independent-history bridge; separate V4 finite invocation"]
async fn genuine_retained_target_native_payout_current_history() {
    crate::dpos_b10_p4_tests::run_retained_target_history_primary().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "completed target-04 separate cold process; no keys/proofs/money/signatures"]
async fn completed_target_v4_cold_process_owner_guard_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_history_cold_process().await;
}

#[test]
#[ignore = "retained target04 public full-replay/currentcut diagnosis; derived cache permitted, no signing or private opens"]
fn retained_target_v4_public_full_replay_current_cut_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_history_public_full_replay();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh target-05 currentB06/full-replay integration; separate V5 finite invocation"]
async fn genuine_retained_target_native_payout_current_replay() {
    crate::dpos_b10_p4_tests::run_retained_target_replay_primary().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "completed target-05 separate cold process; no keys/proofs/money/signatures"]
async fn completed_target_v5_cold_process_owner_guard_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_replay_cold_process().await;
}

#[test]
#[ignore = "retained target05 owning protected-command public history gate; derived cache permitted, no wallet/key/Guard opens or effects"]
fn retained_target_v5_public_owner_gate_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_replay_public_owner_gate();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh target-06 owning protected-command history integration; separate V6 finite invocation"]
async fn genuine_retained_target_native_payout_owner_history() {
    crate::dpos_b10_p4_tests::run_retained_target_owner_history_primary().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "completed target-06 separate cold process; no keys/proofs/money/signatures"]
async fn completed_target_v6_cold_process_owner_guard_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_owner_history_cold_process().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Root06/H17 authenticated private signer/Guard/owner recovery audit; zero new signatures, plans or proofs"]
async fn retained_target_v6_h17_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_h17_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Root06 applied Adopt12 and two exact proved pending plans; continue only after complete authenticated recovery"]
async fn continue_retained_target_v6_h17_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_target_h17().await;
}

#[test]
#[ignore = "stopped Root06 committed18/signed19 capacity tuple; normal Guard/owner readers, no producer or effects"]
fn retained_target_v6_h18_capacity_quote_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_h18_quote();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Root06 committed18/signed19 full private recovery and corrected quote; no new signing, plans or proofs"]
async fn retained_target_v6_h18_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_h18_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Root06 committed marker18 and exact cached selector19; first new signature20, saved3plans retained"]
async fn continue_retained_target_v6_h18_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_target_h18().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Root06 committed19/signed20 exact published Target recovery; no new signature, ownerplan or proof"]
async fn retained_target_v6_h19_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_h19_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Root06 saved published Target20; originalcertificate queries only, firstnewnative21"]
async fn continue_retained_target_v6_h19_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_target_h19().await;
}

#[test]
#[ignore = "exact held Target20 proposal versus authenticated native fold; no producer, Stage/Commit, plan or proof"]
fn retained_target_v6_h20_application_audit() {
    crate::dpos_b10_p4_tests::audit_retained_target_h20_application();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Wide01 private prefix through20; no signatures, plans or proofs"]
async fn retained_wide_h20_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_wide_h20_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Wide01 originals and protected owner; first new native signature21"]
async fn continue_retained_wide_h20_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_wide_h20().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Wide01 Guard65/owner65 exact cached66; no signatures, plans or proofs"]
async fn retained_wide_h65_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_wide_h65_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Wide01 signed66 and original owner; first NEW native signature67"]
async fn continue_retained_wide_h65_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_wide_h65().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_wide_continuation_runtime_supports_protected_commands() {
    tokio::task::block_in_place(|| {
        assert!(
            tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::MultiThread
        )
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Wide01 Guard65/owner65 published Adopt and exactcached66; zero signing/proofs"]
async fn retained_wide_h65_published_adopt_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_wide_published_h65_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same published Commission65 Adopt; no replacement plan/proof/Reserve/Publish"]
async fn continue_retained_wide_h65_published_adopt_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_wide_published_h65().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Wide01 Guard72/owner72 twoappliedoriginals andexactunaged73; zero signing/proofs"]
async fn retained_wide_h72_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_wide_h72_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Adopt67/Request69 andunaged73; newRealize74 continuation only"]
async fn continue_retained_wide_h72_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_wide_h72().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Enrollment01 Guard20/applied3/pending21; outsideordinal zero-sign audit"]
async fn retained_enrollment_h20_pending21_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_enrollment_h20_pending21_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same three applied enrollment originals; exact pending21 once, no replacements"]
async fn continue_retained_enrollment_h20_pending21_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_enrollment_h20_pending21().await;
}

#[test]
#[ignore = "retained public Enrollment21/signed22 normal ClientTrust/fullreplay; no Guard/key/signing"]
fn retained_enrollment_public_current21_signed22_diagnostic() {
    crate::dpos_b10_p4_tests::audit_retained_enrollment_public_current();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same Enrollment01 completed21/signed22, 3originals and oldsigningmarker; zero new signatures"]
async fn retained_enrollment_h21_signed22_no_signing_recovery_audit() {
    crate::dpos_b10_p4_tests::audit_retained_enrollment_h21_signed22_no_signing_recovery().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "same threeappliedenrollmentoriginals; bootstrap existingwriter4 atF21 withcached22, no native signing"]
async fn continue_retained_enrollment_h21_signed22_exact_originals() {
    crate::dpos_b10_p4_tests::continue_retained_enrollment_h21_signed22().await;
}
