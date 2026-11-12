//! B05 current-format signed-offline owner/evidence integration.
//! Genuine proofs/signatures/ABCI/writer effects; the seven-day jump is scripted
//! component time and makes no claim about live elapsed time or censorship.
#[test]
#[ignore = "B05 fresh signed-offline mature Redeem + first late evidence; sole primary build/execution owner"]
fn current_first_late_evidence_and_mature_redeem() {
    super::p10::run_first_late_evidence_and_mature_redeem(true);
}

/// Collector-only continuation, explicitly selecting one completed NEW B05
/// public history; it grants no replacement proof, signature or writer action.
#[test]
#[ignore = "B05 exact fresh-history public observation continuation; zero new financial effects"]
fn retained_current_public_completion() {
    super::p10::run_retained_public_completion(true);
}

/// The F1 purpose selector is single-use; the existing current runner owns the
/// financial path. The lost-key timing root is never reopened.
#[test]
#[ignore = "B05-F1 ONE independent replacement timing instance; sole primary execution owner"]
fn f1_first_late_evidence_and_mature_redeem() {
    super::p10::run_first_late_evidence_and_mature_redeem(true);
}

#[test]
#[ignore = "B05-F1 selected timing public collector only; no new signatures or money"]
fn f1_retained_current_public_completion() {
    super::p10::run_retained_public_completion(true);
}

/// No proof or signing actor: exercise only create-new durability, permissions,
/// byte readback and overwrite/symlink refusal on disposable non-key bytes.
#[test]
fn f1_private_retention_refuses_overwrite_and_symlink() {
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };
    let root = std::env::temp_dir().join(format!("cec-b05-f1-custody-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let path = root.join("nonsecret-fixture");
    super::fixture::retain_b05_private(&path, b"bounded persistence check");
    assert!(
        std::panic::catch_unwind(|| super::fixture::retain_b05_private(&path, b"replacement"))
            .is_err()
    );
    let link = root.join("symlink");
    symlink(&path, &link).unwrap();
    assert!(
        std::panic::catch_unwind(|| super::fixture::retain_b05_private(&link, b"replacement"))
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), b"bounded persistence check");
    fs::remove_file(link).unwrap();
    fs::remove_file(path).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
#[ignore = "B05-F1 exact selected timing H2 continuation; original custody/history/candidate only"]
fn f1_resume_selected_timing_h2() {
    super::p10::resume_f1_timing_h2();
}

#[test]
#[ignore = "B05-F1 exact selected timing H6 cut continuation; reuse original seals/evidence; no prefix resubmission"]
fn f1_resume_selected_timing_h6() {
    super::p10::resume_f1_timing_h6();
}
