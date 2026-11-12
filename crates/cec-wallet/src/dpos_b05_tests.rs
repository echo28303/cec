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
