//! Fresh S04 swaps owner/worker selection; native admission requires its distinct
//! exact permit. No retained NAM or DPoS selection is converted.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, Worker};
pub const ROLES: [&str; 8] = [
    "provider",
    "archive",
    "envelope",
    "seal",
    "contact",
    "verifier",
    "current_discovery",
    "escrow",
];
pub fn abi(role: &str) -> Option<&'static str> {
    if role == "escrow" {
        Some("pndr-s04-escrow-stdio-v1")
    } else {
        pndr_p6_binding::abi(role)
    }
}
use serde_json::Value;

pub use crate::pndr_s28_grant::SWAPS_S04_ROOTS as ROOTS;
pub const RUN_R2_ROOT: &str = ROOTS[2];
pub const RUN_R3_ROOT: &str = ROOTS[3];
pub const RUN_R4_ROOT: &str = ROOTS[4];
pub const RUN_R5_ROOT: &str = ROOTS[5];
pub const RUN_R6_ROOT: &str = ROOTS[6];
pub const RUN_R7_ROOT: &str = ROOTS[7];
pub const RUN_R8_ROOT: &str = ROOTS[8];
pub const RUN_R9_ROOT: &str = ROOTS[9];
pub const RUN_R10_ROOT: &str = ROOTS[10];
pub const RUN_R11_ROOT: &str = ROOTS[11];
pub const RUN_R12_ROOT: &str = ROOTS[12];
pub const RUN_R13_ROOT: &str = ROOTS[13];
pub const RUN_R14_ROOT: &str = ROOTS[14];
pub const RUN_R15_ROOT: &str = ROOTS[15];
pub const RUN_R16_ROOT: &str = ROOTS[16];
pub const RUN_R17_ROOT: &str = ROOTS[17];
pub const RUN_R2_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r2/restored/bob";
pub const RUN_R3_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r3/restored/bob";
pub const RUN_R4_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r4/restored/bob";
pub const RUN_R5_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r5/restored/bob";
pub const RUN_R6_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r6/restored/bob";
pub const RUN_R7_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r7/restored/bob";
pub const RUN_R8_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r8/restored/bob";
pub const RUN_R9_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r9/restored/bob";
pub const RUN_R10_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r10/restored/bob";
pub const RUN_R11_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r11/restored/bob";
pub const RUN_R12_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r12/restored/bob";
pub const RUN_R13_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r13/restored/bob";
pub const RUN_R14_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r14/restored/bob";
pub const RUN_R15_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r15/restored/bob";
pub const RUN_R16_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r16/restored/bob";
pub const RUN_R17_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r17/restored/bob";
pub const RUN_ROOT: &str = crate::pndr_s28_grant::SWAPS_S04_ROOTS[0];

pub const PREFLIGHT_ROOT: &str = crate::pndr_s28_grant::SWAPS_S04_ROOTS[1];
pub const RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r1/restored/bob";
pub const PREFLIGHT_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/p1/restored/bob";
pub const RESTORED_ROOTS: [&str; 18] = [
    RESTORED_OWNER_ROOT,
    PREFLIGHT_RESTORED_OWNER_ROOT,
    RUN_R2_RESTORED_OWNER_ROOT,
    RUN_R3_RESTORED_OWNER_ROOT,
    RUN_R4_RESTORED_OWNER_ROOT,
    RUN_R5_RESTORED_OWNER_ROOT,
    RUN_R6_RESTORED_OWNER_ROOT,
    RUN_R7_RESTORED_OWNER_ROOT,
    RUN_R8_RESTORED_OWNER_ROOT,
    RUN_R9_RESTORED_OWNER_ROOT,
    RUN_R10_RESTORED_OWNER_ROOT,
    RUN_R11_RESTORED_OWNER_ROOT,
    RUN_R12_RESTORED_OWNER_ROOT,
    RUN_R13_RESTORED_OWNER_ROOT,
    RUN_R14_RESTORED_OWNER_ROOT,
    RUN_R15_RESTORED_OWNER_ROOT,
    RUN_R16_RESTORED_OWNER_ROOT,
    RUN_R17_RESTORED_OWNER_ROOT,
];
pub fn is_fixture_root(root: &std::path::Path) -> bool {
    ROOTS
        .into_iter()
        .any(|allowed| root.as_os_str() == std::path::Path::new(allowed).as_os_str())
}
/// The selected destination is data authenticated by the original binding;
/// a path match never supplies FENCE or writable-owner authority.
pub fn restored_owner_root(root: &std::path::Path) -> Option<std::path::PathBuf> {
    is_fixture_root(root).then(|| root.join("restored/bob"))
}
pub fn verify(value: &Value) -> Result<Binding> {
    let mut original = value.clone();
    let selected = original
        .as_object_mut()
        .ok_or(Error::Malformed)?
        .remove("restored_owner_root")
        .ok_or(Error::InvalidAuthorization)?;
    let escrow = original
        .get_mut("workers")
        .and_then(Value::as_object_mut)
        .and_then(|workers| workers.remove("escrow"))
        .ok_or(Error::InvalidAuthorization)?;
    let escrow =
        pndr_p6_binding::verify_worker(&escrow, abi("escrow").ok_or(Error::InvalidAuthorization)?)?;

    ROOTS
        .into_iter()
        .find_map(|root| {
            if selected.as_str() != restored_owner_root(std::path::Path::new(root))?.to_str() {
                return None;
            }
            let mut binding = pndr_p6_binding::verify_for_capacity(
                &original,
                root,
                &[("alice", "p", "p"), ("bob", "q", "q"), ("carol", "r", "r")],
                crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
            )
            .ok()?;
            binding.workers.insert("escrow".into(), escrow.clone());
            Some(binding)
        })
        .ok_or(Error::InvalidAuthorization)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn binding(root: &str) -> Value {
        json!({"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "restored_owner_root":format!("{root}/restored/bob"),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn exact_fresh_original_pair_and_destination_refuse_crossed_authority() {
        for (root, restored) in ROOTS.into_iter().zip(RESTORED_ROOTS) {
            assert_eq!(
                restored_owner_root(std::path::Path::new(root)).unwrap(),
                std::path::Path::new(restored)
            );
            let selected = binding(root);
            let verified = verify(&selected).unwrap();
            assert_eq!(verified.workers.len(), 8);
            assert_eq!(verified.workers["escrow"].sha256, [17; 32]);
            for pointer in [
                "/workers/escrow/abi",
                "/workers/escrow/sha256_hex",
                "/workers/escrow/path",
            ] {
                let mut bad = selected.clone();
                *bad.pointer_mut(pointer).unwrap() = match pointer {
                    "/workers/escrow/abi" => json!(pndr_p6_binding::abi("contact")),
                    "/workers/escrow/sha256_hex" => json!(hex::encode([0; 32])),
                    _ => json!("/immutable/./escrow"),
                };
                assert!(verify(&bad).is_err(), "{pointer}");
            }
            let mut missing = selected.clone();
            missing["workers"].as_object_mut().unwrap().remove("escrow");
            assert!(verify(&missing).is_err());
            assert!(crate::pndr_nam_s10_binding::verify(&selected).is_err());
            assert!(crate::pndr_dpos_s06_binding::verify(&selected).is_err());
            assert!(crate::pndr_nam_s12_binding::verify(&selected).is_err());
            assert!(crate::pndr_nam_binding::verify(&selected).is_err());
            for (pointer, value) in [
                ("/restored_owner_root", json!(format!("{root}/w/q"))),
                ("/owners/1/owner_root", json!(format!("{RUN_ROOT}/w/p"))),
                (
                    "/owners/1/owner_key_hex",
                    selected["owners"][0]["owner_key_hex"].clone(),
                ),
                (
                    "/capacity_id_hex",
                    json!(hex::encode(
                        crate::pndr_publication::Capacity::S28LocalV1.identity()
                    )),
                ),
                ("/workers/seal/abi", json!(abi("envelope"))),
            ] {
                let mut changed = selected.clone();
                *changed.pointer_mut(pointer).unwrap() = value;
                assert!(verify(&changed).is_err(), "{pointer}");
            }
            for other in ROOTS.into_iter().filter(|other| *other != root) {
                let mut crossed = selected.clone();
                crossed["restored_owner_root"] = json!(format!("{other}/restored/bob"));
                assert!(verify(&crossed).is_err());
                let mut crossed = selected.clone();
                crossed["owners"][1]["endpoint_root"] = json!(format!("{other}/q"));
                assert!(verify(&crossed).is_err());
            }
        }
        assert!(!is_fixture_root(std::path::Path::new(&format!(
            "{RUN_ROOT}/."
        ))));
        assert!(!is_fixture_root(std::path::Path::new(&format!(
            "{RUN_ROOT}//"
        ))));
        assert!(verify(&binding(crate::pndr_nam_s10_binding::RUN_ROOT)).is_err());
        assert!(verify(&binding(crate::pndr_dpos_s06_binding::RUN_ROOT)).is_err());
        for refused in [
            "r18",
            "p2",
            "r1-copy",
            "preflight-02",
            "preflight-03",
            "preflight-04",
            "preflight-05",
            "preflight-06",
            "cold-05",
            "run-02",
            "run-03",
            "run-04",
        ] {
            let root = format!(
                "{}/{}",
                std::path::Path::new(RUN_ROOT).parent().unwrap().display(),
                refused
            );
            assert!(verify(&binding(&root)).is_err());
            assert!(!is_fixture_root(std::path::Path::new(&root)));
        }
    }
}
