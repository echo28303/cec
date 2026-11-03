//! Exact original-owner selection for the prospective P9 commission-Reserve run.
//! Reuses the canonical role grammar without opening I5 or P6 owner roots.
use crate::{Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;

pub const RUN_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P9/run-01";

pub fn verify(value: &Value) -> Result<Binding> {
    pndr_p6_binding::verify_for(value, RUN_ROOT, &[("o", "operator", "p")])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn selected() -> Value {
        let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
            "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8 + 10;32]),"abi":abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        json!({"capacity_id_hex":hex::encode(crate::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o","owner_key_hex":hex::encode([1;32]),
                "owner_root":format!("{RUN_ROOT}/w/operator"),"endpoint_root":format!("{RUN_ROOT}/p")}],
            "workers":workers})
    }
    #[test]
    fn p9_selection_is_one_original_owner_and_keeps_capacity_and_seal_open_separate() {
        let original = selected();
        assert!(verify(&original).is_ok());
        assert!(pndr_p6_binding::verify(&original).is_err());
        for (pointer, replacement) in [
            (
                "/capacity_id_hex",
                json!(hex::encode(
                    crate::pndr_s28_capacity::DposP9Local::identity()
                )),
            ),
            ("/owners/0/owner", json!("s")),
            (
                "/owners/0/owner_root",
                json!(format!("{}/w/sender", pndr_p6_binding::RUN_ROOT)),
            ),
            ("/owners/0/endpoint_root", json!(format!("{RUN_ROOT}/q"))),
            ("/workers/seal/abi", json!(abi("envelope"))),
            (
                "/workers/seal/sha256_hex",
                original["workers"]["envelope"]["sha256_hex"].clone(),
            ),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&changed).is_err(), "{pointer}");
        }
        let mut changed = original;
        let owner = changed["owners"][0].clone();
        changed["owners"].as_array_mut().unwrap().push(owner);
        assert!(verify(&changed).is_err());
    }
}
