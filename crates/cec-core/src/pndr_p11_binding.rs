//! Exact original-owner and separate clean restore destination for P11.
//! Common worker/enrollment grammar remains the maintained P6 primitive.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;
use std::path::PathBuf;

pub const RUN_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01";
pub const RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01/restored/operator";

pub fn verify(value: &Value) -> Result<Binding> {
    let mut original = value.clone();
    let object = original.as_object_mut().ok_or(Error::Malformed)?;
    if object
        .remove("restored_owner_root")
        .and_then(|v| v.as_str().map(str::to_owned))
        .as_deref()
        != Some(RESTORED_OWNER_ROOT)
    {
        return Err(Error::InvalidAuthorization);
    }
    pndr_p6_binding::verify_for(&original, RUN_ROOT, &[("o", "operator", "p")])
}

pub fn restored_owner_root(value: &Value) -> Result<PathBuf> {
    verify(value)?;
    Ok(PathBuf::from(RESTORED_OWNER_ROOT))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn p11_selection_binds_original_owner_separate_destination_and_worker_roles() {
        let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
            "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8 + 10;32]),"abi":abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        let selected = json!({"capacity_id_hex":hex::encode(crate::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o","owner_key_hex":hex::encode([1;32]),
                "owner_root":format!("{RUN_ROOT}/w/operator"),"endpoint_root":format!("{RUN_ROOT}/p")}],
            "restored_owner_root":RESTORED_OWNER_ROOT,"workers":workers});
        assert!(verify(&selected).is_ok());
        assert!(crate::pndr_p9_binding::verify(&selected).is_err());
        for (pointer, replacement) in [
            (
                "/restored_owner_root",
                json!(format!("{RUN_ROOT}/w/operator")),
            ),
            (
                "/restored_owner_root",
                json!(format!("{RUN_ROOT}/restored/./operator")),
            ),
            ("/owners/0/owner_key_hex", json!(hex::encode([0; 32]))),
            ("/owners/0/endpoint_root", json!(format!("{RUN_ROOT}/q"))),
            ("/workers/seal/abi", json!(abi("envelope"))),
            (
                "/workers/seal/sha256_hex",
                selected["workers"]["envelope"]["sha256_hex"].clone(),
            ),
        ] {
            let mut changed = selected.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&changed).is_err(), "{pointer}");
        }
        for foreign_run in ["run-00", "run-02", "run-03", "run-04"] {
            let foreign = std::path::Path::new(RUN_ROOT)
                .parent()
                .unwrap()
                .join(foreign_run);
            for (pointer, replacement) in [
                ("/owners/0/owner_root", json!(foreign.join("w/operator"))),
                ("/owners/0/endpoint_root", json!(foreign.join("p"))),
                (
                    "/restored_owner_root",
                    json!(foreign.join("restored/operator")),
                ),
            ] {
                let mut changed = selected.clone();
                *changed.pointer_mut(pointer).unwrap() = replacement;
                assert!(verify(&changed).is_err(), "{foreign_run} {pointer}");
            }
        }
        assert_ne!(
            crate::pndr_s28_capacity::DposP11Local::identity(),
            crate::pndr_s28_capacity::DposP10Local::identity()
        );
    }
}
