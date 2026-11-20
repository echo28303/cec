//! Closed current NAM recovery selection, authenticated by the original kit.
//! The independent native permit remains responsible for chain authorization.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";
pub const RESTORED_OWNER_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01/restored/bob";

pub fn verify(value: &Value) -> Result<Binding> {
    let mut original = value.clone();
    let object = original.as_object_mut().ok_or(Error::Malformed)?;
    let restored = object
        .remove("restored_owner_root")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or(Error::InvalidAuthorization)?;
    let run = if restored == RESTORED_OWNER_ROOT {
        RUN_ROOT
    } else {
        crate::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS
            .into_iter()
            .find(|root| restored == format!("{root}/restored/bob"))
            .ok_or(Error::InvalidAuthorization)?
    };

    pndr_p6_binding::verify_for_capacity(
        &original,
        run,
        &[("alice", "p", "p"), ("bob", "q", "q"), ("carol", "r", "r")],
        crate::pndr_publication::Capacity::S28LocalV1.identity(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn nam_recovery_selection_is_separate_from_dpos_and_exact() {
        let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
            "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8 + 10;32]),"abi":abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        let owners = [("alice","p"),("bob","q"),("carol","r")].into_iter().enumerate().map(|(i,(owner,role))| json!({
            "owner":owner,"owner_key_hex":hex::encode([i as u8 + 1;32]),
            "owner_root":format!("{RUN_ROOT}/w/{role}"),"endpoint_root":format!("{RUN_ROOT}/{role}")
        })).collect::<Vec<_>>();
        let selected = json!({"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::S28LocalV1.identity()),
            "owners":owners,"workers":workers,"restored_owner_root":RESTORED_OWNER_ROOT});
        assert!(verify(&selected).is_ok());
        assert!(crate::pndr_p11_binding::verify(&selected).is_err());
        for (pointer, replacement) in [
            ("/restored_owner_root", json!(format!("{RUN_ROOT}/w/q"))),
            ("/owners/1/endpoint_root", json!(format!("{RUN_ROOT}/p"))),
            (
                "/owners/1/owner_key_hex",
                selected["owners"][0]["owner_key_hex"].clone(),
            ),
            (
                "/capacity_id_hex",
                json!(hex::encode(
                    crate::pndr_publication::Capacity::DposI5LocalV1.identity()
                )),
            ),
            ("/workers/seal/abi", json!(abi("envelope"))),
        ] {
            let mut changed = selected.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&changed).is_err(), "{pointer}");
        }
    }
}
