//! Fresh shared-fee owner/worker selection; native admission is checked by its
//! separate exact S10 permit. No retained S09/P6 selection is converted.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-01";

pub const PREFLIGHT_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/preflight-03";
pub fn is_fixture_root(root: &std::path::Path) -> bool {
    [RUN_ROOT, PREFLIGHT_ROOT]
        .into_iter()
        .any(|allowed| root == std::path::Path::new(allowed))
}
pub fn verify(value: &Value) -> Result<Binding> {
    [RUN_ROOT, PREFLIGHT_ROOT]
        .into_iter()
        .find_map(|root| {
            pndr_p6_binding::verify_for_capacity(
                value,
                root,
                &[("alice", "p", "p"), ("bob", "q", "q"), ("carol", "r", "r")],
                crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
            )
            .ok()
        })
        .ok_or(Error::InvalidAuthorization)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn binding(root: &str) -> Value {
        json!({"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn fresh_preflight_and_primary_do_not_share_owner_authority() {
        for root in [RUN_ROOT, PREFLIGHT_ROOT] {
            let selected = binding(root);
            assert!(verify(&selected).is_ok());
            let mut crossed = selected.clone();
            crossed["owners"][1]["owner_root"] = json!(format!(
                "{}/w/q",
                if root == RUN_ROOT {
                    PREFLIGHT_ROOT
                } else {
                    RUN_ROOT
                }
            ));
            assert!(verify(&crossed).is_err());
            let mut foreign = selected.clone();
            foreign["capacity_id_hex"] = json!(hex::encode(
                crate::pndr_publication::Capacity::S28LocalV1.identity()
            ));
            assert!(verify(&foreign).is_err());
        }
        assert!(verify(&binding(crate::pndr_nam_binding::RUN_ROOT)).is_err());
        for suffix in ["preflight-01", "preflight-02", "preflight-04"] {
            let rejected = format!("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/{suffix}");
            assert!(verify(&binding(&rejected)).is_err());
            assert!(!is_fixture_root(std::path::Path::new(&rejected)));
        }
        assert!(!is_fixture_root(std::path::Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-02"
        )));
    }
}
