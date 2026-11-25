//! Exact fresh S09 offer/bootstrap owner selection. The buyer is independent of
//! all four validator beneficiaries; this binding never supplies effect authority.
pub use crate::pndr_s28_grant::{GUI_S09_ROOT, SWAPS_S09_ROOTS as ROOTS, W21_S09_ROOT};
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, Worker};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};
pub const RUN_ROOT: &str = ROOTS[0];
pub const AUTHORIZATION_SCHEMA: &str = "cec-swaps-s09-local-network-authorization-v1";
pub const ROLES: [&str; 8] = crate::pndr_swaps_s07_binding::ROLES;
pub fn abi(role: &str) -> Option<&'static str> {
    crate::pndr_swaps_s07_binding::abi(role)
}
pub fn is_fixture_root(root: &Path) -> bool {
    ROOTS
        .iter()
        .any(|selected| root.as_os_str() == Path::new(selected).as_os_str())
}
/// The two selected protected-native wallet fixtures. Each native admission
/// still authenticates the signed owner binding and the exact selected account.
pub fn native_wallet_owner_root(directory: &Path) -> Option<&'static str> {
    [W21_S09_ROOT, GUI_S09_ROOT].into_iter().find(|root| {
        ["p", "q", "r"].into_iter().any(|role| {
            directory.as_os_str()
                == Path::new(root)
                    .join("w")
                    .join(role)
                    .join("account")
                    .as_os_str()
        })
    })
}
pub fn validator_keys(value: &Value) -> Result<[[u8; 32]; 4]> {
    let values = value["validator_keys_hex"]
        .as_array()
        .ok_or(Error::Malformed)?;
    if values.len() != 4 {
        return Err(Error::InvalidAuthorization);
    }
    let mut keys = Vec::new();
    let mut unique = BTreeSet::new();
    for value in values {
        let text = value.as_str().ok_or(Error::Malformed)?;
        let key: [u8; 32] = hex::decode(text)
            .map_err(|_| Error::Malformed)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        if key == [0; 32] || hex::encode(key) != text || !unique.insert(key) {
            return Err(Error::InvalidAuthorization);
        }
        keys.push(key);
    }
    keys.try_into().map_err(|_| Error::Malformed)
}
pub fn verify(value: &Value) -> Result<Binding> {
    let first_owner = value["owners"]
        .as_array()
        .and_then(|owners| owners.first())
        .and_then(|owner| owner["owner_root"].as_str())
        .ok_or(Error::Malformed)?;
    let root = ROOTS
        .into_iter()
        .find(|root| {
            Path::new(first_owner).as_os_str()
                == Path::new(root).join("w/p/account").as_os_str()
        })
        .ok_or(Error::InvalidAuthorization)?;
    let validators = validator_keys(value)?;
    let mut original = value.clone();
    original
        .as_object_mut()
        .ok_or(Error::Malformed)?
        .remove("validator_keys_hex");
    let escrow = original
        .get_mut("workers")
        .and_then(Value::as_object_mut)
        .and_then(|workers| workers.remove("escrow"))
        .ok_or(Error::InvalidAuthorization)?;
    let escrow =
        pndr_p6_binding::verify_worker(&escrow, abi("escrow").ok_or(Error::InvalidAuthorization)?)?;
    let mut binding = pndr_p6_binding::verify_for_capacity(
        &original,
        root,
        &[
            ("alice", "p/account", "p"),
            ("bob", "q/account", "q"),
            ("carol", "r/account", "r"),
        ],
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    if validators.contains(&binding.owners[1].owner_key) {
        return Err(Error::InvalidAuthorization);
    }
    binding.workers.insert("escrow".into(), escrow);
    Ok(binding)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn selected(root: &str) -> Value {
        json!({"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "validator_keys_hex":([1u8,4,3,5]).map(|i|hex::encode([i;32])),
            "owners": ([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),"owner_root":format!("{root}/w/{role}/account"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn fresh_s09_buyer_root_capacity_and_artifacts_are_exact() {
        let value = selected(RUN_ROOT);
        assert_eq!(verify(&value).unwrap().workers.len(), 8);
        let wallet_route = selected(W21_S09_ROOT);
        assert_eq!(verify(&wallet_route).unwrap().workers.len(), 8);
        let desktop = selected(GUI_S09_ROOT);
        assert_eq!(
            verify(&desktop).unwrap().owners[1].owner_root,
            Path::new(GUI_S09_ROOT).join("w/q/account")
        );
        assert_eq!(
            native_wallet_owner_root(&Path::new(GUI_S09_ROOT).join("w/q/account")),
            Some(GUI_S09_ROOT)
        );
        assert_eq!(
            native_wallet_owner_root(&Path::new(GUI_S09_ROOT).join("w/q/./account")),
            None
        );
        let mut crossed = wallet_route;
        crossed["owners"][1]["endpoint_root"] = json!(format!("{RUN_ROOT}/q"));
        assert!(verify(&crossed).is_err());
        assert!(crate::pndr_swaps_s07_binding::verify(&value).is_err());
        assert!(crate::pndr_swaps_s08_binding::verify(&value).is_err());
        for root in [
            format!("{RUN_ROOT}/."),
            format!("{RUN_ROOT}/"),
            RUN_ROOT.replace("/r1", "/r2"),
            W21_S09_ROOT.replace("/s09-v1", "/s09-v2"),
            format!("{W21_S09_ROOT}/."),
            GUI_S09_ROOT.replace("/r1", "/r2"),
            crate::pndr_swaps_s07_binding::RUN_ROOT.into(),
            crate::pndr_swaps_s08_binding::RUN_ROOT.into(),
        ] {
            assert!(!is_fixture_root(Path::new(&root)));
            assert!(verify(&selected(&root)).is_err());
        }
        for (pointer, replacement) in [
            ("/validator_keys_hex/1", json!(hex::encode([2; 32]))),
            ("/validator_keys_hex/1", json!(hex::encode([1; 32]))),
            ("/workers/escrow/sha256_hex", json!(hex::encode([0; 32]))),
            ("/workers/escrow/abi", json!(abi("contact"))),
            ("/workers/escrow/path", json!("/immutable/./escrow")),
            (
                "/capacity_id_hex",
                json!(hex::encode(
                    crate::pndr_publication::Capacity::S28LocalV1.identity()
                )),
            ),
            ("/owners/1/endpoint_root", json!(format!("{RUN_ROOT}/p"))),
        ] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&bad).is_err(), "{pointer}");
        }
        let mut bad = value;
        bad["restored_owner_root"] = json!(format!("{RUN_ROOT}/restored/bob"));
        assert!(verify(&bad).is_err());
    }
}
