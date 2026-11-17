//! Exact fresh S18-P2 owner and stable validator selection. No effect authority.
pub use crate::pndr_s28_grant::SWAPS_S18_ROOTS as ROOTS;
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, Worker};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};
pub const RUN_ROOT: &str = ROOTS[0];
pub const RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r2/restored/bob";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub root: &'static str,
    pub restored: &'static str,
}
pub const PRIMARY: Route = Route {
    root: RUN_ROOT,
    restored: RESTORED_OWNER_ROOT,
};
pub const FRESH_R3: Route = Route {
    root: ROOTS[1],
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r3/restored/bob",
};
pub const ROUTES: [Route; 2] = [PRIMARY, FRESH_R3];
pub const PROFILE: &str = "cec-swaps-s18-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-swaps-s18-local-network-authorization-v1";
pub const ROLES: [&str; 8] = crate::pndr_swaps_s07_binding::ROLES;
pub fn abi(role: &str) -> Option<&'static str> {
    crate::pndr_swaps_s07_binding::abi(role)
}
pub fn is_fixture_root(root: &Path) -> bool {
    for_root(root).is_some()
}
pub fn for_root(root: &Path) -> Option<Route> {
    ROUTES
        .into_iter()
        .find(|route| root.as_os_str() == Path::new(route.root).as_os_str())
}
pub fn for_restored(restored: &Path) -> Option<Route> {
    ROUTES
        .into_iter()
        .find(|route| restored.as_os_str() == Path::new(route.restored).as_os_str())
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
    verify_selected(value).map(|(_, binding)| binding)
}
/// Select a named route only after authenticating the entire original binding.
/// The first owner path selects a candidate; it is not authorization by itself.
pub fn route_for_binding(value: &Value) -> Result<Route> {
    verify_selected(value).map(|(route, _)| route)
}
fn verify_selected(value: &Value) -> Result<(Route, Binding)> {
    let first = value["owners"]
        .as_array()
        .and_then(|owners| owners.first())
        .and_then(|owner| owner["owner_root"].as_str())
        .ok_or(Error::Malformed)?;
    let route = ROUTES
        .into_iter()
        .find(|route| {
            Path::new(first).as_os_str() == Path::new(route.root).join("w/p/account").as_os_str()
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
        route.root,
        &[
            ("alice", "p/account", "p"),
            ("bob", "q/account", "q"),
            ("carol", "r/account", "r"),
            ("validator3", "validator3/account", "validator3"),
        ],
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    if binding.owners[..3]
        .iter()
        .any(|owner| validators.contains(&owner.owner_key))
        || binding.owners[3].owner_key != validators[3]
    {
        return Err(Error::InvalidAuthorization);
    }
    binding.workers.insert("escrow".into(), escrow);
    Ok((route, binding))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn selected(root: &str) -> Value {
        json!({"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "validator_keys_hex":([4u8,5,6,7]).map(|i|hex::encode([i;32])),
            "owners": ([("alice","p"),("bob","q"),("carol","r"),("validator3","validator3")]).into_iter().enumerate().map(|(i,(owner,role))|
                json!({"owner":owner,"owner_key_hex":hex::encode([if i==3 {7} else {i as u8+1};32]),"owner_root":format!("{root}/w/{role}/account"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn fresh_s18_actor_validator_custody_and_capacity_are_exact() {
        let value = selected(RUN_ROOT);
        let checked = verify(&value).unwrap();
        assert_eq!(checked.workers.len(), 8);
        assert_eq!(checked.owners.len(), 4);
        assert_eq!(
            checked.owners[3].owner_key,
            validator_keys(&value).unwrap()[3]
        );
        assert!(crate::pndr_swaps_s09_binding::verify(&value).is_err());
        assert!(crate::pndr_swaps_s07_binding::verify(&value).is_err());
        assert!(crate::pndr_swaps_s08_binding::verify(&value).is_err());
        for root in [
            format!("{RUN_ROOT}/."),
            format!("{RUN_ROOT}/"),
            RUN_ROOT.replace("/r2", "/r1"),
            RUN_ROOT.replace("/r2", "/r4"),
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
            ("/owners/3/owner_key_hex", json!(hex::encode([8; 32]))),
            ("/owners/3/endpoint_root", json!(format!("{RUN_ROOT}/r"))),
        ] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&bad).is_err(), "{pointer}");
        }
        for actor in 0..3 {
            let mut bad = value.clone();
            bad["validator_keys_hex"][0] = bad["owners"][actor]["owner_key_hex"].clone();
            assert!(verify(&bad).is_err());
        }
        let mut bad = value.clone();
        bad["owners"].as_array_mut().unwrap().pop();
        assert!(verify(&bad).is_err());
        let mut bad = value;
        bad["restored_owner_root"] = json!(format!("{RUN_ROOT}/restored/bob"));
        assert!(verify(&bad).is_err());
    }

    #[test]
    fn named_s18_routes_require_one_complete_exact_binding() {
        assert_eq!(PRIMARY.root, RUN_ROOT);
        assert_eq!(PRIMARY.restored, RESTORED_OWNER_ROOT);
        for route in ROUTES {
            assert_eq!(for_root(Path::new(route.root)), Some(route));
            assert_eq!(for_restored(Path::new(route.restored)), Some(route));
            assert!(is_fixture_root(Path::new(route.root)));
            let value = selected(route.root);
            assert_eq!(route_for_binding(&value).unwrap(), route);
            let binding = verify(&value).unwrap();
            assert_eq!(binding.workers.len(), 8);
            assert_eq!(binding.owners.len(), 4);
            for owner in &binding.owners {
                assert!(owner.owner_root.starts_with(route.root));
                assert!(owner.endpoint_root.starts_with(route.root));
            }
            let other = ROUTES.into_iter().find(|other| *other != route).unwrap();
            let foreign = selected(other.root);
            for owner in 0..4 {
                for field in ["owner_root", "endpoint_root"] {
                    let mut crossed = value.clone();
                    crossed["owners"][owner][field] = foreign["owners"][owner][field].clone();
                    assert!(verify(&crossed).is_err());
                    assert!(route_for_binding(&crossed).is_err());
                }
            }
            for (pointer, replacement) in [
                ("/workers/escrow/sha256_hex", json!(hex::encode([0; 32]))),
                ("/workers/provider/abi", json!(abi("contact"))),
                ("/validator_keys_hex/3", json!(hex::encode([8; 32]))),
                ("/owners/0/owner", json!("bob")),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert!(route_for_binding(&bad).is_err(), "{pointer}");
            }
            for root in [format!("{}/", route.root), format!("{}/.", route.root)] {
                assert_eq!(for_root(Path::new(&root)), None);
                assert!(route_for_binding(&selected(&root)).is_err());
            }
            for restored in [
                format!("{}/", route.restored),
                format!("{}/.", route.restored),
                format!("{}/restored/../restored/bob", route.root),
            ] {
                assert_eq!(for_restored(Path::new(&restored)), None);
            }
        }
        for suffix in ["r1", "r4"] {
            let root = Path::new(RUN_ROOT).with_file_name(suffix);
            assert_eq!(for_root(&root), None);
            assert_eq!(for_restored(&root.join("restored/bob")), None);
            assert!(route_for_binding(&selected(root.to_str().unwrap())).is_err());
        }
    }
}
