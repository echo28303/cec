//! Closed S06-R2, S06-R3 and S06-R4 and S06-R5 fixture routes. Each attempt authenticates a distinct purpose;
//! path selection alone never supplies current writer or monetary authority.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, ROLES, abi};
use serde_json::Value;
use std::path::{Path, PathBuf};
pub const PRIMARY_PROFILE: &str = "wallet-w06-w10-s06-r2-primary-local-v1";
pub const REPLACEMENT_PROFILE: &str = "wallet-w06-w10-s06-r2-replacement-local-v1";
pub const PRIMARY_AUTHORIZATION_SCHEMA: &str =
    "cec-wallet-w06-w10-s06-r2-primary-local-network-authorization-v1";
pub const REPLACEMENT_AUTHORIZATION_SCHEMA: &str =
    "cec-wallet-w06-w10-s06-r2-replacement-local-network-authorization-v1";
pub const PRIMARY_SCHEMA: &str = "cec-wallet-w06-w10-s06-r2-primary-binding-v1";
pub const REPLACEMENT_SCHEMA: &str = "cec-wallet-w06-w10-s06-r2-replacement-binding-v1";
pub const R3_PROFILE: &str = "wallet-w06-w10-s06-r3-local-v1";
pub const R3_AUTHORIZATION_SCHEMA: &str =
    "cec-wallet-w06-w10-s06-r3-local-network-authorization-v1";
pub const R3_SCHEMA: &str = "cec-wallet-w06-w10-s06-r3-binding-v1";
pub const R2_HISTORY_SCHEMA: &str = "cec-wallet-w06-w10-s06-r2-history-source-v1";
pub const R3_HISTORY_SCHEMA: &str = "cec-wallet-w06-w10-s06-r3-history-source-v1";
pub use crate::pndr_s28_grant::WalletW06Route as Route;
pub const R4_ROUTES: [Route; 3] = crate::pndr_s28_grant::WALLET_W06_W10_S06_R4_ROUTES;
pub const R4_PRIMARY: Route = R4_ROUTES[0];
pub const R4_REPLACEMENT: Route = R4_ROUTES[1];
pub const R4_FINAL: Route = R4_ROUTES[2];
pub const R4_PRIMARY_PROFILE: &str = R4_PRIMARY.profile;
pub const R4_REPLACEMENT_PROFILE: &str = R4_REPLACEMENT.profile;
pub const R4_FINAL_PROFILE: &str = R4_FINAL.profile;
pub const R4_PRIMARY_AUTHORIZATION_SCHEMA: &str = R4_PRIMARY.authorization;
pub const R4_REPLACEMENT_AUTHORIZATION_SCHEMA: &str = R4_REPLACEMENT.authorization;
pub const R4_FINAL_AUTHORIZATION_SCHEMA: &str = R4_FINAL.authorization;
pub const R4_PRIMARY_SCHEMA: &str = R4_PRIMARY.schema;
pub const R4_REPLACEMENT_SCHEMA: &str = R4_REPLACEMENT.schema;
pub const R4_FINAL_SCHEMA: &str = R4_FINAL.schema;
pub const R4_HISTORY_SCHEMA: &str = R4_PRIMARY.history_schema;
pub const R5_ROUTES: [Route; 3] = crate::pndr_s28_grant::WALLET_W06_W10_S06_R5_ROUTES;
pub const R5_PRIMARY: Route = R5_ROUTES[0];
pub const R5_REPLACEMENT: Route = R5_ROUTES[1];
pub const R5_FINAL: Route = R5_ROUTES[2];
pub const R5_PRIMARY_PROFILE: &str = R5_PRIMARY.profile;
pub const R5_REPLACEMENT_PROFILE: &str = R5_REPLACEMENT.profile;
pub const R5_FINAL_PROFILE: &str = R5_FINAL.profile;
pub const R5_PRIMARY_AUTHORIZATION_SCHEMA: &str = R5_PRIMARY.authorization;
pub const R5_REPLACEMENT_AUTHORIZATION_SCHEMA: &str = R5_REPLACEMENT.authorization;
pub const R5_FINAL_AUTHORIZATION_SCHEMA: &str = R5_FINAL.authorization;
pub const R5_PRIMARY_SCHEMA: &str = R5_PRIMARY.schema;
pub const R5_REPLACEMENT_SCHEMA: &str = R5_REPLACEMENT.schema;
pub const R5_FINAL_SCHEMA: &str = R5_FINAL.schema;
pub const R5_HISTORY_SCHEMA: &str = R5_PRIMARY.history_schema;
pub const PRIMARY: Route = Route {
    root: crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[0],
    owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2/a/vault/account",
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2/c/recovered",
    profile: PRIMARY_PROFILE,
    authorization: PRIMARY_AUTHORIZATION_SCHEMA,
    schema: PRIMARY_SCHEMA,
    history_schema: R2_HISTORY_SCHEMA,
    protected_root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2/protected-worker",
    stale_schema: "cec-pndr-wallet-w06-s06-r2-primary-stale-writer-request-v1",
};
pub const REPLACEMENT: Route = Route {
    root: crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[1],
    owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3/a/vault/account",
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3/c/recovered",
    profile: REPLACEMENT_PROFILE,
    authorization: REPLACEMENT_AUTHORIZATION_SCHEMA,
    schema: REPLACEMENT_SCHEMA,
    history_schema: R2_HISTORY_SCHEMA,
    protected_root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3/protected-worker",
    stale_schema: "cec-pndr-wallet-w06-s06-r2-replacement-stale-writer-request-v1",
};
pub const R3: Route = Route {
    root: crate::pndr_s28_grant::WALLET_W06_W10_S06_R3_ROOT,
    owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4/a/vault/account",
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4/c/recovered",
    profile: R3_PROFILE,
    authorization: R3_AUTHORIZATION_SCHEMA,
    schema: R3_SCHEMA,
    history_schema: R3_HISTORY_SCHEMA,
    protected_root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4/protected-worker",
    stale_schema: "cec-pndr-wallet-w06-s06-r3-stale-writer-request-v1",
};
pub const ROUTES: [Route; 9] = [PRIMARY, REPLACEMENT, R3, R4_PRIMARY, R4_REPLACEMENT, R4_FINAL, R5_PRIMARY, R5_REPLACEMENT, R5_FINAL];
pub fn for_root(root: &Path) -> Option<Route> {
    ROUTES.into_iter().find(|r| root.as_os_str() == Path::new(r.root).as_os_str())
}
pub fn for_destination(root: &Path) -> Option<Route> {
    ROUTES.into_iter().find(|r| root.as_os_str() == Path::new(r.restored).as_os_str())
}
pub fn for_profile(profile: &str) -> Option<Route> {
    ROUTES.into_iter().find(|r| profile == r.profile)
}
pub fn for_authorization(schema: &str) -> Option<Route> {
    ROUTES.into_iter().find(|r| schema == r.authorization)
}
pub fn is_fixture_root(root: &Path) -> bool {
    for_root(root).is_some()
}
pub fn is_authority_root(path: &Path) -> bool {
    ROUTES.into_iter().any(|r| {
        path.as_os_str() == Path::new(r.owner).as_os_str()
            || path.as_os_str() == Path::new(r.restored).as_os_str()
            || path.as_os_str() == Path::new(r.root).join("p").as_os_str()
    })
}
pub fn restored_owner_root(root: &Path) -> Option<PathBuf> {
    for_root(root).map(|r| PathBuf::from(r.restored))
}
pub fn verify_manifest(value: &Value) -> Result<Binding> {
    let route = for_authorization(value["schema_version"].as_str().ok_or(Error::Malformed)?)
        .ok_or(Error::InvalidAuthorization)?;
    if value["pndr_binding"]["schema_version"] != route.schema {
        return Err(Error::InvalidAuthorization);
    }
    verify(&value["pndr_binding"])
}
pub fn verify(value: &Value) -> Result<Binding> {
    let route = ROUTES
        .into_iter()
        .find(|r| value["schema_version"] == r.schema)
        .ok_or(Error::InvalidAuthorization)?;
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    fields.remove("schema_version");
    if fields
        .remove("restored_owner_root")
        .as_ref()
        .and_then(Value::as_str)
        != Some(route.restored)
    {
        return Err(Error::InvalidAuthorization);
    }
    let owners = original["owners"].as_array_mut().ok_or(Error::Malformed)?;
    if owners.len() != 1 || owners[0]["owner_root"] != route.owner {
        return Err(Error::InvalidAuthorization);
    }
    owners[0]["owner_root"] = serde_json::json!(Path::new(route.root).join("w/p"));
    let mut binding = pndr_p6_binding::verify_for_capacity(
        &original,
        route.root,
        &[("alice", "p", "p")],
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    binding.owners[0].owner_root = route.owner.into();
    Ok(binding)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn data(r: Route) -> Value {
        json!({"schema_version":r.schema,"restored_owner_root":r.restored,"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),"owners":[{"owner":"alice","owner_key_hex":hex::encode([1;32]),"owner_root":r.owner,"endpoint_root":format!("{}/p",r.root)}],"workers":ROLES.into_iter().enumerate().map(|(i,n)|(n.to_owned(),json!({"path":format!("/immutable/{n}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(n)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn r4_shared_routes_preserve_closed_native_and_translated_geometry() {
        for route in R4_ROUTES.into_iter().chain(R5_ROUTES) {
            let root = Path::new(route.root);
            assert_eq!(root.join("a/vault/account"), Path::new(route.owner));
            assert_eq!(root.join("c/recovered"), Path::new(route.restored));
            assert_eq!(root.join("protected-worker"), Path::new(route.protected_root));
            assert_eq!(for_profile(route.profile).unwrap().root, route.root);
            assert_eq!(for_authorization(route.authorization).unwrap().root, route.root);
            assert_eq!(for_destination(Path::new(route.restored)).unwrap().root, route.root);
            assert!(is_authority_root(Path::new(route.owner)));
            assert!(is_authority_root(Path::new(route.restored)));
            assert!(is_authority_root(&root.join("p")));
            assert!(!is_authority_root(Path::new(route.protected_root)));
            assert!(!is_fixture_root(&root.join(".")));
            let manifest = json!({"schema_version": route.authorization, "pndr_binding": data(route)});
            assert!(verify_manifest(&manifest).is_ok());
            for (field, wrong) in [
                ("abi", json!("wrong-role-abi")),
                ("sha256_hex", json!(hex::encode([0; 32]))),
            ] {
                let mut changed = manifest.clone();
                changed["pndr_binding"]["workers"][ROLES[0]][field] = wrong;
                assert!(verify_manifest(&changed).is_err());
            }
            for other in ROUTES.into_iter().filter(|other| other.root != route.root) {
                let mut crossed = manifest.clone();
                crossed["schema_version"] = other.authorization.into();
                assert!(verify_manifest(&crossed).is_err());
            }
        }
        assert!(for_root(&Path::new(R4_PRIMARY.root).parent().unwrap().join("w6s11")).is_none());
    }
    #[test]
    fn separate_attempts_refuse_mixed_and_neighbor_paths() {
        for r in ROUTES {
            let v = data(r);
            assert!(verify(&v).is_ok());
            assert!(crate::pndr_wallet_w06_s06_binding::verify(&v).is_err());
            for other in ROUTES {
                if other.root == r.root {
                    continue;
                }
                for (p, x) in [
                    ("/schema_version", json!(other.schema)),
                    ("/restored_owner_root", json!(other.restored)),
                    ("/owners/0/owner_root", json!(other.owner)),
                    (
                        "/owners/0/endpoint_root",
                        json!(format!("{}/p", other.root)),
                    ),
                ] {
                    let mut mixed = v.clone();
                    *mixed.pointer_mut(p).unwrap() = x;
                    assert!(verify(&mixed).is_err());
                }
            }
            assert!(!is_authority_root(&Path::new(r.owner).join("child")));
            assert!(!is_authority_root(&PathBuf::from(format!(
                "{}-other/p",
                r.root
            ))));
            assert!(!is_fixture_root(Path::new(
                crate::pndr_wallet_w06_s06_binding::RUN_ROOT
            )));
        }
    }
}
