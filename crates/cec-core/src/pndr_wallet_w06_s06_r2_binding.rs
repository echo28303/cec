//! Closed S06-R2 and S06-R3 fixture routes. Each attempt authenticates a distinct purpose;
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
#[derive(Clone, Copy)]
pub struct Route {
    pub root: &'static str,
    pub owner: &'static str,
    pub restored: &'static str,
    pub profile: &'static str,
    pub authorization: &'static str,
    pub schema: &'static str,
    pub history_schema: &'static str,
}
pub const PRIMARY: Route = Route {
    root: crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[0],
    owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2/a/vault/account",
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2/c/recovered",
    profile: PRIMARY_PROFILE,
    authorization: PRIMARY_AUTHORIZATION_SCHEMA,
    schema: PRIMARY_SCHEMA,
    history_schema: R2_HISTORY_SCHEMA,
};
pub const REPLACEMENT: Route = Route {
    root: crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[1],
    owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3/a/vault/account",
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3/c/recovered",
    profile: REPLACEMENT_PROFILE,
    authorization: REPLACEMENT_AUTHORIZATION_SCHEMA,
    schema: REPLACEMENT_SCHEMA,
    history_schema: R2_HISTORY_SCHEMA,
};
pub const R3: Route = Route {
    root: crate::pndr_s28_grant::WALLET_W06_W10_S06_R3_ROOT,
    owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4/a/vault/account",
    restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4/c/recovered",
    profile: R3_PROFILE,
    authorization: R3_AUTHORIZATION_SCHEMA,
    schema: R3_SCHEMA,
    history_schema: R3_HISTORY_SCHEMA,
};
pub const ROUTES: [Route; 3] = [PRIMARY, REPLACEMENT, R3];
pub fn for_root(root: &Path) -> Option<Route> {
    ROUTES.into_iter().find(|r| root == Path::new(r.root))
}
pub fn for_destination(root: &Path) -> Option<Route> {
    ROUTES.into_iter().find(|r| root == Path::new(r.restored))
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
        path == Path::new(r.owner)
            || path == Path::new(r.restored)
            || path == Path::new(r.root).join("p")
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
