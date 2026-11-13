//! Closed unfunded onboarding fixture routing. Paths select DATA, never service,
//! recovery, writer or payment authority.
pub use crate::pndr_s28_grant::WalletW06S10Route as Route;
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const ROUTES: [Route; 2] = crate::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES;
pub const SCHEMA: &str = "cec-wallet-w06-w10-s10-binding-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-wallet-w06-w10-s10-local-network-authorization-v1";
pub const HISTORY_SCHEMA: &str = "cec-wallet-w06-w10-s10-history-source-v1";
pub const PRIMARY_PROFILE: &str = ROUTES[0].profile;
pub const REPLACEMENT_PROFILE: &str = ROUTES[1].profile;
pub fn for_root(root: &Path) -> Option<Route> {
    ROUTES
        .into_iter()
        .find(|r| root.as_os_str() == Path::new(r.root).as_os_str())
}
pub fn for_profile(profile: &str) -> Option<Route> {
    ROUTES.into_iter().find(|r| profile == r.profile)
}
pub fn is_fixture_root(root: &Path) -> bool {
    for_root(root).is_some()
}
pub fn restored_owner_root(root: &Path) -> Option<PathBuf> {
    for_root(root).map(|r| r.restored.into())
}
pub fn is_authority_root(path: &Path) -> bool {
    ROUTES.into_iter().any(|r| {
        path.as_os_str() == Path::new(r.owner).as_os_str()
            || path.as_os_str() == Path::new(r.root).join("p").as_os_str()
    })
}
pub fn verify(value: &Value) -> Result<Binding> {
    let route = ROUTES
        .into_iter()
        .find(|r| value["restored_owner_root"] == r.restored)
        .ok_or(Error::InvalidAuthorization)?;
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    if fields
        .remove("schema_version")
        .as_ref()
        .and_then(Value::as_str)
        != Some(SCHEMA)
        || fields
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
        json!({"schema_version":SCHEMA,"restored_owner_root":r.restored,
            "capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[{"owner":"alice","owner_key_hex":hex::encode([1;32]),"owner_root":r.owner,
                "endpoint_root":format!("{}/p",r.root)}],
            "workers":ROLES.into_iter().enumerate().map(|(i,n)|(n.to_owned(),json!({
                "path":format!("/immutable/{n}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(n)})))
                .collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn closed_s10_original_setup_routes_refuse_crossed_and_recovery_scopes() {
        for r in ROUTES {
            let value = data(r);
            assert!(verify(&value).is_ok());
            assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
            assert!(crate::pndr_dpos_s06_binding::is_fixture_root(Path::new(
                r.root
            )));
            assert!(!crate::pndr_dpos_s06_binding::is_fixture_root(
                &Path::new(r.root).join("child")
            ));
            assert_eq!(
                restored_owner_root(Path::new(r.root)),
                Some(PathBuf::from(r.restored))
            );
            for accepted in [Path::new(r.owner).to_owned(), Path::new(r.root).join("p")] {
                assert!(is_authority_root(&accepted));
            }
            for denied in [
                PathBuf::from(r.root),
                PathBuf::from(r.restored),
                Path::new(r.owner).join("child"),
                Path::new(r.root).join("p/."),
                Path::new(r.root).join("source/./account"),
            ] {
                assert!(!is_authority_root(&denied));
            }
            for (pointer, replacement) in [
                (
                    "/schema_version",
                    json!("cec-wallet-w06-w10-s07r1-binding-v1"),
                ),
                ("/owners/0/owner_root", json!(format!("{}/w/p", r.root))),
                ("/owners/0/endpoint_root", json!(format!("{}/q", r.root))),
                ("/workers/archive/abi", json!("wrong")),
                (
                    "/capacity_id_hex",
                    json!(hex::encode(
                        crate::pndr_publication::Capacity::S28LocalV1.identity()
                    )),
                ),
            ] {
                let mut wrong = value.clone();
                *wrong.pointer_mut(pointer).unwrap() = replacement;
                assert!(verify(&wrong).is_err(), "{pointer}");
            }
            for other in ROUTES.into_iter().filter(|o| o.root != r.root) {
                for (pointer, replacement) in [
                    ("/restored_owner_root", json!(other.restored)),
                    ("/owners/0/owner_root", json!(other.owner)),
                    (
                        "/owners/0/endpoint_root",
                        json!(format!("{}/p", other.root)),
                    ),
                ] {
                    let mut wrong = value.clone();
                    *wrong.pointer_mut(pointer).unwrap() = replacement;
                    assert!(verify(&wrong).is_err());
                }
            }
            assert!(!is_fixture_root(&Path::new(r.root).join(".")));
        }
        assert_eq!(crate::pndr_s28_capacity::DposS06Local::EPOCH_BLOCKS, 5);
        assert_eq!(
            crate::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
            12000
        );
    }
}
