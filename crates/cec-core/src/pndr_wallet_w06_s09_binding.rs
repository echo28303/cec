//! Closed historical S09 and independent R2 recovered-writer fixture purposes. Paths select DATA only;
//! current enrollment, custody, history, FENCE and dispatch checks remain owning.
pub use crate::pndr_s28_grant::WalletW06S09Route as Route;
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, ROLES, abi};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

pub const ROUTES: [Route; 5] = crate::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES;
pub const PRIMARY: Route = ROUTES[0];
pub const REPLACEMENT: Route = ROUTES[1];
pub const FINAL: Route = ROUTES[2];
pub const R2_PRIMARY: Route = ROUTES[3];
pub const R2_REPLACEMENT: Route = ROUTES[4];
pub const R2_ROUTES: [Route; 2] = [R2_PRIMARY, R2_REPLACEMENT];
pub fn is_r2_root(root: &Path) -> bool {
    R2_ROUTES
        .into_iter()
        .any(|route| root == Path::new(route.root))
}
pub fn artifact_schema(root: &Path) -> Option<&'static str> {
    for_root(root).map(|_| {
        if is_r2_root(root) {
            "cec-wallet-w06-w10-s09-r2-artifacts-v1"
        } else {
            "cec-wallet-w06-w10-s09-artifacts-v1"
        }
    })
}
pub const PRIMARY_PROFILE: &str = PRIMARY.profile;
pub const REPLACEMENT_PROFILE: &str = REPLACEMENT.profile;
pub const FINAL_PROFILE: &str = FINAL.profile;
pub const PRIMARY_AUTHORIZATION_SCHEMA: &str = PRIMARY.authorization;
pub const REPLACEMENT_AUTHORIZATION_SCHEMA: &str = REPLACEMENT.authorization;
pub const FINAL_AUTHORIZATION_SCHEMA: &str = FINAL.authorization;
pub const PRIMARY_SCHEMA: &str = PRIMARY.schema;
pub const REPLACEMENT_SCHEMA: &str = REPLACEMENT.schema;
pub const FINAL_SCHEMA: &str = FINAL.schema;
pub const PRIMARY_HISTORY_SCHEMA: &str = PRIMARY.history_schema;
pub const REPLACEMENT_HISTORY_SCHEMA: &str = REPLACEMENT.history_schema;
pub const FINAL_HISTORY_SCHEMA: &str = FINAL.history_schema;
pub const R2_PRIMARY_PROFILE: &str = R2_PRIMARY.profile;
pub const R2_PRIMARY_AUTHORIZATION_SCHEMA: &str = R2_PRIMARY.authorization;
pub const R2_PRIMARY_SCHEMA: &str = R2_PRIMARY.schema;
pub const R2_PRIMARY_HISTORY_SCHEMA: &str = R2_PRIMARY.history_schema;
pub const R2_REPLACEMENT_PROFILE: &str = R2_REPLACEMENT.profile;
pub const R2_REPLACEMENT_AUTHORIZATION_SCHEMA: &str = R2_REPLACEMENT.authorization;
pub const R2_REPLACEMENT_SCHEMA: &str = R2_REPLACEMENT.schema;
pub const R2_REPLACEMENT_HISTORY_SCHEMA: &str = R2_REPLACEMENT.history_schema;

fn exact(path: &Path) -> bool {
    path.is_absolute()
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
        && !path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
}
pub fn for_root(root: &Path) -> Option<Route> {
    ROUTES
        .into_iter()
        .find(|r| root.as_os_str() == Path::new(r.root).as_os_str())
}
pub fn for_destination(path: &Path) -> Option<Route> {
    ROUTES
        .into_iter()
        .find(|r| path.as_os_str() == Path::new(r.restored).as_os_str())
}
pub fn for_profile(profile: &str) -> Option<Route> {
    ROUTES.into_iter().find(|r| profile == r.profile)
}
pub fn for_authorization(schema: &str) -> Option<Route> {
    ROUTES.into_iter().find(|r| schema == r.authorization)
}
pub fn for_schema(schema: &str) -> Option<Route> {
    ROUTES.into_iter().find(|r| schema == r.schema)
}
pub fn is_fixture_root(path: &Path) -> bool {
    for_root(path).is_some()
}
pub fn restored_owner_root(root: &Path) -> Option<PathBuf> {
    for_root(root).map(|route| route.restored.into())
}
pub fn for_shared_destination(path: &Path) -> Option<Route> {
    crate::pndr_s28_grant::wallet_w06_s09_shared_destination(path)
}
pub fn is_shared_destination(path: &Path) -> bool {
    for_shared_destination(path).is_some()
}
pub fn shared_run_root(path: &Path) -> Option<PathBuf> {
    for_shared_destination(path).map(|route| route.root.into())
}
pub fn shared_base_for_recovered(path: &Path) -> Option<&'static str> {
    for_destination(path).map(|route| route.return_root)
}
pub fn operation_destination(base: &str, operation: [u8; 32], generation: u64) -> Result<PathBuf> {
    let route = ROUTES
        .into_iter()
        .find(|r| [r.import_root, r.return_root].contains(&base))
        .ok_or(Error::InvalidAuthorization)?;
    if operation == [0; 32] || generation == 0 {
        return Err(Error::InvalidAuthorization);
    }
    // The recovered predecessor already has a nonzero generation. Both newly
    // selected peers retain an operation-specific directory from their first use.
    let _ = route;
    Ok(Path::new(base).with_file_name(format!("shared-{}", hex::encode(operation))))
}
pub fn is_authority_root(path: &Path) -> bool {
    exact(path)
        && (ROUTES.into_iter().any(|r| {
            path == Path::new(r.owner)
                || path == Path::new(r.restored)
                || path == Path::new(r.root).join("p")
        }) || is_shared_destination(path))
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
    parse(value).map(|(binding, _)| binding)
}
pub fn dispatch_key(value: &Value) -> Result<[u8; 32]> {
    parse(value).map(|(_, key)| key)
}
fn parse(value: &Value) -> Result<(Binding, [u8; 32])> {
    let route = for_schema(value["schema_version"].as_str().ok_or(Error::Malformed)?)
        .ok_or(Error::InvalidAuthorization)?;
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    for (name, expected) in [
        ("schema_version", route.schema),
        ("restored_owner_root", route.restored),
        ("import_owner_root", route.import_root),
        ("return_owner_root", route.return_root),
    ] {
        if fields.remove(name).as_ref().and_then(Value::as_str) != Some(expected) {
            return Err(Error::InvalidAuthorization);
        }
    }
    let raw = fields
        .remove("dispatch_key_hex")
        .ok_or(Error::InvalidAuthorization)?;
    let encoded = raw.as_str().ok_or(Error::Malformed)?;
    let key: [u8; 32] = hex::decode(encoded)
        .map_err(|_| Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    if key == [0; 32] || hex::encode(key) != encoded {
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
    Ok((binding, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    pub fn data(r: Route) -> Value {
        json!({"schema_version":r.schema,"restored_owner_root":r.restored,"import_owner_root":r.import_root,"return_owner_root":r.return_root,"dispatch_key_hex":hex::encode([7;32]),"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),"owners":[{"owner":"alice","owner_key_hex":hex::encode([1;32]),"owner_root":r.owner,"endpoint_root":format!("{}/p",r.root)}],"workers":ROLES.into_iter().enumerate().map(|(i,n)|(n.to_owned(),json!({"path":format!("/immutable/{n}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(n)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn closed_s09_routes_keep_purpose_codec_and_originals_separate() {
        for r in ROUTES {
            let value = data(r);
            assert!(verify(&value).is_ok());
            assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
            assert!(crate::pndr_wallet_s08_binding::verify(&value).is_err());
            assert!(crate::pndr_wallet_w06_s06_r2_binding::verify(&value).is_err());
            assert_eq!(dispatch_key(&value).unwrap(), [7; 32]);
            assert_eq!(
                shared_base_for_recovered(Path::new(r.restored)),
                Some(r.return_root)
            );
            for base in [r.import_root, r.return_root] {
                let path = operation_destination(base, [2; 32], 2).unwrap();
                assert_eq!(shared_run_root(&path), Some(r.root.into()));
                assert!(is_authority_root(&path));
                assert!(!is_authority_root(&path.join("child")));
                for invalid in [
                    format!("{base}-{}", "0".repeat(64)),
                    format!("{base}-{}", "A".repeat(64)),
                    format!("{base}/../shared"),
                    format!("{base}/."),
                    format!("{base}-{}", "1".repeat(63)),
                ] {
                    assert!(!is_shared_destination(Path::new(&invalid)), "{invalid}");
                }
            }
            for other in ROUTES.into_iter().filter(|other| other.root != r.root) {
                for (pointer, replacement) in [
                    ("/schema_version", json!(other.schema)),
                    ("/restored_owner_root", json!(other.restored)),
                    ("/import_owner_root", json!(other.import_root)),
                    ("/return_owner_root", json!(other.return_root)),
                    ("/owners/0/owner_root", json!(other.owner)),
                    (
                        "/owners/0/endpoint_root",
                        json!(format!("{}/p", other.root)),
                    ),
                ] {
                    let mut crossed = value.clone();
                    *crossed.pointer_mut(pointer).unwrap() = replacement;
                    assert!(verify(&crossed).is_err());
                }
                assert!(
                    verify_manifest(
                        &json!({"schema_version":other.authorization,"pndr_binding":value})
                    )
                    .is_err()
                );
            }
            for (pointer, replacement) in [
                ("/dispatch_key_hex", json!(hex::encode([0; 32]))),
                ("/workers/archive/abi", json!("wrong")),
                ("/workers/provider/sha256_hex", json!(hex::encode([0; 32]))),
            ] {
                let mut crossed = value.clone();
                *crossed.pointer_mut(pointer).unwrap() = replacement;
                assert!(verify(&crossed).is_err());
            }
            assert!(!is_fixture_root(&Path::new(r.root).join(".")));
            assert!(!is_authority_root(Path::new(r.protected_root)));
        }
        assert!(for_root(&Path::new(PRIMARY.root).with_file_name("w9c4")).is_none());
        assert_eq!(crate::pndr_s28_capacity::DposS06Local::EPOCH_BLOCKS, 5);
        assert_eq!(
            crate::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
            12000
        );
    }
}
