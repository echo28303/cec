//! Closed logical routing for a trusted launcher's isolated installation.
//! The native permit independently authenticates the chain and service roles.
use crate::{
    Error, Result, pndr_dpos_s06_binding, pndr_p6_binding, pndr_s28_capacity::DposS06Local,
};
use serde_json::{Value, json};
use std::path::Path;

pub const RUN_ROOT: &str = crate::pndr_s28_grant::WALLET_INSTALLED_ROOT;
pub const BINDING_SCHEMA: &str = "cec-wallet-installed-configuration-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-wallet-installed-local-network-authorization-v1";

pub fn is_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(RUN_ROOT).as_os_str()
}

pub fn verify(value: &Value) -> Result<pndr_p6_binding::Binding> {
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    if fields.remove("schema_version") != Some(json!(BINDING_SCHEMA))
        || fields.remove("runtime_roles")
            != Some(json!({"p": "ordinary", "q": "ordinary", "r": "receive_only"}))
    {
        return Err(Error::InvalidAuthorization);
    }
    let binding = pndr_dpos_s06_binding::verify_financial_owners(original, RUN_ROOT)?;
    let provider = &binding.workers["provider"];
    let reader = &binding.workers["current_discovery"];
    if provider.path == reader.path || provider.sha256 == reader.sha256 {
        return Err(Error::InvalidAuthorization);
    }
    Ok(binding)
}

pub fn verify_manifest(manifest: &Value) -> Result<pndr_p6_binding::Binding> {
    if manifest["schema_version"] != AUTHORIZATION_SCHEMA
        || pndr_p6_binding::id(&manifest["local_profile_hex"])? != DposS06Local::identity()
    {
        return Err(Error::InvalidAuthorization);
    }
    verify(&manifest["pndr_binding"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_permit_keeps_exact_roles_and_closed_scope() {
        let root = Path::new(RUN_ROOT);
        let owners: Vec<_> = [("alice", "p"), ("bob", "q"), ("carol", "r")]
            .into_iter()
            .enumerate()
            .map(|(index, (owner, role))| {
                json!({
                    "owner": owner,
                    "owner_key_hex": hex::encode([index as u8 + 1; 32]),
                    "owner_root": pndr_dpos_s06_binding::financial_owner_root(root, role),
                    "endpoint_root": root.join(role),
                })
            })
            .collect();
        let workers: serde_json::Map<_, _> = pndr_p6_binding::ROLES
            .into_iter()
            .enumerate()
            .map(|(index, role)| {
                (
                    role.into(),
                    json!({
                        "path": format!("/immutable/{role}"),
                        "abi": pndr_p6_binding::abi(role).unwrap(),
                        "sha256_hex": hex::encode([index as u8 + 1; 32]),
                    }),
                )
            })
            .collect();
        let manifest = json!({
            "schema_version": AUTHORIZATION_SCHEMA,
            "local_profile_hex": hex::encode(DposS06Local::identity()),
            "pndr_binding": {
                "schema_version": BINDING_SCHEMA,
                "owners": owners,
                "workers": workers,
                "capacity_id_hex": hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "runtime_roles": {"p": "ordinary", "q": "ordinary", "r": "receive_only"},
            }
        });
        let binding = verify_manifest(&manifest).unwrap();
        assert_eq!(
            binding.owners[1].owner_root,
            root.join("desktop/source/account")
        );
        assert!(pndr_dpos_s06_binding::restored_owner_root(root).is_none());
        assert_eq!(
            pndr_dpos_s06_binding::installed_payment_root(&manifest),
            Some(root)
        );
        for (pointer, modified) in [
            (
                "/schema_version",
                json!(pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA),
            ),
            ("/local_profile_hex", json!(hex::encode([1; 32]))),
            (
                "/pndr_binding/owners/1/endpoint_root",
                json!(root.join("p")),
            ),
            (
                "/pndr_binding/owners/1/owner_root",
                json!(root.join("desktop/source/account/.")),
            ),
            ("/pndr_binding/runtime_roles/r", json!("ordinary")),
            (
                "/pndr_binding/workers/current_discovery/path",
                manifest["pndr_binding"]["workers"]["provider"]["path"].clone(),
            ),
        ] {
            let mut rejected = manifest.clone();
            *rejected.pointer_mut(pointer).unwrap() = modified;
            assert!(verify_manifest(&rejected).is_err(), "{pointer}");
        }
        let mut restored = manifest["pndr_binding"].clone();
        restored["restored_owner_root"] = json!(root.join("restored/bob"));
        assert!(verify(&restored).is_err());
    }
}
