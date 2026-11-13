//! Exact B06-F1 protected owner and immutable worker selection. These public
//! routing pins require their own checked local permit; they grant no chain
//! freshness, FENCE or current-writer authority.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const RUN_ROOT: &str = crate::pndr_s28_grant::DPOS_B06_ROOT;
pub const OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b06-f1/financial-01/vault/account";
pub const RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b06-f1/financial-01/recovered/account";
pub const PROFILE: &str = "dpos-b06-f1-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b06-f1-local-network-authorization-v1";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b06-f1-local-v1";
pub const SCHEMA: &str = "cec-dpos-b06-f1-binding-v1";

pub fn is_fixture_root(root: &Path) -> bool {
    root.as_os_str() == Path::new(RUN_ROOT).as_os_str()
}

/// This destination is authenticated by the original public permit. It grants
/// neither a current writer nor permission to skip the original FENCE.
pub fn restored_owner_root(root: &Path) -> Option<PathBuf> {
    is_fixture_root(root).then(|| PathBuf::from(RESTORED_OWNER_ROOT))
}

pub fn verify(value: &Value) -> Result<Binding> {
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
            != Some(RESTORED_OWNER_ROOT)
    {
        return Err(Error::InvalidAuthorization);
    }
    // The protected owner lives in its selected vault account. The coordinator
    // uses w/p only as separate transient staging; it is not financial custody.
    let owner_root = PathBuf::from(OWNER_ROOT);
    let owners = original["owners"].as_array_mut().ok_or(Error::Malformed)?;
    if owners.len() != 1 || owners[0]["owner_root"].as_str() != owner_root.to_str() {
        return Err(Error::InvalidAuthorization);
    }
    // Reuse the complete fixed-role/pin parser, supplying its internal layout
    // only after checking the actual selected protected destination above.
    owners[0]["owner_root"] = serde_json::json!(Path::new(RUN_ROOT).join("w/p"));
    let mut binding = pndr_p6_binding::verify_for_capacity(
        &original,
        RUN_ROOT,
        &[("alice", "p", "p")],
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    binding.owners[0].owner_root = owner_root;
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn binding() -> Value {
        json!({
            "schema_version":SCHEMA,
            "restored_owner_root":RESTORED_OWNER_ROOT,
            "capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[{"owner":"alice","owner_key_hex":hex::encode([1;32]),
                "owner_root":OWNER_ROOT,"endpoint_root":format!("{RUN_ROOT}/p")}],
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),
                    "sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)})))
                .collect::<serde_json::Map<_,_>>()
        })
    }

    #[test]
    fn only_one_original_owner_and_exact_destination_are_admitted() {
        let value = binding();
        let verified = verify(&value).unwrap();
        // The shared current-profile router must preserve this exact route
        // alongside other independently authenticated local profiles.
        assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
        assert!(crate::pndr_dpos_s06_binding::is_fixture_root(Path::new(
            RUN_ROOT
        )));
        assert_eq!(
            crate::pndr_dpos_s06_binding::restored_owner_root(Path::new(RUN_ROOT)),
            Some(PathBuf::from(RESTORED_OWNER_ROOT))
        );
        assert_eq!(verified.owners.len(), 1);
        assert_eq!(verified.owners[0].owner_root, PathBuf::from(OWNER_ROOT));
        assert_eq!(
            verified.owners[0].endpoint_root,
            Path::new(RUN_ROOT).join("p")
        );
        assert_eq!(
            restored_owner_root(Path::new(RUN_ROOT)),
            Some(PathBuf::from(RESTORED_OWNER_ROOT))
        );
        for (field, replacement) in [
            ("/schema_version", json!("cec-dpos-b06-f1-binding-v2")),
            (
                "/restored_owner_root",
                json!(format!("{RUN_ROOT}/restored/bob")),
            ),
            ("/owners/0/owner", json!("bob")),
            ("/owners/0/owner_root", json!(format!("{RUN_ROOT}/w/q"))),
            ("/owners/0/owner_root", json!(format!("{RUN_ROOT}/w/p"))),
            ("/owners/0/endpoint_root", json!(format!("{RUN_ROOT}/q"))),
            (
                "/capacity_id_hex",
                json!(hex::encode(
                    crate::pndr_publication::Capacity::S28LocalV1.identity()
                )),
            ),
        ] {
            let mut wrong = value.clone();
            *wrong.pointer_mut(field).unwrap() = replacement;
            assert!(verify(&wrong).is_err(), "{field}");
        }
        let mut old_shape = value.clone();
        old_shape.as_object_mut().unwrap().remove("schema_version");
        assert!(verify(&old_shape).is_err());
        let mut duplicated = value;
        let owner = duplicated["owners"][0].clone();
        duplicated["owners"].as_array_mut().unwrap().push(owner);
        assert!(verify(&duplicated).is_err());
        assert!(!is_fixture_root(&PathBuf::from(format!(
            "{RUN_ROOT}-other"
        ))));
    }
    #[test]
    fn immutable_worker_roles_and_exact_root_do_not_supply_other_authority() {
        let value = binding();
        for (pointer, replacement) in [
            ("/workers/seal/abi", json!(abi("envelope"))),
            ("/workers/provider/path", json!("http://127.0.0.1/provider")),
            ("/workers/provider/sha256_hex", json!(hex::encode([0; 32]))),
            (
                "/workers/seal/sha256_hex",
                value["workers"]["envelope"]["sha256_hex"].clone(),
            ),
            ("/owners/0/owner_key_hex", json!(hex::encode([0; 32]))),
            (
                "/owners/0/endpoint_root",
                json!(format!("{RUN_ROOT}/p/../p")),
            ),
            (
                "/schema_version",
                json!(crate::pndr_wallet_s09_binding::SCHEMA),
            ),
            ("/restored_owner_root", json!(OWNER_ROOT)),
        ] {
            let mut wrong = value.clone();
            *wrong.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&wrong).is_err(), "{pointer}");
        }
        let mut extra = value.clone();
        extra["network_admission_allowed"] = json!(true);
        assert!(verify(&extra).is_err());
        assert!(crate::pndr_wallet_s09_binding::verify(&value).is_err());
        assert!(!is_fixture_root(&PathBuf::from(format!("{RUN_ROOT}/."))));
        assert!(restored_owner_root(&PathBuf::from(format!("{RUN_ROOT}-other"))).is_none());
    }
}
