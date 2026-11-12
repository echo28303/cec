//! Exact fresh protected-owner S07R1 fixture selection. This is public routing
//! DATA in a newly authenticated native permit, never inherited S06 authority.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const RUN_ROOT: &str = crate::pndr_s28_grant::WALLET_W06_W10_S07R1_ROOT;
pub const OWNER_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w7r1/source/account";
pub const RESTORED_OWNER_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w7r1/unused-restored";
pub const PROFILE: &str = "wallet-w06-w10-s07r1-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-wallet-w06-w10-s07r1-local-network-authorization-v1";
pub const SCHEMA: &str = "cec-wallet-w06-w10-s07r1-binding-v1";

pub fn is_fixture_root(root: &Path) -> bool {
    root.as_os_str() == Path::new(RUN_ROOT).as_os_str()
}

/// Reserved unused destination required by the existing binding grammar.
/// This fixture prepares inactive import material and never restores an account.
pub fn restored_owner_root(root: &Path) -> Option<PathBuf> {
    is_fixture_root(root).then(|| PathBuf::from(RESTORED_OWNER_ROOT))
}

pub fn verify(value: &Value) -> Result<Binding> {
    verify_layout(value, SCHEMA)
}

/// Shared exact sandbox layout; each caller retains its own permit purpose.
pub(crate) fn verify_layout(value: &Value, schema: &str) -> Result<Binding> {
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    if fields
        .remove("schema_version")
        .as_ref()
        .and_then(Value::as_str)
        != Some(schema)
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
    fn only_exact_s07r1_original_setup_route_is_admitted() {
        let value = binding();
        let verified = verify(&value).unwrap();
        assert_eq!(verified.owners.len(), 1);
        assert_eq!(verified.owners[0].owner_root, PathBuf::from(OWNER_ROOT));
        assert_eq!(
            verified.owners[0].endpoint_root,
            Path::new(RUN_ROOT).join("p")
        );
        assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
        assert!(crate::pndr_dpos_s06_binding::is_fixture_root(Path::new(
            RUN_ROOT
        )));
        assert_eq!(
            crate::pndr_dpos_s06_binding::restored_owner_root(Path::new(RUN_ROOT)),
            Some(PathBuf::from(RESTORED_OWNER_ROOT))
        );
        for (field, replacement) in [
            (
                "/schema_version",
                json!("cec-wallet-w06-w10-s07r1-binding-v2"),
            ),
            (
                "/restored_owner_root",
                json!(format!("{RUN_ROOT}/restored/bob")),
            ),
            ("/owners/0/owner", json!("bob")),
            ("/owners/0/owner_root", json!(format!("{RUN_ROOT}/w/q"))),
            ("/owners/0/owner_root", json!(format!("{RUN_ROOT}/w/p"))),
            ("/owners/0/endpoint_root", json!(format!("{RUN_ROOT}/q"))),
            (
                "/owners/0/endpoint_root",
                json!(format!("{RUN_ROOT}-other/p")),
            ),
            (
                "/owners/0/owner_root",
                json!(format!("{RUN_ROOT}-other/source/account")),
            ),
            (
                "/owners/0/owner_root",
                json!(format!("{RUN_ROOT}/source/../source/account")),
            ),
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
            assert!(
                crate::pndr_dpos_s06_binding::verify(&wrong).is_err(),
                "{field}"
            );
        }
        let mut old_shape = value.clone();
        old_shape.as_object_mut().unwrap().remove("schema_version");
        assert!(crate::pndr_dpos_s06_binding::verify(&old_shape).is_err());
        let mut duplicated = value;
        let owner = duplicated["owners"][0].clone();
        duplicated["owners"].as_array_mut().unwrap().push(owner);
        assert!(verify(&duplicated).is_err());
        assert!(!is_fixture_root(&PathBuf::from(format!(
            "{RUN_ROOT}-other"
        ))));
    }
}
