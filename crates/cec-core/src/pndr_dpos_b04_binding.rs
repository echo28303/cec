//! Exact B04 original owner, recovery destination and independent recipient.
//! Public routing pins require the separately checked local permit and never
//! establish freshness, private ownership, FENCE or current-writer authority.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01";
pub const OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/vault/account";
pub const RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/recovered/account";
pub const RECIPIENT_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/recipient/account";
pub const PROFILE: &str = "dpos-b04-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b04-local-network-authorization-v1";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b04-local-v1";
pub const SCHEMA: &str = "cec-dpos-b04-binding-v1";

pub fn is_fixture_root(root: &Path) -> bool {
    root.as_os_str() == Path::new(RUN_ROOT).as_os_str()
}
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
    let roots = [OWNER_ROOT, RECIPIENT_ROOT];
    let owners = original["owners"].as_array_mut().ok_or(Error::Malformed)?;
    if owners.len() != roots.len() {
        return Err(Error::InvalidAuthorization);
    }
    for (index, root) in roots.iter().enumerate() {
        if owners[index]["owner_root"].as_str() != Some(*root) {
            return Err(Error::InvalidAuthorization);
        }
        // The shared parser owns complete key, role, capacity and worker checks.
        // Rewrite only its internal staging layout after exact custody checks.
        owners[index]["owner_root"] =
            serde_json::json!(Path::new(RUN_ROOT).join(if index == 0 { "w/p" } else { "w/q" }));
    }
    let mut binding = pndr_p6_binding::verify_for_capacity(
        &original,
        RUN_ROOT,
        &[("alice", "p", "p"), ("bob", "q", "q")],
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    for (owner, root) in binding.owners.iter_mut().zip(roots) {
        owner.owner_root = PathBuf::from(root);
    }
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn binding() -> Value {
        json!({"schema_version":SCHEMA,"restored_owner_root":RESTORED_OWNER_ROOT,
            "capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[
                {"owner":"alice","owner_key_hex":hex::encode([1;32]),"owner_root":OWNER_ROOT,"endpoint_root":format!("{RUN_ROOT}/p")},
                {"owner":"bob","owner_key_hex":hex::encode([2;32]),"owner_root":RECIPIENT_ROOT,"endpoint_root":format!("{RUN_ROOT}/q")}],
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)})))
                .collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn b04_exact_original_recovered_and_recipient_routes() {
        let value = binding();
        let verified = verify(&value).unwrap();
        assert_eq!(verified.owners.len(), 2);
        assert_eq!(verified.owners[0].owner_root, Path::new(OWNER_ROOT));
        assert_eq!(verified.owners[1].owner_root, Path::new(RECIPIENT_ROOT));
        assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
        assert!(crate::pndr_dpos_s06_binding::is_fixture_root(Path::new(
            RUN_ROOT
        )));
        assert_eq!(
            crate::pndr_dpos_s06_binding::restored_owner_root(Path::new(RUN_ROOT)),
            Some(PathBuf::from(RESTORED_OWNER_ROOT))
        );
        assert!(!is_fixture_root(Path::new(&format!("{RUN_ROOT}/."))));
        assert!(!is_fixture_root(Path::new(&format!("{RUN_ROOT}-other"))));
        assert!(crate::pndr_dpos_b06_binding::verify(&value).is_err());
        assert!(crate::pndr_wallet_s09_binding::verify(&value).is_err());
    }
    #[test]
    fn b04_refuses_cross_owner_profile_worker_and_neighbor_aliases() {
        let value = binding();
        for (pointer, replacement) in [
            (
                "/schema_version",
                json!(crate::pndr_dpos_b06_binding::SCHEMA),
            ),
            ("/restored_owner_root", json!(OWNER_ROOT)),
            (
                "/restored_owner_root",
                json!(format!("{RESTORED_OWNER_ROOT}/.")),
            ),
            ("/owners/0/owner_root", json!(RESTORED_OWNER_ROOT)),
            ("/owners/0/owner_root", json!(format!("{RUN_ROOT}/w/p"))),
            ("/owners/1/owner_root", json!(OWNER_ROOT)),
            (
                "/owners/1/owner_root",
                json!(format!("{RECIPIENT_ROOT}-other")),
            ),
            ("/owners/1/owner", json!("alice")),
            (
                "/owners/1/owner_key_hex",
                value["owners"][0]["owner_key_hex"].clone(),
            ),
            ("/owners/1/endpoint_root", json!(format!("{RUN_ROOT}/p"))),
            (
                "/owners/1/endpoint_root",
                json!(format!("{RUN_ROOT}/q/../q")),
            ),
            ("/workers/provider/sha256_hex", json!(hex::encode([0; 32]))),
            ("/workers/seal/abi", json!(abi("envelope"))),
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
        let mut extra = value.clone();
        extra["network_admission_allowed"] = json!(true);
        assert!(verify(&extra).is_err());
        let mut missing = value;
        missing["owners"].as_array_mut().unwrap().pop();
        assert!(verify(&missing).is_err());
    }
}
