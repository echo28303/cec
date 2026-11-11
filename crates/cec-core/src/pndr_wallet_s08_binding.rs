//! Exact live S08 purpose and the original pair's protected owner geometry.
use crate::{Error, Result, pndr_p6_binding};
pub use pndr_p6_binding::{Binding, ROLES, abi};
use serde_json::Value;
use std::path::Path;

pub const RUN_ROOT: &str = crate::pndr_s28_grant::WALLET_W04_W05_S08_ROOT;
pub const OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w08r2/a/account";
pub const IMPORT_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w08r2/b/shared";
pub const RETURN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w08r2/a/shared";
pub const SCHEMA: &str = "cec-wallet-w04-w05-s08-binding-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-wallet-w04-w05-s08-local-network-authorization-v1";
pub const PROFILE: &str = "wallet-w04-w05-s08-local-v1";

pub fn is_fixture_root(root: &Path) -> bool {
    root == Path::new(RUN_ROOT)
}

pub fn is_destination(path: &Path) -> bool {
    path == Path::new(IMPORT_ROOT) || path == Path::new(RETURN_ROOT)
}

pub fn verify(value: &Value) -> Result<Binding> {
    parse(value).map(|(binding, _)| binding)
}

pub fn dispatch_key(value: &Value) -> Result<[u8; 32]> {
    parse(value).map(|(_, key)| key)
}

fn parse(value: &Value) -> Result<(Binding, [u8; 32])> {
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    for (name, expected) in [
        ("schema_version", SCHEMA),
        ("import_owner_root", IMPORT_ROOT),
        ("return_owner_root", RETURN_ROOT),
    ] {
        if fields.remove(name).as_ref().and_then(Value::as_str) != Some(expected) {
            return Err(Error::InvalidAuthorization);
        }
    }
    let key = fields
        .remove("dispatch_key_hex")
        .ok_or(Error::InvalidAuthorization)?;
    let encoded = key.as_str().ok_or(Error::Malformed)?;
    let key: [u8; 32] = hex::decode(encoded)
        .map_err(|_| Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    if key == [0; 32] || hex::encode(key) != encoded {
        return Err(Error::InvalidAuthorization);
    }
    let owners = original["owners"].as_array_mut().ok_or(Error::Malformed)?;
    if owners.len() != 1 || owners[0]["owner_root"] != OWNER_ROOT {
        return Err(Error::InvalidAuthorization);
    }
    // The pair's staging directory is separate from either wallet's custody.
    owners[0]["owner_root"] = serde_json::json!(Path::new(RUN_ROOT).join("w/p"));
    let mut binding = pndr_p6_binding::verify_for_capacity(
        &original,
        RUN_ROOT,
        &[("alice", "p", "p")],
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    binding.owners[0].owner_root = OWNER_ROOT.into();
    Ok((binding, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_live_binding_refuses_crossed_custody_or_predecessor_purpose() {
        let workers = ROLES
            .into_iter()
            .enumerate()
            .map(|(index, name)| {
                (
                    name.to_owned(),
                    json!({"path":format!("/immutable/{name}"),
                        "sha256_hex":hex::encode([index as u8 + 3;32]),
                        "abi":abi(name)}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let value = json!({
            "schema_version":SCHEMA, "import_owner_root":IMPORT_ROOT, "return_owner_root":RETURN_ROOT,
            "dispatch_key_hex":hex::encode([7;32]),
            "capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[{"owner":"alice", "owner_key_hex":hex::encode([1;32]),
                "owner_root":OWNER_ROOT,"endpoint_root":format!("{RUN_ROOT}/p")}],
            "workers":workers
        });
        assert_eq!(dispatch_key(&value).unwrap(), [7; 32]);
        assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
        for (pointer, replacement) in [
            ("/schema_version", json!(crate::pndr_wallet_s02_binding::SCHEMA)),
            ("/import_owner_root", json!(RETURN_ROOT)),
            ("/return_owner_root", json!(OWNER_ROOT)),
            ("/dispatch_key_hex", json!(hex::encode([0;32]))),
            ("/owners/0/owner_root", json!(IMPORT_ROOT)),
            ("/owners/0/endpoint_root", json!(format!("{RUN_ROOT}/q"))),
        ] {
            let mut crossed = value.clone();
            *crossed.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&crossed).is_err(), "{pointer}");
        }
    }
}
