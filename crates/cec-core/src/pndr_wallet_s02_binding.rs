//! Fresh S02 ordinary-approval fixture. Its permit purpose is distinct from S01B.
//! The fixed logical sandbox path is reused only inside a wholly fresh empty
//! filesystem with separately retained encrypted backing; old attempts never load.
use crate::Result;
pub use crate::pndr_wallet_s01b_binding::{
    Binding, OWNER_ROOT, Owner, RESTORED_OWNER_ROOT, ROLES, RUN_ROOT, Worker, abi,
};
use serde_json::Value;
pub const SCHEMA: &str = "cec-wallet-w04-w05-s02-binding-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-wallet-w04-w05-s02-local-network-authorization-v1";
pub fn verify(value: &Value) -> Result<Binding> {
    crate::pndr_wallet_s01b_binding::verify_layout(value, SCHEMA)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn fresh_purpose_keeps_exact_original_layout_and_rejects_predecessor() {
        let value = json!({"schema_version": SCHEMA,
            "restored_owner_root": RESTORED_OWNER_ROOT,
            "capacity_id_hex": hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners": [{"owner":"alice", "owner_key_hex": hex::encode([1;32]),
                "owner_root":OWNER_ROOT, "endpoint_root":format!("{RUN_ROOT}/p")}],
            "workers":ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(),
                json!({"path":format!("/immutable/{role}"), "sha256_hex":hex::encode([i as u8+10;32]), "abi":abi(role)})))
                .collect::<serde_json::Map<_,_>>()});
        let selected = verify(&value).unwrap();
        assert_eq!(
            selected.owners[0].owner_root,
            std::path::Path::new(OWNER_ROOT)
        );
        assert!(crate::pndr_wallet_s01b_binding::verify(&value).is_err());
        assert!(crate::pndr_dpos_s06_binding::verify(&value).is_ok());
        for (field, replacement) in [
            (
                "/schema_version",
                json!(crate::pndr_wallet_s01b_binding::SCHEMA),
            ),
            ("/owners/0/owner_root", json!(format!("{RUN_ROOT}/w/p"))),
            ("/owners/0/endpoint_root", json!(format!("{RUN_ROOT}/q"))),
            (
                "/restored_owner_root",
                json!(format!("{RUN_ROOT}/restored/other")),
            ),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(field).unwrap() = replacement;
            assert!(verify(&changed).is_err());
        }
    }
}
