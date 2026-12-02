//! Closed routing and immutable worker selection for the installed q recovery.
//! An owning permit loader still authenticates genesis, context, and authorities.
use crate::{
    Error, Result, pndr_dpos_s06_binding, pndr_p6_binding, pndr_s28_capacity::DposS06Local,
};
use serde_json::{Value, json};
use std::path::Path;

pub const RUN_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S25_ROOT;
pub const OWNER_ROOT: &str = "/run/user/1000/cec-t25/desktop/source/account";
pub const RESTORED_OWNER_ROOT: &str = "/run/user/1000/cec-t25/desktop/destination/recovered";
pub const COORDINATOR: &str = "/run/user/1000/cec-t25/q/c.sock";
pub const RECOVERED_SOCKET: &str = "/run/user/1000/cec-t25/ipc/recovered-q.sock";
pub const PROFILE: &str = "wallet-gui-s25-installed-recovery-local-v1";
pub const AUTHORIZATION_SCHEMA: &str =
    "cec-wallet-gui-s25-installed-recovery-local-network-authorization-v1";
pub const SCHEMA: &str = "cec-wallet-gui-s25-installed-recovery-binding-v1";
pub const HISTORY_SCHEMA: &str = "cec-wallet-gui-s25-installed-recovery-history-source-v1";
pub const EVALUATION_PROFILE_2400: &str = "wallet-gui-s25-installed-recovery-2400s-v1";

const RECEIVER_ARCHIVE_ABI: &str = "pndr-s17-archive-request-file-v1";
const HISTORY_HELPER_ABI: &str = "cec-native-history-observer-stdio-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialActionProfile {
    Compatible,
    RecoveryEvaluation2400,
}

impl InitialActionProfile {
    pub fn from_marker(marker: Option<&Value>) -> Result<Self> {
        match marker {
            None => Ok(Self::Compatible),
            Some(Value::String(marker)) if marker == EVALUATION_PROFILE_2400 => {
                Ok(Self::RecoveryEvaluation2400)
            }
            Some(_) => Err(Error::InvalidAuthorization),
        }
    }

    pub fn seconds(self) -> u64 {
        match self {
            Self::Compatible => 1800,
            Self::RecoveryEvaluation2400 => 2400,
        }
    }

    pub fn evaluation_marker(self) -> Option<&'static str> {
        match self {
            Self::Compatible => None,
            Self::RecoveryEvaluation2400 => Some(EVALUATION_PROFILE_2400),
        }
    }
}

pub fn is_fixture_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(RUN_ROOT).as_os_str()
}

pub fn is_restored_owner_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(RESTORED_OWNER_ROOT).as_os_str()
}

pub fn verify(value: &Value) -> Result<pndr_p6_binding::Binding> {
    let mut original = value.clone();
    let fields = original.as_object_mut().ok_or(Error::Malformed)?;
    if fields.remove("schema_version") != Some(json!(SCHEMA))
        || fields.remove("restored_owner_root") != Some(json!(RESTORED_OWNER_ROOT))
        || fields.remove("runtime_roles")
            != Some(json!({"p": "ordinary", "q": "ordinary", "r": "receive_only"}))
    {
        return Err(Error::InvalidAuthorization);
    }
    InitialActionProfile::from_marker(fields.remove("evaluation_profile").as_ref())?;
    let pins = fields
        .remove("recovery_workers")
        .ok_or(Error::InvalidAuthorization)?;
    if pins.as_object().is_none_or(|object| object.len() != 2) {
        return Err(Error::InvalidAuthorization);
    }
    let receiver_archive_opener =
        pndr_p6_binding::verify_worker(&pins["receiver_archive_opener"], RECEIVER_ARCHIVE_ABI)?;
    let history_helper =
        pndr_p6_binding::verify_worker(&pins["history_helper"], HISTORY_HELPER_ABI)?;
    let mut binding = pndr_dpos_s06_binding::verify_financial_owners(original, RUN_ROOT)?;
    if binding.workers["current_discovery"].sha256 == binding.workers["provider"].sha256
        || binding.workers["current_discovery"].path == binding.workers["provider"].path
        || receiver_archive_opener.sha256 == binding.workers["archive"].sha256
        || receiver_archive_opener.path == binding.workers["archive"].path
        || history_helper.sha256 == receiver_archive_opener.sha256
        || history_helper.path == receiver_archive_opener.path
        || binding.owners[1].owner_root.as_os_str() != Path::new(OWNER_ROOT).as_os_str()
    {
        return Err(Error::InvalidAuthorization);
    }
    binding
        .workers
        .insert("receiver_archive_opener".into(), receiver_archive_opener);
    binding
        .workers
        .insert("history_helper".into(), history_helper);
    Ok(binding)
}

/// Validate the recovery purpose before using the selected signed binding.
/// Callers that open custody obtain the manifest from a verified native permit.
pub fn verify_manifest(manifest: &Value) -> Result<pndr_p6_binding::Binding> {
    if manifest["schema_version"] != AUTHORIZATION_SCHEMA
        || pndr_p6_binding::id(&manifest["local_profile_hex"])? != DposS06Local::identity()
    {
        return Err(Error::InvalidAuthorization);
    }
    verify(&manifest["pndr_binding"])
}

/// Select the exact initial action profile from an authenticated native permit.
pub fn initial_action_profile(manifest: &Value) -> Result<InitialActionProfile> {
    verify_manifest(manifest)?;
    InitialActionProfile::from_marker(manifest["pndr_binding"].get("evaluation_profile"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(role: &str, abi: &str, digest: u8) -> Value {
        json!({"path": format!("/immutable/{role}"), "abi": abi, "sha256_hex": hex::encode([digest; 32])})
    }

    #[test]
    fn installed_recovery_requires_exact_purpose_roles_paths_and_artifact_protocols() {
        let mut workers = serde_json::Map::new();
        for (index, role) in pndr_p6_binding::ROLES.into_iter().enumerate() {
            workers.insert(
                role.into(),
                worker(role, pndr_p6_binding::abi(role).unwrap(), index as u8 + 1),
            );
        }
        let owners: Vec<_> = [("alice", "p"), ("bob", "q"), ("carol", "r")]
            .into_iter()
            .enumerate()
            .map(|(index, (owner, role))| json!({
                "owner": owner,
                "owner_key_hex": hex::encode([index as u8 + 1; 32]),
                "owner_root": pndr_dpos_s06_binding::financial_owner_root(Path::new(RUN_ROOT), role),
                "endpoint_root": format!("{RUN_ROOT}/{role}"),
            }))
            .collect();
        let permit = json!({
            "schema_version": AUTHORIZATION_SCHEMA,
            "local_profile_hex": hex::encode(DposS06Local::identity()),
            "pndr_binding": {
                "schema_version": SCHEMA,
                "capacity_id_hex": hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "owners": owners,
                "workers": workers,
                "runtime_roles": {"p": "ordinary", "q": "ordinary", "r": "receive_only"},
                "restored_owner_root": RESTORED_OWNER_ROOT,
                "recovery_workers": {
                    "receiver_archive_opener": worker("opener", RECEIVER_ARCHIVE_ABI, 10),
                    "history_helper": worker("history", HISTORY_HELPER_ABI, 11),
                },
            }
        });
        let binding = verify_manifest(&permit).unwrap();
        assert_eq!(initial_action_profile(&permit).unwrap().seconds(), 1800);
        assert_eq!(
            initial_action_profile(&permit).unwrap().evaluation_marker(),
            None,
        );
        let mut evaluation = permit.clone();
        evaluation["pndr_binding"]["evaluation_profile"] = json!(EVALUATION_PROFILE_2400);
        let profile = initial_action_profile(&evaluation).unwrap();
        assert_eq!(profile, InitialActionProfile::RecoveryEvaluation2400);
        assert_eq!(profile.seconds(), 2400);
        assert_eq!(profile.evaluation_marker(), Some(EVALUATION_PROFILE_2400));
        assert!(pndr_dpos_s06_binding::verify(&evaluation["pndr_binding"]).is_ok());
        for marker in [Value::Null, json!(2400), json!("2400"), json!("other-profile")] {
            let mut invalid = evaluation.clone();
            invalid["pndr_binding"]["evaluation_profile"] = marker;
            assert!(initial_action_profile(&invalid).is_err());
        }
        assert_eq!(binding.owners[1].owner_root, Path::new(OWNER_ROOT));
        assert_eq!(
            binding.owners[1].endpoint_root.join("c.sock"),
            Path::new(COORDINATOR)
        );
        assert!(pndr_dpos_s06_binding::verify(&permit["pndr_binding"]).is_ok());
        let original_archive = &permit["pndr_binding"]["workers"]["archive"];
        for (pointer, value) in [
            (
                "/schema_version",
                json!(crate::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA),
            ),
            (
                "/local_profile_hex",
                json!(hex::encode(
                    crate::pndr_s28_capacity::SwapsS18Local::identity()
                )),
            ),
            (
                "/pndr_binding/schema_version",
                json!(pndr_dpos_s06_binding::GUI_S18_R1_BINDING_SCHEMA),
            ),
            (
                "/pndr_binding/restored_owner_root",
                json!(crate::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT),
            ),
            ("/pndr_binding/runtime_roles/r", json!("ordinary")),
            (
                "/pndr_binding/owners/1/owner_root",
                json!(format!("{OWNER_ROOT}/.")),
            ),
            (
                "/pndr_binding/owners/1/endpoint_root",
                json!(format!("{RUN_ROOT}/p")),
            ),
            (
                "/pndr_binding/workers/current_discovery/sha256_hex",
                permit["pndr_binding"]["workers"]["provider"]["sha256_hex"].clone(),
            ),
            (
                "/pndr_binding/recovery_workers/receiver_archive_opener",
                original_archive.clone(),
            ),
            (
                "/pndr_binding/recovery_workers/history_helper/abi",
                json!(RECEIVER_ARCHIVE_ABI),
            ),
        ] {
            for original in [&permit, &evaluation] {
                let mut crossed = (*original).clone();
                *crossed.pointer_mut(pointer).unwrap() = value.clone();
                assert!(verify_manifest(&crossed).is_err(), "{pointer}");
            }
        }
        assert!(!is_restored_owner_root(Path::new(&format!(
            "{RESTORED_OWNER_ROOT}/."
        ))));
    }
}
