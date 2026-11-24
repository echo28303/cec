//! Prospective P6 owner and immutable worker selection. Native context remains
//! in the independently checked permit; signed service enrollments are checked
//! against that context when the original owner is opened.
use crate::{Error, Id, Result, pndr_s28_capacity::DposI5Local};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

pub const RUN_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
pub const ROLES: [&str; 7] = [
    "provider",
    "archive",
    "envelope",
    "seal",
    "contact",
    "verifier",
    "current_discovery",
];

pub fn abi(role: &str) -> Option<&'static str> {
    Some(match role {
        "provider" => "pndr-s17-provider-request-file-v1",
        "archive" => "pndr-s17-archive-request-file-v1",
        "envelope" => "pndr-nd1-open-stdio-v1",
        "seal" => "pndr-nd1-seal-stdio-v1",
        "contact" => "pndr-contact-history-stdio-v1",
        "verifier" => "pndr-native-archive-private-root-stdio-v1",
        "current_discovery" => "pndr-current-discovery-request-file-v1",
        _ => return None,
    })
}
#[derive(Clone)]
pub struct Owner {
    pub owner: String,
    pub owner_key: Id,
    pub owner_root: PathBuf,
    pub endpoint_root: PathBuf,
}
#[derive(Clone)]
pub struct Worker {
    pub path: PathBuf,
    pub sha256: Id,
}
pub struct Binding {
    pub capacity: Id,
    pub owners: Vec<Owner>,
    pub workers: BTreeMap<String, Worker>,
}
impl Binding {
    /// Associate an original enrollment with the independently authenticated
    /// native context and retained owner key. Signed grants/currentness remain
    /// separate checks at the service boundary.
    pub fn original_owner(
        &self,
        endpoint: &Path,
        owner_key: Id,
        original: &[u8; 160],
        context: &[u8; 128],
    ) -> Result<&Owner> {
        let owner = self
            .owners
            .iter()
            .find(|owner| owner.endpoint_root == endpoint)
            .ok_or(Error::InvalidAuthorization)?;
        need(
            owner.owner_key == owner_key
                && original[..128] == context[..]
                && original[128..] != [0; 32],
        )?;
        Ok(owner)
    }
}
fn need(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(Error::InvalidAuthorization)
    }
}
fn fields(value: &Value, expected: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(Error::Malformed)?;
    need(object.len() == expected.len() && expected.iter().all(|name| object.contains_key(*name)))
}
pub(super) fn id(value: &Value) -> Result<Id> {
    let text = value.as_str().ok_or(Error::Malformed)?;
    let bytes: Id = hex::decode(text)
        .map_err(|_| Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    need(bytes != [0; 32] && hex::encode(bytes) == text)?;
    Ok(bytes)
}
pub(super) fn path(value: &Value) -> Result<PathBuf> {
    let text = value.as_str().ok_or(Error::Malformed)?;
    let path = PathBuf::from(text);
    need(
        text.len() <= 4096
            && path.is_absolute()
            && !text.contains("//")
            && !text.ends_with('/')
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
    )?;
    // components() normalizes internal '.', so reject its original spelling too.
    need(!text.split('/').any(|part| matches!(part, "." | "..")))?;
    Ok(path)
}
pub fn verify(value: &Value) -> Result<Binding> {
    verify_for(
        value,
        RUN_ROOT,
        &[
            ("s", "sender", "p"),
            ("r", "recipient", "q"),
            ("q", "onward", "r"),
        ],
    )
}
/// Shared canonical grammar, with each caller supplying its closed original-owner selection.
pub(crate) fn verify_for(
    value: &Value,
    run_root: &str,
    selection: &[(&str, &str, &str)],
) -> Result<Binding> {
    verify_for_capacity(value, run_root, selection, DposI5Local::identity())
}

pub(crate) fn verify_for_capacity(
    value: &Value,
    run_root: &str,
    selection: &[(&str, &str, &str)],
    expected_capacity: Id,
) -> Result<Binding> {
    fields(value, &["capacity_id_hex", "owners", "workers"])?;
    let capacity = id(&value["capacity_id_hex"])?;
    need(capacity == expected_capacity)?;
    let values = value["owners"].as_array().ok_or(Error::Malformed)?;
    need(values.len() == selection.len())?;
    let mut owners = Vec::new();
    let mut keys = BTreeSet::new();
    let root = Path::new(run_root);
    for (value, &(label, private, endpoint)) in values.iter().zip(selection) {
        fields(
            value,
            &["owner", "owner_key_hex", "owner_root", "endpoint_root"],
        )?;
        let owner_key = id(&value["owner_key_hex"])?;
        let owner_root = path(&value["owner_root"])?;
        let endpoint_root = path(&value["endpoint_root"])?;
        need(
            value["owner"] == label
                && keys.insert(owner_key)
                && owner_root == root.join("w").join(private)
                && endpoint_root == root.join(endpoint),
        )?;
        owners.push(Owner {
            owner: label.into(),
            owner_key,
            owner_root,
            endpoint_root,
        });
    }
    fields(&value["workers"], &ROLES)?;
    let mut workers = BTreeMap::new();
    for role in ROLES {
        workers.insert(
            role.into(),
            verify_worker(
                &value["workers"][role],
                abi(role).ok_or(Error::InvalidAuthorization)?,
            )?,
        );
    }
    // Separate ND1 seal/open grammars cannot be configured as one role binary.
    need(workers["seal"].sha256 != workers["envelope"].sha256)?;
    Ok(Binding {
        capacity,
        owners,
        workers,
    })
}

/// Canonical pin grammar shared by the separate closed S04 worker selection.
/// Callers supply a source-selected ABI, never one taken from the input record.
pub(crate) fn verify_worker(value: &Value, expected_abi: &str) -> Result<Worker> {
    fields(value, &["path", "sha256_hex", "abi"])?;
    let path = path(&value["path"])?;
    let sha256 = id(&value["sha256_hex"])?;
    need(value["abi"].as_str() == Some(expected_abi))?;
    Ok(Worker { path, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn binding() -> Value {
        let root = Path::new(RUN_ROOT);
        let owners = [
            ("s", "sender", "p"),
            ("r", "recipient", "q"),
            ("q", "onward", "r"),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (owner, private, endpoint))| {
            json!({
                "owner":owner,"owner_key_hex":hex::encode([i as u8 + 1;32]),
                "owner_root":root.join("w").join(private),"endpoint_root":root.join(endpoint)
            })
        })
        .collect::<Vec<_>>();
        let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), json!({
            "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8 + 10;32]),"abi":abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        json!({"capacity_id_hex":hex::encode(DposI5Local::identity()),"owners":owners,"workers":workers})
    }
    #[test]
    fn p6_original_selection_refuses_foreign_capacity_owners_and_nd1_abi() {
        let original = binding();
        assert!(verify(&original).is_ok());
        for (pointer, replacement) in [
            (
                "/capacity_id_hex",
                json!(hex::encode(
                    crate::pndr_s28_capacity::DposP6Local::identity()
                )),
            ),
            (
                "/owners/1/owner_key_hex",
                original["owners"][0]["owner_key_hex"].clone(),
            ),
            (
                "/owners/0/owner_root",
                json!(format!("{RUN_ROOT}/w/recipient")),
            ),
            ("/workers/seal/abi", json!(abi("envelope"))),
            (
                "/workers/seal/sha256_hex",
                original["workers"]["envelope"]["sha256_hex"].clone(),
            ),
            ("/workers/provider/path", json!("/immutable/./provider")),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(verify(&changed).is_err(), "{pointer}");
        }
    }
    #[test]
    fn p6_original_enrollment_cannot_substitute_owner_or_native_context() {
        let binding = verify(&binding()).unwrap();
        let context = [42; 128];
        let mut original = [42; 160];
        original[128..].fill(7);
        let owner = &binding.owners[0];
        assert!(
            binding
                .original_owner(&owner.endpoint_root, owner.owner_key, &original, &context)
                .is_ok()
        );
        assert!(
            binding
                .original_owner(
                    &binding.owners[1].endpoint_root,
                    owner.owner_key,
                    &original,
                    &context
                )
                .is_err()
        );
        assert!(
            binding
                .original_owner(
                    &owner.endpoint_root,
                    binding.owners[1].owner_key,
                    &original,
                    &context
                )
                .is_err()
        );
        for position in [0, 32, 64, 96] {
            let mut changed = original;
            changed[position] ^= 1;
            assert!(
                binding
                    .original_owner(&owner.endpoint_root, owner.owner_key, &changed, &context)
                    .is_err()
            );
        }
        original[128..].fill(0);
        assert!(
            binding
                .original_owner(&owner.endpoint_root, owner.owner_key, &original, &context)
                .is_err()
        );
    }
}
