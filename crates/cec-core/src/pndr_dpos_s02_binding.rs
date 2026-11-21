//! Selected protected payer and worker pins for the inactive S02 profile.
use crate::pndr_s28_grant::dpos_s02_checked_run_root;
pub use crate::pndr_s28_grant::dpos_s02_run_for_endpoint as run_for_endpoint;
use crate::{Error, Id, Result, dpos_s02_candidate as s02, pndr_p6_binding};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "cec-dpos-s02-protected-owner-binding-v1";
pub const PROFILE: &str = "dpos-s02-protected-local-v1";
const OWNER: &str = "payer";
const ENDPOINT: &str = "p";

pub fn owner_root(run: &Path) -> PathBuf {
    run.join("owner/account")
}

pub fn restored_root(run: &Path) -> PathBuf {
    run.join("recovered/account")
}

pub fn endpoint_root(run: &Path) -> PathBuf {
    run.join(ENDPOINT)
}

pub fn run_for_owner(owner: &Path) -> Option<&Path> {
    let run = owner.parent()?.parent()?;
    (owner.as_os_str() == owner_root(run).as_os_str() && dpos_s02_checked_run_root(run))
        .then_some(run)
}

pub fn run_for_restored(destination: &Path) -> Option<&Path> {
    let run = destination.parent()?.parent()?;
    (destination.as_os_str() == restored_root(run).as_os_str() && dpos_s02_checked_run_root(run))
        .then_some(run)
}

pub fn verify(value: &Value, run: &Path, owner_key: Id) -> Result<pndr_p6_binding::Binding> {
    let binding = verify_for_run(value, run)?;
    if binding.owners[0].owner_key != owner_key {
        return Err(Error::InvalidAuthorization);
    }
    Ok(binding)
}

/// Parse prospective service routing from a checked run path. Use `verify`
/// when joining the result to a checked original owner's authorization.
pub fn verify_for_run(value: &Value, run: &Path) -> Result<pndr_p6_binding::Binding> {
    if !dpos_s02_checked_run_root(run) {
        return Err(Error::InvalidAuthorization);
    }
    let owner_root = owner_root(run);
    let mut selected = value.clone();
    let fields = selected.as_object_mut().ok_or(Error::Malformed)?;
    if fields
        .remove("schema_version")
        .as_ref()
        .and_then(Value::as_str)
        != Some(SCHEMA)
        || fields
            .remove("restored_owner_root")
            .as_ref()
            .and_then(Value::as_str)
            != restored_root(run).to_str()
    {
        return Err(Error::InvalidAuthorization);
    }
    let owners = selected["owners"].as_array_mut().ok_or(Error::Malformed)?;
    if owners.len() != 1 || owners[0]["owner_root"].as_str() != owner_root.to_str() {
        return Err(Error::InvalidAuthorization);
    }
    // The standard parser owns worker ABIs, role uniqueness, capacity and
    // endpoint path grammar. Adapt only the already checked account location.
    owners[0]["owner_root"] = serde_json::json!(run.join("w/p"));
    let mut binding = pndr_p6_binding::verify_for(
        &selected,
        run.to_str().ok_or(Error::Malformed)?,
        &[(OWNER, ENDPOINT, ENDPOINT)],
    )?;
    binding.owners[0].owner_root = owner_root;
    Ok(binding)
}

pub fn verify_manifest(manifest: &Value) -> Result<pndr_p6_binding::Binding> {
    if manifest["schema_version"] != s02::AUTHORIZATION_SCHEMA {
        return Err(Error::InvalidAuthorization);
    }
    let run = Path::new(manifest["run_root"].as_str().ok_or(Error::Malformed)?);
    let owner_key_hex = manifest["owner_key_hex"].as_str().ok_or(Error::Malformed)?;
    let owner_key: Id = hex::decode(owner_key_hex)
        .map_err(|_| Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    if hex::encode(owner_key) != owner_key_hex
        || manifest["owner_root"].as_str() != owner_root(run).to_str()
    {
        return Err(Error::InvalidAuthorization);
    }
    verify(&manifest["pndr_binding"], run, owner_key)
}
