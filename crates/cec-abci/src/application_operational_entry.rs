//! The closed native-entry wire seam. Only the committed writer supplies the
//! projection. The native provider joins it with its own stores before signing.
use super::ApplicationGenesis;
use cec_core::wire::Reader;
use cec_ledger::staking::Power;
use cec_nam::dpos::admin::{EmergencyRemove, ROTATION_BYTES, RemoveAfterRotation, Retire, Rotate};
use cec_store::{NativeAuthorityProjection, StoreError};
use serde_json::{Value, json};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const NAME: &str = "cec-native-authority.json";
const LEGACY_MAX_BYTES: u64 = 32 * 1024;
// 64 canonical candidates (67,000 bytes each) hex-encoded once, plus
// 128 origin registrations/mappings and 32-key native sets, with JSON framing.
const MAX_BYTES: u64 = 9 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Framing is only a type gate. The common evaluator checks the signed request.
pub(super) fn framed_rotation(bytes: &[u8]) -> bool {
    framed_control(bytes, false)
}

pub(super) fn framed_continuity(bytes: &[u8]) -> bool {
    let Ok(mut reader) = Reader::new(bytes, crate::genesis::MAX_APPLICATION_FRAME_BYTES) else {
        return false;
    };
    reader
        .bytes(crate::genesis::MAX_APPLICATION_FRAME_BYTES)
        .is_ok_and(|body| !body.is_empty())
        && reader.finish().is_ok()
}

pub(super) fn framed_control(bytes: &[u8], lifecycle: bool) -> bool {
    let Ok(mut reader) = Reader::new(bytes, ROTATION_BYTES + 4) else {
        return false;
    };
    reader.bytes(ROTATION_BYTES).is_ok_and(|body| {
        if !lifecycle {
            return body.len() == ROTATION_BYTES && Rotate::is_request(body);
        }
        (Rotate::is_request(body) && Rotate::decode(body).is_ok())
            || (lifecycle
                && ((Retire::is_request(body) && Retire::decode(body).is_ok())
                    || (EmergencyRemove::is_request(body)
                        && EmergencyRemove::decode(body).is_ok())
                    || (RemoveAfterRotation::is_request(body)
                        && RemoveAfterRotation::decode(body).is_ok())))
    }) && reader.finish().is_ok()
}

fn powers(rows: &[Power]) -> Vec<Value> {
    let mut sorted = rows.iter().collect::<Vec<_>>();
    sorted.sort_unstable_by_key(|row| row.consensus);
    sorted
        .into_iter()
        .map(|row| json!({"key_hex":hex::encode(row.consensus),"power":row.power}))
        .collect()
}

fn encode_projection(
    genesis: &ApplicationGenesis,
    p: &NativeAuthorityProjection,
) -> Result<Vec<u8>, StoreError> {
    let staking = genesis
        .ledger()
        .staking()
        .ok_or(StoreError::Configuration)?;
    let expected = genesis.ledger().descriptor().retirement_context(staking);
    if p.context != expected || p.members.len() != 4 {
        return Err(StoreError::Integrity);
    }
    let rotation = if let Some(receipt) = &p.rotation {
        json!({
            "request_hex": hex::encode(receipt.request.encode().map_err(|_| StoreError::Integrity)?),
            "id_hex": hex::encode(receipt.request.identity().map_err(|_| StoreError::Integrity)?),
            "accepted_height": receipt.accepted_height,
            "accepted_operation": receipt.accepted_operation,
            "emitted_height": receipt.emitted_height,
            "effective_height": receipt.effective_height,
        })
    } else {
        Value::Null
    };
    let roster = p
        .members
        .iter()
        .map(|m| {
            json!({
                "pool_hex": hex::encode(m.pool),
                "operator_hex": hex::encode(m.operator),
                "consensus_hex": hex::encode(m.consensus),
                "financial_hex": hex::encode(m.financial),
            })
        })
        .collect::<Vec<_>>();
    let mut projection = json!({
        "schema":"cec-native-authority-operational-entry-v1",
        "profile_hex":hex::encode(staking.config().local_profile),
        "chain_id":genesis.ledger().chain_id(),
        "config_hex":hex::encode(p.context.configuration),
        "engine_genesis_sha256":hex::encode(genesis.engine_sha256()),
        "network_hex":hex::encode(p.context.network),
        "genesis_hex":hex::encode(p.context.genesis),
        "proof_hex":hex::encode(p.context.profile),
        "state_binding_hex":hex::encode(p.context.state_binding),
        "roster":roster,
        "height":p.height,
        "block_hash_hex":p.block_hash.map(hex::encode).unwrap_or_default(),
        "previous_app_hash_hex":p.previous_app_hash.map(hex::encode).unwrap_or_default(),
        "app_hash_hex":hex::encode(p.app_hash),
        "seconds":p.time.map_or(0, |time| time.seconds),
        "nanos":p.time.map_or(0, |time| time.nanos),
        "previous":powers(&p.previous),
        "current":powers(&p.current),
        "next":powers(&p.next),
        "next_plus_one":powers(&p.next_plus_one),
        "rotation":rotation,
        "terminal":p.terminal,
    });
    if staking.config().native_lifecycle() {
        macro_rules! receipt {
            ($value:expr) => {
                if let Some(r) = $value {
                    json!({
                        "request_hex": hex::encode(r.request.encode().map_err(|_| StoreError::Integrity)?),
                        "id_hex": hex::encode(r.request.identity().map_err(|_| StoreError::Integrity)?),
                        "accepted_height": r.accepted_height,
                        "accepted_operation": r.accepted_operation,
                        "emitted_height": r.emitted_height,
                        "effective_height": r.effective_height,
                    })
                } else {
                    Value::Null
                }
            };
        }
        projection["schema"] = json!("cec-native-authority-b01-lifecycle-v1");
        projection["retirement"] = receipt!(&p.retirement);
        projection["emergency_removal"] = receipt!(&p.emergency_removal);
        projection["removal_after_rotation"] = receipt!(&p.removal_after_rotation);
    }
    if staking.config().authority_continuity() {
        projection["schema"] = json!("cec-native-authority-b03-continuity-v1");
        projection["live_candidates"] = json!(p.live_candidates.iter().map(|(pool,raw)| json!({"pool_hex":hex::encode(pool),"registration_hex":hex::encode(raw)})).collect::<Vec<_>>());
        projection["live_controls"] = json!(p.live_controls.iter().map(|(raw,h,op)| json!({"candidate_hex":hex::encode(raw),"accepted_height":h,"accepted_operation":op})).collect::<Vec<_>>());
        projection["financial_mapping"] = json!(
            p.financial_mapping
                .iter()
                .map(|(pool, key)| json!({"pool_hex":hex::encode(pool),"key_hex":hex::encode(key)}))
                .collect::<Vec<_>>()
        );
    }
    if genesis
        .ledger()
        .descriptor()
        .dpos_b10_retained_frontier_local()
    {
        let (count, root) = p.control_summary.ok_or(StoreError::Integrity)?;
        // An explicitly separate observation contract. Legacy Go signers must
        // refuse it; a current root is not the complete old signer controls proof.
        projection["schema"] = json!("cec-native-authority-b10-a6-observation-v1");
        projection["signer_authorization"] = json!(false);
        projection["control_count"] = json!(count);
        projection["control_root_hex"] = json!(hex::encode(root));
        projection
            .as_object_mut()
            .ok_or(StoreError::Integrity)?
            .remove("live_controls");
    }
    serde_json::to_vec(&projection).map_err(|_| StoreError::Integrity)
}

fn owner() -> u32 {
    // SAFETY: geteuid takes no arguments and returns the effective local UID.
    unsafe { libc::geteuid() }
}

fn checked_directory(path: &Path) -> Result<Metadata, StoreError> {
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !metadata.is_dir()
        || metadata.uid() != owner()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(StoreError::Permissions);
    }
    Ok(metadata)
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn checked_file(metadata: &Metadata, maximum: u64) -> Result<(), StoreError> {
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != owner()
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(StoreError::Permissions);
    }
    if metadata.len() > maximum {
        return Err(StoreError::Limit);
    }
    Ok(())
}

pub(super) struct ProjectionFile {
    directory: File,
    parent: PathBuf,
}
impl ProjectionFile {
    pub(super) fn open(engine_genesis: &Path) -> Result<Self, StoreError> {
        let parent = engine_genesis.parent().ok_or(StoreError::Configuration)?;
        if engine_genesis.file_name().and_then(|name| name.to_str()) != Some("genesis.json")
            || parent.file_name().and_then(|name| name.to_str()) != Some("config")
        {
            return Err(StoreError::Configuration);
        }
        let metadata = checked_directory(parent)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)?;
        if !same_inode(&metadata, &directory.metadata()?) {
            return Err(StoreError::Permissions);
        }
        Ok(Self {
            directory,
            parent: parent.to_path_buf(),
        })
    }

    pub(super) fn publish(
        &self,
        genesis: &ApplicationGenesis,
        projection: &NativeAuthorityProjection,
    ) -> Result<(), StoreError> {
        let bytes = encode_projection(genesis, projection)?;
        let maximum = if genesis.ledger().descriptor().dpos_authority_continuity() {
            MAX_BYTES
        } else {
            LEGACY_MAX_BYTES
        };
        self.replace_with_limit(&bytes, maximum)
    }

    #[cfg(test)]
    fn replace(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.replace_with_limit(bytes, LEGACY_MAX_BYTES)
    }
    fn replace_with_limit(&self, bytes: &[u8], maximum: u64) -> Result<(), StoreError> {
        if bytes.len() as u64 > maximum {
            return Err(StoreError::Limit);
        }
        if !same_inode(
            &checked_directory(&self.parent)?,
            &self.directory.metadata()?,
        ) {
            return Err(StoreError::Permissions);
        }
        // Resolve the write and rename under the held directory inode. A
        // replaced path cannot redirect a publication into a different slot.
        let dir = PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
        let target = dir.join(NAME);
        match fs::symlink_metadata(&target) {
            Ok(metadata) => checked_file(&metadata, maximum)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pending = dir.join(format!(".{NAME}-{}-{sequence}", std::process::id()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&pending)?;
        let result = (|| {
            checked_file(&file.metadata()?, maximum)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&pending, &target)?;
            self.directory.sync_all()?;
            if !same_inode(
                &checked_directory(&self.parent)?,
                &self.directory.metadata()?,
            ) {
                return Err(StoreError::Permissions);
            }
            Ok(())
        })();
        if result.is_err() {
            // Remove only this call's newly created temporary inode if it has
            // not already been renamed. Keep the writer's committed state.
            let _ = fs::remove_file(&pending);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn operational_entry_frame_is_only_one_rotation() {
        let mut request = [0; ROTATION_BYTES];
        request[..8].copy_from_slice(b"CECROT01");
        let mut tx = Vec::new();
        cec_core::wire::put_bytes(&mut tx, &request).unwrap();
        assert!(framed_rotation(&tx));
        assert!(!framed_rotation(&request));
        tx.push(0);
        assert!(!framed_rotation(&tx));
        tx.pop();
        tx[4] ^= 1;
        assert!(!framed_rotation(&tx));
    }

    #[test]
    fn operational_entry_projection_refuses_replaced_target() {
        let root = std::env::temp_dir().join(format!(
            "cec-native-projection-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let dir = root.join("config");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let projection = ProjectionFile::open(&dir.join("genesis.json")).unwrap();
        projection.replace(b"first").unwrap();
        projection.replace(b"second").unwrap();
        let target = dir.join(NAME);
        assert_eq!(fs::read(&target).unwrap(), b"second");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);
        fs::rename(&target, dir.join("old")).unwrap();
        symlink("old", &target).unwrap();
        assert!(matches!(
            projection.replace(b"unsafe"),
            Err(StoreError::Permissions)
        ));
        assert_eq!(fs::read(dir.join("old")).unwrap(), b"second");
        fs::remove_dir_all(root).unwrap();
    }
}
