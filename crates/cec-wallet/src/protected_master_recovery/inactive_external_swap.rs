//! The protected destination retains an exact external swap companion while
//! recovery is inactive. Only the owning application can read its parked bytes.
use super::*;

const PARKED: &str = "restore-v3-external-swap";
const MAGIC: &[u8] = b"CEC-S07-INACTIVE-EXTERNAL-SWAP-v1\0";
const HEADER: usize = MAGIC.len() + 32 + 8;
const MAX_BODY: usize = 40 * 1024 * 1024;
const MAX_RECORD: usize = HEADER + MAX_BODY;

pub(super) fn check_presence(directory: &Path, data: &InactivePayload) -> Result<()> {
    require(
        data.external_swap != Some([0; 32])
            && data.external_swap.is_some() == files::exists(&directory.join(PARKED))?,
    )
}

struct Destination<'a> {
    directory: &'a Path,
    id: Id,
    intent: &'a Intent,
    binding: Id,
}

impl Destination<'_> {
    fn read(&self, data: &InactivePayload) -> Result<(Zeroizing<Vec<u8>>, Id, Zeroizing<Vec<u8>>)> {
        let path = self.directory.join(PARKED);
        let saved = files::read_bound(
            &path,
            MAX_RECORD + crate::protected_records::OVERHEAD,
            self.parent(),
        )?;
        let revision = hash(&saved);
        require(revision != [0; 32])?;
        let raw = records(self.directory, self.id, data)?
            .open(
                &path,
                RecordPurpose::InactiveExternalSwap,
                &saved,
                MAX_RECORD,
            )
            .map_err(refused)?;
        Ok((saved, revision, raw))
    }

    fn parent(&self) -> (u64, u64) {
        (self.intent.device, self.intent.inode)
    }

    fn mutation(&self, operation: Id, revision: Id) -> Id {
        let mut hash = Sha256::new();
        hash.update(b"CEC-S07-INACTIVE-EXTERNAL-SWAP-SELECT-v1\0");
        hash.update(self.binding);
        hash.update(self.id);
        hash.update(operation);
        hash.update(revision);
        hash.finalize().into()
    }
}

struct Original<'a> {
    operation: Id,
    native_source: &'a SourceBinding,
    bytes: &'a [u8],
}

fn unpack(raw: &[u8]) -> Result<(Id, u64, &[u8])> {
    require(raw.len() > HEADER && raw.len() <= MAX_RECORD && raw.starts_with(MAGIC))?;
    let operation = raw[MAGIC.len()..MAGIC.len() + 32]
        .try_into()
        .map_err(refused)?;
    let base = u64::from_be_bytes(raw[MAGIC.len() + 32..HEADER].try_into().map_err(refused)?);
    require(operation != [0; 32])?;
    Ok((operation, base, &raw[HEADER..]))
}

fn require_binding(data: &InactivePayload, destination: &Destination<'_>) -> Result<()> {
    require(
        data.schema == 2
            && data.intent == destination.binding
            && data.record_key != [0; 32]
            && data.acquisition <= 3,
    )
}

fn require_available(data: &InactivePayload, destination: &Destination<'_>) -> Result<()> {
    require_binding(data, destination)?;
    require(!data.paused && !data.exposed)
}

/// A new file precedes its selected Vault anchor. A resumed operation always
/// proves the original bytes, request and base under the held destination lease.
fn stage_record(
    destination: Destination<'_>,
    vault: &mut vault::Vault,
    mut data: InactivePayload,
    current: Credential<'_>,
    original: Original<'_>,
    allow_publish: bool,
    check: &dyn Fn() -> Result<()>,
) -> Result<Id> {
    require_available(&data, &destination)?;
    require(
        matches!(&current, Credential::Password { slot, .. } if *slot == destination.intent.slot)
            && &destination.intent.source == original.native_source
            && original.operation != [0; 32]
            && !original.bytes.is_empty()
            && original.bytes.len() <= MAX_BODY,
    )?;
    let path = destination.directory.join(PARKED);
    let pending = files::exists(
        &destination
            .directory
            .join(VAULT_DIRECTORY)
            .join("CANDIDATE"),
    )?;
    let exists = files::exists(&path)?;
    check()?;
    if !exists {
        require(allow_publish && !pending && data.external_swap.is_none())?;
        vault
            .authenticate_current(unlock(&current))
            .map_err(vault_error)?;
        require(vault.is_protected().map_err(vault_error)?)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(HEADER + original.bytes.len()));
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&original.operation);
        raw.extend_from_slice(&vault.generation().to_be_bytes());
        raw.extend_from_slice(original.bytes);
        let encrypted = records(destination.directory, destination.id, &data)?
            .seal(&path, RecordPurpose::InactiveExternalSwap, &raw, MAX_RECORD)
            .map_err(refused)?;
        check()?;
        files::publish_new_bound(&path, &encrypted, destination.parent())?;
    }
    let (saved, revision, raw) = destination.read(&data)?;
    let (operation, base, bytes) = unpack(&raw)?;
    require(operation == original.operation && bytes == original.bytes)?;
    if let Some(selected) = data.external_swap {
        require(selected == revision && base < vault.generation() && !pending)?;
        vault
            .authenticate_current(unlock(&current))
            .map_err(vault_error)?;
        require(vault.is_protected().map_err(vault_error)?)?;
        files::resync_bound(&path, &saved, destination.parent())?;
        vault.confirm_selected_durable().map_err(vault_error)?;
        check()?;
        return Ok(revision);
    }
    require(base == vault.generation())?;
    if exists {
        files::resync_bound(&path, &saved, destination.parent())?;
    }
    let mutation = destination.mutation(operation, revision);
    check()?;
    if pending {
        vault
            .resume_payload(mutation, base, unlock(&current), |before, after| {
                let validate = || -> Result<()> {
                    let mut before: InactivePayload =
                        serde_json::from_slice(before).map_err(refused)?;
                    require_available(&before, &destination)?;
                    require(before.external_swap.is_none())?;
                    before.external_swap = Some(revision);
                    let expected = Zeroizing::new(serde_json::to_vec(&before).map_err(refused)?);
                    require(expected.as_slice() == after)?;
                    check()
                };
                validate().map_err(|_| vault::Error::Authentication)
            })
            .map_err(vault_error)?;
    } else {
        data.external_swap = Some(revision);
        let payload = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        vault
            .apply(
                mutation,
                base,
                unlock(&current),
                vault::Change::Payload(&payload),
            )
            .map_err(vault_error)?;
    }
    require(vault.is_protected().map_err(vault_error)?)?;
    let selected: InactivePayload = serde_json::from_slice(vault.payload()).map_err(refused)?;
    require_available(&selected, &destination)?;
    require(selected.external_swap == Some(revision))?;
    check_presence(destination.directory, &selected)?;
    check()?;
    Ok(revision)
}

impl InactiveMasterRecovery {
    pub(crate) fn stage_external_swap(
        &mut self,
        current: Credential<'_>,
        operation: Id,
        native_source: &SourceBinding,
        bytes: &[u8],
    ) -> Result<Id> {
        let (intent, binding) = read_intent(&self.directory, self.id)?;
        let data = self.load_payload(binding)?;
        stage_record(
            Destination {
                directory: &self.directory,
                id: self.id,
                intent: &intent,
                binding,
            },
            &mut self.vault,
            data,
            current,
            Original {
                operation,
                native_source,
                bytes,
            },
            true,
            &|| Ok(()),
        )
    }

    pub(crate) fn resume_external_swap(
        directory: &Path,
        id: Id,
        restore_operation: Id,
        current: Credential<'_>,
        operation: Id,
        native_source: &SourceBinding,
        bytes: &[u8],
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Id> {
        let (intent, binding) = read_intent(directory, id)?;
        require(
            intent.operation == restore_operation
                && &intent.source == native_source
                && matches!(&current, Credential::Password { slot, .. } if *slot == intent.slot),
        )?;
        check()?;
        let mut vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&current),
        )
        .map_err(vault_error)?;
        let data: InactivePayload = serde_json::from_slice(vault.payload()).map_err(refused)?;
        stage_record(
            Destination {
                directory,
                id,
                intent: &intent,
                binding,
            },
            &mut vault,
            data,
            current,
            Original {
                operation,
                native_source,
                bytes,
            },
            false,
            check,
        )
    }

    pub(crate) fn open_external_swap(
        &self,
        expected: Id,
        native_source: &SourceBinding,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (intent, binding) = read_intent(&self.directory, self.id)?;
        require(
            &intent.source == native_source
                && expected != [0; 32]
                && self.vault.is_protected().map_err(vault_error)?,
        )?;
        let data = self.load_payload(binding)?;
        let destination = Destination {
            directory: &self.directory,
            id: self.id,
            intent: &intent,
            binding,
        };
        require_binding(&data, &destination)?;
        require(data.external_swap == Some(expected))?;
        let (_, revision, raw) = destination.read(&data)?;
        let (_, base, bytes) = unpack(&raw)?;
        require(
            revision == expected
                && base < self.vault.generation()
                && self.vault.is_protected().map_err(vault_error)?,
        )?;
        Ok(Zeroizing::new(bytes.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn parked_file_and_candidate_continue_only_the_original() {
        let directory = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cec-s07-parked-{}", hex::encode(random().unwrap())));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let metadata = std::fs::symlink_metadata(&directory).unwrap();
        let id = [41; 32];
        let operation = [42; 32];
        let intent = Intent {
            schema: 1,
            purpose: "inactive-fullwallet-v3".into(),
            id,
            operation: [43; 32],
            source: SourceBinding {
                package_id: [44; 32],
                ciphertext_digest: [45; 32],
                ciphertext_len: 16,
            },
            location: location(&directory),
            device: metadata.dev(),
            inode: metadata.ino(),
            slot: [46; 16],
            body_digest: [47; 32],
            trust_digest: [48; 32],
        };
        let intent_bytes = serde_json::to_vec(&intent).unwrap();
        let binding = hash(&intent_bytes);
        files::publish_new(&directory.join(MARKER), &local_custody::marker_bytes(id)).unwrap();
        files::publish_new(&directory.join(INTENT), &intent_bytes).unwrap();
        let data = InactivePayload {
            schema: 2,
            intent: binding,
            root: [49; 32],
            key: [50; 32],
            lineage: [51; 32],
            record_key: [52; 32],
            paused: false,
            exposed: false,
            acquisition: 0,
            personal_records_initialized: false,
            onboarding: None,
            external_swap: None,
        };
        let password = b"disposable inactive stage";
        let credential = || Credential::Password {
            slot: intent.slot,
            password,
        };
        let vault_path = directory.join(VAULT_DIRECTORY);
        let mut vault = vault::Vault::create_recovered(
            &vault_path,
            id,
            &Zeroizing::new(serde_json::to_vec(&data).unwrap()),
            protection(Protection::Password {
                slot: intent.slot,
                password,
            }),
        )
        .unwrap();
        let parked = directory.join(PARKED);
        let candidate = vault_path.join("CANDIDATE");
        let current = vault_path.join("CURRENT");
        let initial_current = std::fs::read(&current).unwrap();
        let bytes = b"disposable exact protected original bytes";
        let resume = |operation, source: &SourceBinding, bytes: &[u8]| {
            InactiveMasterRecovery::resume_external_swap(
                &directory,
                id,
                intent.operation,
                credential(),
                operation,
                source,
                bytes,
                &|| Ok(()),
            )
        };
        assert!(
            stage_record(
                Destination {
                    directory: &directory,
                    id,
                    intent: &intent,
                    binding
                },
                &mut vault,
                data,
                credential(),
                Original {
                    operation,
                    native_source: &intent.source,
                    bytes
                },
                true,
                &|| require(!parked.exists()),
            )
            .is_err()
        );
        let saved = std::fs::read(&parked).unwrap();
        assert!(!saved.windows(bytes.len()).any(|window| window == bytes));
        assert!(!candidate.exists());
        assert_eq!(std::fs::read(&current).unwrap(), initial_current);
        drop(vault);
        assert!(resume([53; 32], &intent.source, bytes).is_err());
        assert!(resume(operation, &intent.source, b"different bytes").is_err());
        assert!(!candidate.exists());
        vault::fail_next_selection();
        assert!(resume(operation, &intent.source, bytes).is_err());
        let candidate_bytes = std::fs::read(&candidate).unwrap();
        let mut wrong_source = intent.source.clone();
        wrong_source.ciphertext_len += 1;
        assert!(resume(operation, &wrong_source, bytes).is_err());
        assert_eq!(std::fs::read(&candidate).unwrap(), candidate_bytes);
        let revision = resume(operation, &intent.source, bytes).unwrap();
        assert_eq!(revision, hash(&saved));
        assert_eq!(std::fs::read(&current).unwrap(), candidate_bytes);
        assert_eq!(resume(operation, &intent.source, bytes).unwrap(), revision);
        assert_eq!(std::fs::read(&parked).unwrap(), saved);
        assert!(!candidate.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
