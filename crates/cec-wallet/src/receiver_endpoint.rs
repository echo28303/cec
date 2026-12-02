//! Destination-protected adjunct for the explicit receiver recovery routes.
//! Acquisition owns the full signed source check; reopen never reads its files.
use crate::{Result, WalletError, protected_records::SelectedRecordKey};
use cec_abci::{
    genesis::ApplicationGenesis,
    pndr_publication as publication,
    pndr_transport::{ArchiveCodec, UnixTransport},
};
use cec_core::{Id, pndr_publication::Capacity, pndr_s28_grant as grant};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

pub(crate) const NAME: &str = "receiver-endpoint-evidence";
pub(crate) const MAX: usize = 128 * 1024;
const MAGIC: &[u8; 8] = b"CECRXE01";
#[derive(Clone)]
pub(crate) struct Evidence {
    pub(crate) bytes: Arc<Zeroizing<Vec<u8>>>,
    pub(crate) expected: grant::ReceiverEndpointExpectations,
}

pub(crate) fn operational_owner(path: &Path) -> bool {
    let run = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT);
    path.as_os_str() == run.join("desktop/source/account").as_os_str()
}

pub(crate) fn operational_endpoint(path: &Path) -> bool {
    let run = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT);
    path.as_os_str() == run.join("q/c.sock").as_os_str()
}
pub(crate) fn selected(path: &Path) -> bool {
    installed_recovery_endpoint(path).is_some()
        || cec_core::pndr_wallet_w06_s09_binding::R2_ROUTES
            .into_iter()
            .any(|route| {
                path == Path::new(route.restored)
                    || (path.starts_with(route.root)
                        && cec_core::pndr_wallet_w06_s09_binding::is_shared_destination(path))
            })
}

pub(crate) fn installed_recovery_endpoint(path: &Path) -> Option<std::path::PathBuf> {
    use cec_core::{pndr_wallet_gui_s11_binding as s11, pndr_wallet_gui_s25_binding as s25};
    if s25::is_restored_owner_root(path) {
        return Some(Path::new(s25::RUN_ROOT).join("q"));
    }
    (path.as_os_str() == Path::new(s11::RESTORED_OWNER_ROOT).as_os_str())
        .then(|| Path::new(s11::RUN_ROOT).join("p"))
}

impl Evidence {
    pub(crate) fn owner_transport(
        &self,
        endpoint: &Path,
        capacity: Capacity,
        codec: ArchiveCodec,
        genesis: Option<&ApplicationGenesis>,
    ) -> publication::Result<UnixTransport> {
        #[cfg(feature = "pndr-local-network-candidate")]
        if operational_endpoint(endpoint) {
            let genesis = genesis.ok_or(publication::Error::Guarded)?;
            return UnixTransport::new_operational_receiver_endpoint(
                endpoint, capacity, codec, &self.bytes, self.expected,
            )?.with_operational_receiver_deadline(genesis);
        }
        let transport = UnixTransport::new_for_capacity_with_receiver_evidence(
            endpoint,
            capacity,
            codec,
            Arc::from(self.bytes.as_slice()),
            self.expected,
        )?;
        #[cfg(feature = "pndr-local-network-candidate")]
        if endpoint == Path::new(cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT).join("p/c.sock") {
            let genesis = genesis.ok_or(publication::Error::Guarded)?;
            return transport.with_gui_s11_recovery_deadline(genesis);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if endpoint.as_os_str()
            == Path::new(cec_core::pndr_wallet_gui_s25_binding::COORDINATOR).as_os_str()
        {
            let genesis = genesis.ok_or(publication::Error::Guarded)?;
            return transport.with_gui_s25_recovery_deadline(genesis);
        }
        let _ = genesis;
        Ok(transport)
    }

    pub(crate) fn verify(&self) -> Result<()> {
        grant::verify_dpos_receiver_endpoint_evidence(&self.bytes, &self.expected)
            .map(|_| ())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub(crate) fn enrollment(&self) -> Result<&[u8]> {
        self.verify()?;
        Ok(grant::parse_dpos_receiver_endpoint_evidence(&self.bytes)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .enrollment)
    }

    pub(crate) fn original_service_kit(&self) -> Result<&[u8]> {
        self.verify()?;
        Ok(grant::parse_dpos_receiver_endpoint_evidence(&self.bytes)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .original_kit)
    }
    pub(crate) fn expectations_bytes(&self) -> Vec<u8> {
        let mut bytes = self.expected.original.to_vec();
        bytes.extend(self.expected.original_kit_digest);
        bytes.extend(self.expected.enrollment_digest);
        bytes.extend(self.expected.evidence_digest);
        bytes
    }
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(MAGIC.to_vec());
        bytes.extend(self.expectations_bytes());
        bytes.extend((self.bytes.len() as u32).to_be_bytes());
        bytes.extend(self.bytes.as_slice());
        bytes
    }
    pub(crate) fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < 268 || &raw[..8] != MAGIC || raw.len() > MAX {
            return Err(WalletError::RecoveryGuarded);
        }
        let id = |at| -> Result<Id> {
            raw[at..at + 32]
                .try_into()
                .map_err(|_| WalletError::Artifact)
        };
        let expected = grant::ReceiverEndpointExpectations {
            original: raw[8..168].try_into().map_err(|_| WalletError::Artifact)?,
            original_kit_digest: id(168)?,
            enrollment_digest: id(200)?,
            evidence_digest: id(232)?,
        };
        let len = u32::from_be_bytes(
            raw[264..268]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ) as usize;
        if raw.len() != 268 + len {
            return Err(WalletError::RecoveryGuarded);
        }
        let evidence = Self {
            bytes: Arc::new(Zeroizing::new(raw[268..].to_vec())),
            expected,
        };
        evidence.verify()?;
        Ok(evidence)
    }
    pub(crate) fn retain(&self, records: &SelectedRecordKey) -> Result<()> {
        self.verify()?;
        let raw = self.encode();
        retain_exact_record(records, &raw)
    }
}
fn retain_exact_record(records: &SelectedRecordKey, raw: &[u8]) -> Result<()> {
    crate::private_authority_store::accept_protected(
        &records.root().join(NAME),
        raw,
        MAX,
        records,
        |prior| {
            if prior.is_some_and(|prior| prior != raw) {
                return Err(std::io::Error::other("RECEIVER_ENDPOINT_CHANGED"));
            }
            Ok(())
        },
    )
    .map_err(|_| WalletError::RecoveryGuarded)
}
/// Called only by authenticated native recovery after original kit extraction.
/// Completion absence is not permission to reconstruct a lost accepted adjunct.
pub(crate) fn acquire_or_reopen(
    records: &SelectedRecordKey,
    original: &[u8; 160],
    kit: &[u8],
    endpoint: &Path,
    completed: bool,
) -> Result<Option<Evidence>> {
    if installed_recovery_endpoint(records.root()).is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    if !selected(records.root()) {
        return Ok(None);
    }
    match reopen(records, original, kit) {
        Ok(Some(evidence)) => return Ok(Some(evidence)),
        Ok(None) if !completed => (),
        Err(_)
            if !completed
                && records
                    .root()
                    .join(NAME)
                    .with_extension("authority-stage")
                    .exists() =>
        {
            ()
        }
        _ => return Err(WalletError::RecoveryGuarded),
    }
    // Only the installer can reconstruct the deterministic original candidate.
    // retain() compares both selected and pending authenticated bytes exactly;
    // ordinary readers and every completed selection keep refusing pending state.
    Ok(Some(project_original(original, kit, endpoint)?))
}

fn project_original(original: &[u8; 160], kit: &[u8], endpoint: &Path) -> Result<Evidence> {
    let read = |name: &str| crate::secret_store::read_private(&endpoint.join(name), 16384);
    let enrollment = Zeroizing::new(read("enrollment")?);
    let a = Zeroizing::new(read("sa/config")?);
    let b = Zeroizing::new(read("sb/config")?);
    let own = Zeroizing::new(read("own-receive-enrollment")?);
    let ra = Zeroizing::new(read("ra/config")?);
    let rb = Zeroizing::new(read("rb/config")?);
    let raw = grant::project_dpos_receiver_endpoint_evidence(
        original,
        &enrollment,
        kit,
        [&a, &b],
        &own,
        [&ra, &rb],
    )
    .map_err(|_| WalletError::RecoveryGuarded)?;
    let evidence = Evidence {
        expected: grant::ReceiverEndpointExpectations {
            original: *original,
            original_kit_digest: Sha256::digest(kit).into(),
            enrollment_digest: Sha256::digest(&*enrollment).into(),
            evidence_digest: Sha256::digest(&raw).into(),
        },
        bytes: Arc::new(Zeroizing::new(raw)),
    };
    evidence.verify()?;
    Ok(evidence)
}

/// Setup verifies the full original selection before attenuating its grants.
#[cfg(test)]
pub(crate) fn project_gui_s11_installation(
    original: &[u8; 160],
    endpoint: &Path,
) -> Result<Zeroizing<Vec<u8>>> {
    if endpoint.as_os_str()
        != Path::new(cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT).join("p").as_os_str()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let kit = Zeroizing::new(crate::secret_store::read_private(
        &endpoint.join("original-recovery-kit"),
        16384,
    )?);
    Ok(project_original(original, &kit, endpoint)?.encode())
}

/// The owner-installed pin authenticates setup provenance. The independently
/// opened original factor binds the evidence to this account. Once accepted,
/// all ordinary opens take the exact selected bytes from destination custody.
pub(crate) fn acquire_or_reopen_installed(
    records: &SelectedRecordKey,
    original: &[u8; 160],
    kit: &[u8],
    installation: Option<&crate::pndr_owner_runtime::PinnedFile>,
    completed: bool,
) -> Result<Evidence> {
    let endpoint = installed_recovery_endpoint(records.root()).ok_or(WalletError::RecoveryGuarded)?;
    let installation_path = endpoint
        .parent()
        .ok_or(WalletError::RecoveryGuarded)?
        .join("trust")
        .join(NAME);
    let pin = installation
        .map(|pin| {
            if pin.path.as_os_str() != installation_path.as_os_str() {
                return Err(WalletError::RecoveryGuarded);
            }
            let mut digest = [0; 32];
            hex::decode_to_slice(&pin.sha256_hex, &mut digest)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            Ok((pin, digest))
        })
        .transpose()?;
    match reopen(records, original, kit) {
        Ok(Some(evidence)) => {
            if pin
                .is_some_and(|(_, digest)| <Id>::from(Sha256::digest(&*evidence.encode())) != digest)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(evidence);
        }
        Ok(None) if !completed => (),
        Err(_)
            if !completed
                && records
                    .root()
                    .join(NAME)
                    .with_extension("authority-stage")
                    .exists() =>
        {
            ()
        }
        _ => return Err(WalletError::RecoveryGuarded),
    }
    let (pin, digest) = pin.ok_or(WalletError::RecoveryGuarded)?;
    let raw = Zeroizing::new(crate::secret_store::read_private(&pin.path, MAX)?);
    if <Id>::from(Sha256::digest(&*raw)) != digest {
        return Err(WalletError::RecoveryGuarded);
    }
    let evidence = Evidence::decode(&raw)?;
    if evidence.expected.original != *original
        || evidence.expected.original_kit_digest != <Id>::from(Sha256::digest(kit))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(evidence)
}
pub(crate) fn reopen_custody(records: &SelectedRecordKey, original_digest: Id) -> Result<Evidence> {
    let raw = crate::private_authority_store::read_selected_protected(
        &records.root().join(NAME),
        MAX,
        records,
    )
    .map_err(|_| WalletError::RecoveryGuarded)?
    .ok_or(WalletError::RecoveryGuarded)?;
    let raw = Zeroizing::new(raw);
    let evidence = Evidence::decode(&raw)?;
    if <Id>::from(Sha256::digest(evidence.expected.original)) != original_digest {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(evidence)
}
pub(crate) fn reopen(
    records: &SelectedRecordKey,
    original: &[u8; 160],
    kit: &[u8],
) -> Result<Option<Evidence>> {
    let raw = crate::private_authority_store::read_selected_protected(
        &records.root().join(NAME),
        MAX,
        records,
    )
    .map_err(|_| WalletError::RecoveryGuarded)?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let raw = Zeroizing::new(raw);
    let evidence = Evidence::decode(&raw)?;
    if evidence.expected.original != *original
        || evidence.expected.original_kit_digest != <Id>::from(Sha256::digest(kit))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(Some(evidence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn gui_s11_receiver_admission_names_one_exact_destination() {
        let root = Path::new(cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT);
        let destination = root.join("c/recovered");
        assert!(selected(&destination));
        for other in [
            root.join("a/vault/account"),
            root.join("p"),
            root.join("c/recovered/"),
            root.join("c/recovered/."),
            root.join("c/recovered/owner"),
        ] {
            assert!(!selected(&other));
        }
    }

    #[test]
    fn gui_s25_receiver_admission_selects_only_the_restored_q_geometry() {
        use cec_core::pndr_wallet_gui_s25_binding as s25;

        let run = Path::new(s25::RUN_ROOT);
        let destination = Path::new(s25::RESTORED_OWNER_ROOT);
        assert_eq!(installed_recovery_endpoint(destination), Some(run.join("q")));
        for denied in [
            run.join("desktop/source/account"),
            run.join("desktop/destination"),
            destination.join("owner"),
            destination.join("."),
            run.join("q"),
            run.join("restored/bob"),
        ] {
            assert!(!selected(&denied), "{}", denied.display());
        }
    }

    #[test]
    fn encrypted_adjunct_pending_selection_reconciles_exact_original_only() {
        let root = std::env::temp_dir().join(format!(
            "cec-endpoint-record-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let records =
            SelectedRecordKey::from_persisted([11; 32], [12; 32], [13; 32], [14; 32], &root)
                .unwrap();
        let path = root.join(NAME);
        // Persistence-only interruption: the authenticated envelope is staged
        // but not selected. No static-evidence validity is asserted here.
        let original = b"one retained endpoint adjunct original";
        let sealed = records
            .seal(
                &path,
                crate::protected_records::RecordPurpose::Authority,
                original,
                MAX,
            )
            .unwrap();
        fs::write(path.with_extension("authority-lock"), b"").unwrap();
        fs::set_permissions(
            path.with_extension("authority-lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::write(path.with_extension("authority-stage"), &sealed).unwrap();
        fs::set_permissions(
            path.with_extension("authority-stage"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            crate::private_authority_store::read_selected_protected(&path, MAX, &records).is_err()
        );
        assert!(retain_exact_record(&records, b"different candidate").is_err());
        assert_eq!(
            fs::read(path.with_extension("authority-stage")).unwrap(),
            sealed
        );
        retain_exact_record(&records, original).unwrap();
        assert!(!path.with_extension("authority-stage").exists());
        let selected_cipher = fs::read(&path).unwrap();
        assert_ne!(selected_cipher, original);
        let reopened =
            crate::private_authority_store::read_selected_protected(&path, MAX, &records)
                .unwrap()
                .unwrap();
        assert_eq!(reopened, original);
        retain_exact_record(&records, original).unwrap();
        assert_eq!(fs::read(&path).unwrap(), selected_cipher);
        assert!(retain_exact_record(&records, b"replacement").is_err());
        let crossed =
            SelectedRecordKey::from_persisted([11; 32], [15; 32], [13; 32], [14; 32], &root)
                .unwrap();
        assert!(
            crate::private_authority_store::read_selected_protected(&path, MAX, &crossed).is_err()
        );
        drop(crossed);
        drop(records);
        fs::remove_dir_all(root).unwrap();
    }
}
