//! Native-only full-root capture. The vault, single Catalog and canonical setup
//! leases remain held through saved publication and source rechecks. No writer.
use super::*;
use crate::pndr_recovery_kit::{ArchiveWorkerPin, TransportMode};
use crate::wallet_accounts::AccountContext;
use crate::{
    protected_records::SelectedRecordKey,
    wallet_recovery_package::{
        self as recovery, AccountExpectation, IntendedCapture, OfflineChecker, RecoveryCapture,
        RecoveryPreview,
    },
};
use cec_wallet_catalog::Account;
use std::os::unix::ffi::OsStrExt;

struct SourceRequest {
    binding: AccountBinding,
    archive: ArchiveWorkerPin,
}

// This parser is ONLY for the original request already authenticated by the
// location-bound vault. It establishes historical capture identity, never an
// active ApplicationGenesis, current proof artifact or ledger freshness claim.
fn source_request(data: &Payload, request: &setup::CreateWallet) -> Result<SourceRequest> {
    let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
    source_material_request(material, request)
}
fn source_material_request(
    material: &Material,
    request: &setup::CreateWallet,
) -> Result<SourceRequest> {
    use crate::wallet_store::pndr_recovery::Decoder;
    let raw = &material.request;
    if raw.is_empty()
        || raw.len() > 32768
        || material.phase != FinancialPhase::Initialized
        || request.command_id == [0; 16]
        || request.transport != TransportMode::Off
        || !request.directory.is_absolute()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut reader = Decoder::new(raw);
    const TAG: &[u8] = b"CEC-PNDR-PROTECTED-INITIALIZATION\x01";
    if reader.take(TAG.len())? != TAG
        || reader.array::<16>()? != request.command_id
        || reader.take(1)? != [0]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let ids: [Id; 6] = [
        reader.array()?,
        reader.array()?,
        reader.array()?,
        reader.array()?,
        reader.array()?,
        reader.array()?,
    ];
    if ids.contains(&[0; 32]) {
        return Err(WalletError::RecoveryGuarded);
    }
    // Operational enrollment already requires a nonzero original height. This
    // preserves that historical precondition without asserting current height.
    if reader.u64()? == 0 {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut paths = Vec::with_capacity(5);
    for _ in 0..5 {
        let bytes = reader.blob(4096)?;
        let path = Path::new(std::ffi::OsStr::from_bytes(bytes));
        if bytes.is_empty()
            || bytes.contains(&0)
            || !path.is_absolute()
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        paths.push(path.to_path_buf());
    }
    reader.end()?;
    if paths[0] != request.directory
        || material.request_digest != <Id>::from(Sha256::digest(raw))
        || material.backend.version == 0
        || material.backend.opaque_id == [0; 32]
        || material.backend.configuration != ids[1]
        || material.backend.profile != ids[2]
        || material.backend.genesis != ids[3]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(SourceRequest {
        binding: AccountBinding {
            backend: material.backend.clone(),
            context: AccountContext {
                network: ids[0],
                configuration: ids[1],
                profile: ids[2],
                genesis: ids[3],
            },
        },
        archive: ArchiveWorkerPin {
            path: paths.pop().ok_or(WalletError::Artifact)?,
            sha256: ids[5],
        },
    })
}

fn check_historical_context(selected: &SelectedOwner, binding: &AccountBinding) -> Result<()> {
    // Reuse the maintained original-enrollment layout interpretation, rather
    // than introduce another Original160 decoder for this inactive boundary.
    let expected = selected.expected_kit_account()?;
    if [
        expected.network,
        expected.config,
        expected.profile,
        expected.genesis,
    ] != [
        binding.context.network,
        binding.context.configuration,
        binding.context.profile,
        binding.context.genesis,
    ] {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

pub(crate) struct ProtectedCapture<'a> {
    custody: &'a ProtectedSetup,
    catalog: Catalog,
    setup_lease: File,
    selected: SelectedOwner,
    configuration: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    generation: u64,
    original_binding: Id,
    catalog_binding: Id,
    vault_identity: (u64, u64),
    source_binding: Id,
    intended: IntendedCapture,
    accounts: Vec<Account>,
    capture: RecoveryCapture,
}

impl ProtectedSetup {
    /// Scoped record access solely to decode an existing encrypted continuation.
    /// The caller must reacquire full guarded capture and compare its source
    /// before admission; this capability grants no capture or writer authority.
    pub(crate) fn portable_source_records(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
    ) -> Result<SelectedRecordKey> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        if request.directory != self.directory.join("account") {
            return Err(WalletError::RecoveryGuarded);
        }
        let source = source_request(&data, request)?;
        let selected = self.issue(&data, &source.binding)?;
        check_historical_context(&selected, &source.binding)?;
        selected.portable_record_key()
    }

    pub(crate) fn capture_portable(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        context: Id,
        checker: &OfflineChecker,
    ) -> Result<ProtectedCapture<'_>> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        if request.directory != self.directory.join("account") {
            return Err(WalletError::RecoveryGuarded);
        }
        let source = source_request(&data, request)?;
        let binding = &source.binding;
        let configuration = self.configuration_check()?;
        let vault_identity = vault_identity(self)?;
        // Keep THIS authenticated Catalog for allocation, checkpoint and all
        // source rechecks. Never reopen it under the setup lease.
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)?;
        let catalog_binding = catalog.capture_source_binding().map_err(catalog_error)?;
        let receipt = data
            .allocation_receipt
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if receipt.command != data.allocation {
            return Err(WalletError::RecoveryGuarded);
        }
        let root = RootSecret::from_bytes(data.root);
        let allocated = AllocatedAccount::authenticate(
            &catalog,
            &root,
            data.allocation.scope,
            receipt,
            receipt.path,
        )?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let row = catalog
            .accounts()
            .map_err(catalog_error)?
            .iter()
            .find(|a| a.path == receipt.path)
            .ok_or(WalletError::RecoveryGuarded)?;
        if row.backend.as_ref() != Some(&binding.backend) {
            return Err(WalletError::RecoveryGuarded);
        }
        let identity = allocated.identity_with_digest(
            binding,
            request,
            Sha256::digest(&material.request).into(),
        )?;
        if identity.association != material.association
            || identity.request_digest != material.request_digest
            || identity.leaf.borrow_for_nam() != &material.secrets[..32]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let setup_lease = setup::protected_setup_lease(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        let selected = self.issue(&data, binding)?;
        check_historical_context(&selected, binding)?;
        selected.check_portable_source_records(&material.request, &source.archive)?;
        let original_binding = selected.portable_source_binding()?;
        let receipt = data
            .allocation_receipt
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let accounts = catalog.accounts().map_err(catalog_error)?.to_vec();
        let account = accounts
            .iter()
            .find(|a| a.path == receipt.path)
            .ok_or(WalletError::RecoveryGuarded)?
            .clone();
        let (factor, trust, expected) = selected.portable_original(receipt.path)?;
        let intended = IntendedCapture {
            catalog: catalog.identity().map_err(catalog_error)?,
            accounts: vec![AccountExpectation {
                allocation: receipt.clone(),
                account,
                expected,
                trust,
                kit_digest: Sha256::digest(factor.kit.as_slice()).into(),
                card_digest: Sha256::digest(factor.card.as_slice()).into(),
            }],
        };
        // All Catalog rows enter the encrypted checkpoint. The shared validator
        // enumerates known uncovered rows instead of claiming one kit covers all.
        let checkpoint = Zeroizing::new(catalog.capture_checkpoint_bytes().map_err(catalog_error)?);
        let raw = recovery::wire::encode_portable(&recovery::wire::Payload {
            root: Zeroizing::new(data.root),
            key: Zeroizing::new(data.catalog_key),
            checkpoint,
            catalog: intended.catalog.clone(),
            recipient: context,
            factors: vec![factor],
        })?;
        let capture = recovery::validate_portable(raw, &intended, checker)?.into_capture();
        let mut hash = Sha256::new();
        hash.update(b"CEC-W05-PROTECTED-CAPTURE-SOURCE-v1\0");
        hash.update(self.id);
        hash.update(self.generation().to_be_bytes());
        hash.update(original_binding);
        hash.update(catalog_binding);
        hash.update(vault_identity.0.to_be_bytes());
        hash.update(vault_identity.1.to_be_bytes());
        hash.update(intended.catalog.scope.wallet_id);
        hash.update(intended.catalog.scope.root_ref);
        hash.update(intended.catalog.generation.to_be_bytes());
        hash.update(intended.catalog.digest);
        // Root/key are authenticated by custody and the shared body validator.
        // These inputs prevent accepting a replaced custody payload with an
        // otherwise self-consistent Catalog. Only this opaque digest leaves.
        hash.update(data.root);
        hash.update(data.catalog_key);
        let guard = ProtectedCapture {
            custody: self,
            catalog,
            setup_lease,
            selected,
            configuration,
            generation: self.generation(),
            original_binding,
            catalog_binding,
            vault_identity,
            source_binding: hash.finalize().into(),
            intended,
            accounts,
            capture,
        };
        guard.recheck()?;
        Ok(guard)
    }
}

impl ProtectedCapture<'_> {
    pub(crate) fn recheck(&self) -> Result<()> {
        if !(self.configuration)()
            || self.custody.generation() != self.generation
            || vault_identity(self.custody)? != self.vault_identity
            || self.catalog.identity().map_err(catalog_error)? != self.intended.catalog
            || self
                .catalog
                .capture_source_binding()
                .map_err(catalog_error)?
                != self.catalog_binding
            || self.selected.portable_source_binding()? != self.original_binding
        {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(&self.custody.directory, self.custody.id)?;
        recovery::files::lease_current(
            &self.selected.directory().join("setup.lock"),
            &self.setup_lease,
        )
    }
    pub(crate) fn body(&self) -> &[u8] {
        &self.capture.raw
    }
    pub(crate) fn preview(&self) -> &RecoveryPreview {
        self.capture.preview()
    }
    pub(crate) fn intended(&self) -> &IntendedCapture {
        &self.intended
    }
    pub(crate) fn captured_accounts(&self) -> &[Account] {
        &self.accounts
    }
    pub(crate) fn record_key(&self) -> SelectedRecordKey {
        self.selected.records().clone()
    }
    pub(crate) fn source_binding(&self) -> Id {
        self.source_binding
    }
}

fn vault_identity(custody: &ProtectedSetup) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(custody.directory.join(VAULT_DIRECTORY).join("CURRENT"))
        .map_err(|_| WalletError::Io)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.nlink() != 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok((metadata.dev(), metadata.ino()))
}

/// Explicit conversion of the authenticated 233-byte native trust card. Values
/// must match independent custody, then the strict W03 JSON parser checks the
/// produced representation. The original saved CECS26KIT v2 remains untouched.
pub(super) fn strict_card(
    raw: &[u8],
    expected: &crate::pndr_recovery_kit::KitTrust,
) -> Result<Zeroizing<Vec<u8>>> {
    use crate::pndr_recovery_kit::{KitTrust, TransportMode};
    if raw.len() != 233 {
        return Err(WalletError::Artifact);
    }
    let trust = KitTrust {
        original: raw[..160].try_into().map_err(|_| WalletError::Artifact)?,
        receive_root: raw[160..192]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        change_root: raw[192..224]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        required_until: u64::from_be_bytes(
            raw[224..232]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ),
        transport: match raw[232] {
            0 => TransportMode::Off,
            1 => TransportMode::Tor,
            _ => return Err(WalletError::Artifact),
        },
    };
    if trust != *expected {
        return Err(WalletError::RecoveryGuarded);
    }
    #[derive(Serialize)]
    struct Card {
        original: String,
        receive_root: String,
        change_root: String,
        required_until: u64,
        transport: TransportMode,
    }
    let card = Zeroizing::new(
        serde_json::to_vec(&Card {
            original: hex::encode(trust.original),
            receive_root: hex::encode(trust.receive_root),
            change_root: hex::encode(trust.change_root),
            required_until: trust.required_until,
            transport: trust.transport,
        })
        .map_err(|_| WalletError::Artifact)?,
    );
    if recovery::parse_card(&card)? != trust {
        return Err(WalletError::Artifact);
    }
    Ok(card)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_source_request_is_closed_bounded_and_context_bound() {
        let request = setup::CreateWallet {
            command_id: [7; 16],
            directory: "/capture/account".into(),
            transport: TransportMode::Off,
        };
        let raw_request = |paths: [&[u8]; 5]| {
            let mut raw = b"CEC-PNDR-PROTECTED-INITIALIZATION\x01".to_vec();
            raw.extend(request.command_id);
            raw.push(0);
            for id in 1..=6 {
                raw.extend([id; 32]);
            }
            raw.extend(1u64.to_be_bytes());
            for path in paths {
                raw.extend((path.len() as u32).to_be_bytes());
                raw.extend(path);
            }
            raw
        };
        let paths: [&[u8]; 5] = [
            b"/capture/account",
            b"/capture/helper",
            b"/capture/genesis",
            b"/capture/history",
            b"/capture/worker",
        ];
        let raw = raw_request(paths);
        let mut material = Material {
            request_digest: Sha256::digest(&raw).into(),
            request: raw,
            association: [8; 32],
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [9; 32],
                version: 1,
                configuration: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            secrets: vec![1; 224],
            wrapping: Vec::new(),
            wallet_id: [10; 32],
            phase: FinancialPhase::Initialized,
            original: None,
            selected_head: None,
            generation: None,
            operation: None,
        };
        let parsed = source_material_request(&material, &request).unwrap();
        assert!(
            parsed.binding.context
                == AccountContext {
                    network: [1; 32],
                    configuration: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32]
                }
        );
        assert_eq!(parsed.archive.path, Path::new("/capture/worker"));
        assert_eq!(parsed.archive.sha256, [6; 32]);
        let height_offset = b"CEC-PNDR-PROTECTED-INITIALIZATION\x01".len() + 16 + 1 + 6 * 32;
        material.request[height_offset..height_offset + 8].fill(0);
        material.request_digest = Sha256::digest(&material.request).into();
        assert!(source_material_request(&material, &request).is_err());
        material.request = raw_request(paths);
        material.request_digest = Sha256::digest(&material.request).into();
        let wrong_command = setup::CreateWallet {
            command_id: [8; 16],
            directory: request.directory.clone(),
            transport: TransportMode::Off,
        };
        assert!(source_material_request(&material, &wrong_command).is_err());
        let wrong_transport = setup::CreateWallet {
            command_id: request.command_id,
            directory: request.directory.clone(),
            transport: TransportMode::Tor,
        };
        assert!(source_material_request(&material, &wrong_transport).is_err());
        material.backend.profile = [5; 32];
        assert!(source_material_request(&material, &request).is_err());
        material.backend.profile = [3; 32];
        material.request.push(0);
        material.request_digest = Sha256::digest(&material.request).into();
        assert!(source_material_request(&material, &request).is_err());
        material.request = raw_request(paths);
        material.request_digest = [0; 32];
        assert!(source_material_request(&material, &request).is_err());
        let mut changed = paths;
        changed[4] = b"/capture/../worker";
        material.request = raw_request(changed);
        material.request_digest = Sha256::digest(&material.request).into();
        assert!(source_material_request(&material, &request).is_err());
        let oversized = vec![b'a'; 4097];
        changed[4] = &oversized;
        material.request = raw_request(changed);
        material.request_digest = Sha256::digest(&material.request).into();
        assert!(source_material_request(&material, &request).is_err());
        // The maintained format permits all five independent paths up to 4096
        // bytes; the earlier 16KiB payload cap must not reject this valid request.
        let long = format!("/{}", "a".repeat(4095));
        material.request = raw_request([
            paths[0],
            long.as_bytes(),
            long.as_bytes(),
            long.as_bytes(),
            long.as_bytes(),
        ]);
        material.request_digest = Sha256::digest(&material.request).into();
        assert!(material.request.len() > 16384);
        assert!(source_material_request(&material, &request).is_ok());
    }
    #[test]
    fn saved_binary_card_conversion_checks_custody_and_exact_length() {
        use crate::pndr_recovery_kit::{KitTrust, TransportMode};
        let trust = KitTrust {
            original: [1; 160],
            receive_root: [2; 32],
            change_root: [3; 32],
            required_until: 500,
            transport: TransportMode::Off,
        };
        let mut raw = Vec::new();
        raw.extend(trust.original);
        raw.extend(trust.receive_root);
        raw.extend(trust.change_root);
        raw.extend(trust.required_until.to_be_bytes());
        raw.push(0);
        let card = strict_card(&raw, &trust).unwrap();
        assert!(recovery::parse_card(&card).unwrap() == trust);
        assert!(strict_card(&raw[..232], &trust).is_err());
        raw.push(0);
        assert!(strict_card(&raw, &trust).is_err());
        raw.pop();
        raw[0] ^= 1;
        assert!(strict_card(&raw, &trust).is_err());
        raw[0] ^= 1;
        raw[232] = 2;
        assert!(strict_card(&raw, &trust).is_err());
    }
}
