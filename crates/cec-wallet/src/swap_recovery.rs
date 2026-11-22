//! Protected original swap checkpoint. Import authenticates immutable data and
//! remains inactive: no financial actor, provider, FENCE, signature or dispatch.
//! A selected trade does not attenuate the imported external key/native kit.
use crate::pndr_recovery_kit::{
    ArchiveWorkerPin, ExpectedKitAccount, KitCheckRequest, KitTrust, RecoveryFactor,
    SoftwareRecoveryKitV1, TransportMode,
};
pub struct OfflineChecker {
    pub worker: ArchiveWorkerPin,
    pub workspace: PathBuf,
}
use crate::{Result, WalletError, pndr_owner_setup as setup, wallet_store::WalletStore};
pub use age::x25519::{Identity, Recipient};
use cec_swap_core::{
    nam_terms::{ExpectedTerms, NativeContext, Role, SignedTerms},
    store::{EncryptedJournal, JournalCheckpoint, PortableJournal},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[path = "wallet_recovery_package/files.rs"]
mod files;
#[cfg(test)]
mod tests;
mod wire;

// Complete journals are bounded to 64 MiB ciphertext by their own codec. Their
// current JSON byte-array encoding expands at most fourfold; never prune to fit.
pub const MAX_PLAINTEXT: usize = 272 * 1024 * 1024;
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 1024 * 1024;
const MAX_SELECTION: usize = 32768;
const MAX_NATIVE: usize = 8 * 1024 * 1024;
const MAX_KIT: usize = 3 * 1024 * 1024;
const MAX_CARD: usize = 4096;
const OUTER: &[u8; 8] = b"CECS08RE";
fn digest(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn external<T>(r: cec_swap_core::Result<T>) -> Result<T> {
    r.map_err(|_| WalletError::RecoveryGuarded)
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Bitcoin,
    LocalEvm,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInputs {
    pub backend: Backend,
    pub owner: [u8; 32],
    pub trade: [u8; 32],
    pub role: Role,
    pub identity: [u8; 32],
    pub signed_terms: Vec<u8>,
    pub expected_terms: Vec<u8>,
    pub native_context: NativeContext,
}
#[derive(Clone, PartialEq, Eq)]
pub enum NativeExpectation {
    Original {
        trust: KitTrust,
        expected: ExpectedKitAccount,
        kit_digest: [u8; 32],
        card_digest: [u8; 32],
        checkpoint: [u8; 32],
    },
    /// Test-only marker. It carries no kit and can never activate a native owner.
    #[cfg(test)]
    SyntheticComponent { checkpoint: [u8; 32] },
}
impl NativeExpectation {
    pub fn checkpoint(&self) -> [u8; 32] {
        match self {
            Self::Original { checkpoint, .. } => *checkpoint,
            #[cfg(test)]
            Self::SyntheticComponent { checkpoint } => *checkpoint,
        }
    }
}
#[derive(Clone)]
pub struct IntendedCapture {
    pub inputs: CaptureInputs,
    pub selection_digest: [u8; 32],
    pub journal: JournalCheckpoint,
    pub native: NativeExpectation,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub owner: [u8; 32],
    pub trade: [u8; 32],
    pub role: Role,
    pub content_digest: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub journal: JournalCheckpoint,
    pub native_checkpoint: [u8; 32],
}
/// Independently retain/select this record before loss. Its presence adjacent
/// to a package is never evidence that it is the latest checkpoint.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub preview: Preview,
    pub ciphertext_digest: [u8; 32],
}

struct OriginalSource<'a> {
    store: &'a mut WalletStore,
    setup: PathBuf,
    lease: File,
    native: Zeroizing<Vec<u8>>,
    native_checkpoint: [u8; 32],
    stamps: Vec<(&'static str, [u8; 32])>,
}
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
struct SelectedOriginalSource<'a> {
    store: &'a mut WalletStore,
    selected: &'a crate::protected_setup::SelectedOwner,
    lease: File,
    source_binding: [u8; 32],
    native: Zeroizing<Vec<u8>>,
    native_checkpoint: [u8; 32],
    kit: Zeroizing<Vec<u8>>,
    card: Zeroizing<Vec<u8>>,
}
const SOURCE_FILES: &[(&str, usize)] = &[
    ("original-kit", MAX_KIT),
    ("recovery-card.json", MAX_CARD),
    ("original", 160),
    ("identity-ready", 32),
    ("setup-command", 65536),
];
/// Holds the actual native owner borrow, existing external writer lease and
/// original setup lease through publication, file EOF checking and source recheck.
pub struct CaptureGuard<'a> {
    original: Option<OriginalSource<'a>>,
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    selected_original: Option<SelectedOriginalSource<'a>>,
    journal: &'a EncryptedJournal,
    portable: PortableJournal,
    external_checkpoint: Option<JournalCheckpoint>,
    selection_path: PathBuf,
    selection: Zeroizing<Vec<u8>>,
    signer_path: PathBuf,
    signer: Zeroizing<[u8; 32]>,
    checkpoint: [u8; 32],
}
impl<'a> CaptureGuard<'a> {
    pub fn acquire(
        store: &'a mut WalletStore,
        trade: [u8; 32],
        setup_directory: &Path,
        journal: &'a EncryptedJournal,
        selection_path: &Path,
        signer_path: &Path,
    ) -> Result<Self> {
        let lease = setup::recovery_capture_lease(setup_directory)?;
        // Establish the actual enrolled remote checkpoint once. Guarded source
        // rechecks reuse its exact identity under the held native owner lock.
        store.verify_swap_recovery_checkpoint()?;
        let state = store.capture_swap_recovery_state(&trade)?;
        state.external.require_legacy_signer()?;
        require(
            state.external.selection_path == selection_path
                && state.external.signer_key_path == signer_path,
        )?;
        let (journal_directory, journal_keyring) = journal.source_paths();
        require(
            state.external.directory == journal_directory
                && state.external.keyring == journal_keyring,
        )?;
        require(state.external.selection == digest(&files::read(selection_path, MAX_SELECTION)?))?;
        let native_checkpoint = state.checkpoint_identity()?;
        let native = state.canonical_bytes()?;
        require(native.len() <= MAX_NATIVE)?;
        let stamps = SOURCE_FILES
            .iter()
            .map(|&(n, c)| Ok((n, digest(&files::read(&setup_directory.join(n), c)?))))
            .collect::<Result<Vec<_>>>()?;
        // Dedicated signer: this bounded slice refuses a complete-coverage
        // claim when another known journal exists under the same owner.
        let owner = selection_path.parent().ok_or(WalletError::Permissions)?;
        require(
            selection_path == owner.join("swap-external-selection.json")
                && signer_path == owner.join("swap-external-key"),
        )?;
        let external_dir = owner.join("swap-external");
        for entry in std::fs::read_dir(&external_dir).map_err(|_| WalletError::Io)? {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            require(
                name == std::ffi::OsStr::new(&hex::encode(trade))
                    || name == std::ffi::OsStr::new(&format!("{}-keyring", hex::encode(trade))),
            )?;
        }
        let mut guard = Self::base(journal, selection_path, signer_path, native_checkpoint)?;
        guard.original = Some(OriginalSource {
            store,
            setup: setup_directory.to_owned(),
            lease,
            native,
            native_checkpoint,
            stamps,
        });
        guard.recheck(trade)?;
        Ok(guard)
    }
    /// Capture the same original kit under existing protected account custody.
    /// This holds the native writer, selected setup lease and external writer
    /// until saved EOF validation and final source recheck have completed.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn acquire_selected(
        store: &'a mut WalletStore,
        selected: &'a crate::protected_setup::SelectedOwner,
        path: cec_wallet_keys::DerivationPath,
        trade: [u8; 32],
        journal: &'a EncryptedJournal,
        selection_path: &Path,
        signer_path: &Path,
    ) -> Result<Self> {
        let lease = selected.setup_lease()?;
        store.verify_swap_recovery_checkpoint()?;
        let state = store.capture_swap_recovery_state(&trade)?;
        state.external.require_legacy_signer()?;
        let expected = selected.expected_kit_account()?;
        require(state.owner == expected.owner)?;
        let (journal_directory, journal_keyring) = journal.source_paths();
        require(
            state.external.selection_path == selection_path
                && state.external.signer_key_path == signer_path
                && state.external.directory == journal_directory
                && state.external.keyring == journal_keyring
                && selection_path == selected.directory().join("swap-external-selection.json")
                && signer_path == selected.directory().join("swap-external-key"),
        )?;
        let selection = selected.read(selection_path, MAX_SELECTION)?;
        require(state.external.selection == digest(&selection))?;
        let parsed: crate::swap_owner::ExternalSelection =
            serde_json::from_slice(&selection).map_err(|_| WalletError::Artifact)?;
        let pin = match &parsed {
            crate::swap_owner::ExternalSelection::Bitcoin(s) => &s.signer_key,
            crate::swap_owner::ExternalSelection::Evm(s) => &s.signer_key,
        };
        let raw = selected.read(signer_path, 32)?;
        require(pin.path == signer_path && pin.sha256_hex == hex::encode(digest(&raw)))?;
        let signer = Zeroizing::new(
            raw.as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        // Preserve the dedicated signer coverage rule used by legacy capture.
        for entry in std::fs::read_dir(selected.directory().join("swap-external"))
            .map_err(|_| WalletError::Io)?
        {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            require(
                name == std::ffi::OsStr::new(&hex::encode(trade))
                    || name == std::ffi::OsStr::new(&format!("{}-keyring", hex::encode(trade))),
            )?;
        }
        let (factor, trust, account) = selected.portable_original(path)?;
        require(account == expected && parse_card(&factor.card)? == trust)?;
        let native_checkpoint = state.checkpoint_identity()?;
        let native = state.canonical_bytes()?;
        require(native.len() <= MAX_NATIVE)?;
        let portable = external(journal.capture_complete())?;
        let external_checkpoint = external(portable.checkpoint())?;
        let mut guard = Self {
            original: None,
            selected_original: Some(SelectedOriginalSource {
                store,
                selected,
                lease,
                source_binding: selected.portable_source_binding()?,
                native,
                native_checkpoint,
                kit: factor.kit,
                card: factor.card,
            }),
            journal,
            portable,
            external_checkpoint: Some(external_checkpoint),
            selection_path: selection_path.into(),
            selection,
            signer_path: signer_path.into(),
            signer,
            checkpoint: native_checkpoint,
        };
        guard.recheck(trade)?;
        Ok(guard)
    }
    pub(crate) fn external_checkpoint(&self) -> Result<JournalCheckpoint> {
        self.external_checkpoint.ok_or(WalletError::RecoveryGuarded)
    }
    fn base(
        journal: &'a EncryptedJournal,
        selection_path: &Path,
        signer_path: &Path,
        checkpoint: [u8; 32],
    ) -> Result<Self> {
        require(checkpoint != [0; 32])?;
        let selection = files::read(selection_path, MAX_SELECTION)?;
        let parsed: crate::swap_owner::ExternalSelection =
            serde_json::from_slice(&selection).map_err(|_| WalletError::Artifact)?;
        let pin = match &parsed {
            crate::swap_owner::ExternalSelection::Bitcoin(s) => &s.signer_key,
            crate::swap_owner::ExternalSelection::Evm(s) => &s.signer_key,
        };
        require(pin.path == signer_path)?;
        let raw = files::read(signer_path, 32)?;
        let signer = Zeroizing::new(
            raw.as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        let portable = external(journal.capture_complete())?;
        Ok(Self {
            original: None,
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            selected_original: None,
            journal,
            portable,
            external_checkpoint: None,
            selection_path: selection_path.to_owned(),
            selection,
            signer_path: signer_path.to_owned(),
            signer,
            checkpoint,
        })
    }
    #[cfg(test)]
    pub fn synthetic_component(
        journal: &'a EncryptedJournal,
        selection_path: &Path,
        signer_path: &Path,
        checkpoint: [u8; 32],
    ) -> Result<Self> {
        Self::base(journal, selection_path, signer_path, checkpoint)
    }
    fn native_material(
        &self,
    ) -> Result<(
        Zeroizing<Vec<u8>>,
        Zeroizing<Vec<u8>>,
        Zeroizing<Vec<u8>>,
        bool,
    )> {
        if let Some(source) = &self.original {
            return Ok((
                Zeroizing::new(source.native.to_vec()),
                files::read(&source.setup.join("original-kit"), MAX_KIT)?,
                files::read(&source.setup.join("recovery-card.json"), MAX_CARD)?,
                false,
            ));
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if let Some(source) = &self.selected_original {
            return Ok((
                Zeroizing::new(source.native.to_vec()),
                Zeroizing::new(source.kit.to_vec()),
                Zeroizing::new(source.card.to_vec()),
                false,
            ));
        }
        Ok((
            Zeroizing::new(Vec::new()),
            Zeroizing::new(Vec::new()),
            Zeroizing::new(Vec::new()),
            true,
        ))
    }
    fn protected_original(&self) -> bool {
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        {
            self.selected_original.is_some()
        }
        #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
        {
            false
        }
    }
    fn recheck(&mut self, trade: [u8; 32]) -> Result<()> {
        let read_source = |path: &Path, max| {
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            if let Some(source) = &self.selected_original {
                return source.selected.read(path, max);
            }
            files::read(path, max)
        };
        require(
            read_source(&self.selection_path, MAX_SELECTION)?.as_slice()
                == self.selection.as_slice(),
        )?;
        require(read_source(&self.signer_path, 32)?.as_slice() == self.signer.as_slice())?;
        require(
            external(self.journal.capture_complete())?
                .checkpoint()
                .map_err(|_| WalletError::RecoveryGuarded)?
                == external(self.portable.checkpoint())?,
        )?;
        if let Some(source) = &mut self.original {
            files::lease_current(&source.setup.join("setup.lock"), &source.lease)?;
            let current = source.store.capture_swap_recovery_state(&trade)?;
            require(
                current.checkpoint_identity()? == source.native_checkpoint
                    && current.canonical_bytes()?.as_slice() == source.native.as_slice(),
            )?;
            for ((name, expected), (_, cap)) in source.stamps.iter().zip(SOURCE_FILES) {
                require(digest(&files::read(&source.setup.join(name), *cap)?) == *expected)?;
            }
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if let Some(source) = &mut self.selected_original {
            files::lease_current(
                &source.selected.directory().join("setup.lock"),
                &source.lease,
            )?;
            require(source.selected.portable_source_binding()? == source.source_binding)?;
            let current = source.store.capture_swap_recovery_state(&trade)?;
            require(
                current.checkpoint_identity()? == source.native_checkpoint
                    && current.canonical_bytes()?.as_slice() == source.native.as_slice(),
            )?;
        }
        Ok(())
    }
}

struct Payload {
    inputs: CaptureInputs,
    recipient: [u8; 32],
    checkpoint: [u8; 32],
    native: Zeroizing<Vec<u8>>,
    kit: Zeroizing<Vec<u8>>,
    card: Zeroizing<Vec<u8>>,
    selection: Zeroizing<Vec<u8>>,
    journal: PortableJournal,
    signer: Zeroizing<[u8; 32]>,
    synthetic: bool,
}
pub struct RecoveryCapture {
    raw: Zeroizing<Vec<u8>>,
    preview: Preview,
}
impl RecoveryCapture {
    pub fn preview(&self) -> &Preview {
        &self.preview
    }
}
pub struct InactivePackage {
    raw: Zeroizing<Vec<u8>>,
    payload: Payload,
    preview: Preview,
    native_expectation: NativeExpectation,
    receipt: Option<Receipt>,
}
impl InactivePackage {
    pub(crate) fn validated_receipt(&self) -> Option<&Receipt> {
        self.receipt.as_ref()
    }
    pub fn summary(&self) -> &Preview {
        &self.preview
    }
    pub(crate) fn inputs(&self) -> &CaptureInputs {
        &self.payload.inputs
    }
    pub(crate) fn native_snapshot(&self) -> Option<&[u8]> {
        (!self.payload.synthetic).then_some(self.payload.native.as_slice())
    }
    pub(crate) fn native_expectation(&self) -> &NativeExpectation {
        &self.native_expectation
    }
    pub(crate) fn kit(&self) -> Option<&[u8]> {
        (!self.payload.synthetic).then_some(self.payload.kit.as_slice())
    }
    pub(crate) fn card(&self) -> Option<&[u8]> {
        (!self.payload.synthetic).then_some(self.payload.card.as_slice())
    }
    pub(crate) fn journal(&self) -> &PortableJournal {
        &self.payload.journal
    }
    pub(crate) fn signer(&self) -> &[u8; 32] {
        &self.payload.signer
    }
    pub(crate) fn selection(&self) -> &[u8] {
        &self.payload.selection
    }
    pub(crate) fn canonical_bytes(&self) -> &[u8] {
        &self.raw
    }
}
pub struct CheckedSaved {
    package: InactivePackage,
    receipt: Receipt,
}
impl CheckedSaved {
    pub fn package(&self) -> &InactivePackage {
        &self.package
    }
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }
}

pub fn capture(
    inputs: CaptureInputs,
    intended: &IntendedCapture,
    recipient: &Recipient,
    guard: &mut CaptureGuard<'_>,
    checker: &OfflineChecker,
) -> Result<RecoveryCapture> {
    guard.recheck(inputs.trade)?;
    if let Some(source) = &guard.original {
        if let NativeExpectation::Original { trust, .. } = &intended.native {
            let original = files::read(&source.setup.join("original"), 160)?;
            require(
                original.as_slice() == trust.original
                    && files::read(&source.setup.join("identity-ready"), 32)?.as_slice()
                        == digest(&original),
            )?;
        }
    }
    let (native, kit, card, synthetic) = guard.native_material()?;
    let payload = Payload {
        inputs,
        recipient: recipient_commitment(recipient),
        checkpoint: guard.checkpoint,
        native,
        kit,
        card,
        selection: Zeroizing::new(guard.selection.to_vec()),
        journal: external(guard.journal.capture_complete())?,
        signer: Zeroizing::new(*guard.signer),
        synthetic,
    };
    let checked = validate(
        wire::encode(&payload)?,
        intended,
        checker,
        guard.protected_original(),
    )?;
    guard.recheck(checked.preview.trade)?;
    Ok(RecoveryCapture {
        raw: checked.raw,
        preview: checked.preview,
    })
}
pub fn export_saved(
    capture: &RecoveryCapture,
    approval: &Preview,
    recipient: &Recipient,
    identity: &Identity,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    destination: &Path,
    guard: &mut CaptureGuard<'_>,
) -> Result<CheckedSaved> {
    require(
        &capture.preview == approval
            && recipient_commitment(recipient) == approval.recipient_commitment
            && recipient_commitment(&identity.to_public()) == approval.recipient_commitment,
    )?;
    guard.recheck(approval.trade)?;
    if !files::exists(destination)? {
        let encrypted = age::encrypt(recipient, &capture.raw).map_err(|_| WalletError::Crypto)?;
        require(
            encrypted
                .len()
                .checked_add(8)
                .is_some_and(|n| n <= MAX_CIPHERTEXT),
        )?;
        let mut outer = OUTER.to_vec();
        outer.extend(encrypted);
        files::publish_new(destination, &outer)?;
    }
    check_saved(destination, identity, intended, approval, checker, guard)
}
pub fn check_saved(
    path: &Path,
    identity: &Identity,
    intended: &IntendedCapture,
    approval: &Preview,
    checker: &OfflineChecker,
    guard: &mut CaptureGuard<'_>,
) -> Result<CheckedSaved> {
    let ciphertext = files::read(path, MAX_CIPHERTEXT)?;
    let mut package = validate(
        decrypt(&ciphertext, identity)?,
        intended,
        checker,
        guard.protected_original(),
    )?;
    require(
        &package.preview == approval
            && package.preview.recipient_commitment == recipient_commitment(&identity.to_public()),
    )?;
    guard.recheck(approval.trade)?;
    require(
        package.payload.selection.as_slice() == guard.selection.as_slice()
            && package.payload.signer.as_slice() == guard.signer.as_slice(),
    )?;
    // One source accessor owns both legacy files and held selected-custody
    // material. A selected original is real native DATA, never synthetic.
    let (native, kit, card, synthetic) = guard.native_material()?;
    require(
        package.payload.native.as_slice() == native.as_slice()
            && package.payload.kit.as_slice() == kit.as_slice()
            && package.payload.card.as_slice() == card.as_slice()
            && package.payload.synthetic == synthetic,
    )?;
    if let Some(source) = &guard.original {
        if let NativeExpectation::Original { trust, .. } = &intended.native {
            let original = files::read(&source.setup.join("original"), 160)?;
            require(
                original.as_slice() == trust.original
                    && files::read(&source.setup.join("identity-ready"), 32)?.as_slice()
                        == digest(&original),
            )?;
        }
    }
    // A guarded older in-memory capture cannot certify a later source change.
    require(
        external(guard.portable.checkpoint())? == approval.journal
            && guard.checkpoint == approval.native_checkpoint,
    )?;
    files::resync(path, &ciphertext)?;
    let receipt = Receipt {
        preview: approval.clone(),
        ciphertext_digest: digest(&ciphertext),
    };
    package.receipt = Some(receipt.clone());
    Ok(CheckedSaved { receipt, package })
}
pub fn import_file(
    path: &Path,
    identity: &Identity,
    intended: &IntendedCapture,
    latest: &Receipt,
    checker: &OfflineChecker,
) -> Result<InactivePackage> {
    import_file_inner(path, identity, intended, latest, checker, false)
}
/// Explicit inactive protected-original checking. The exact S18 caller selects
/// this stronger tmpfs/isolated-worker boundary; no package bit grants custody.
pub(crate) fn import_file_protected(
    path: &Path,
    identity: &Identity,
    intended: &IntendedCapture,
    latest: &Receipt,
    checker: &OfflineChecker,
) -> Result<InactivePackage> {
    import_file_inner(path, identity, intended, latest, checker, true)
}
fn import_file_inner(
    path: &Path,
    identity: &Identity,
    intended: &IntendedCapture,
    latest: &Receipt,
    checker: &OfflineChecker,
    protected_original: bool,
) -> Result<InactivePackage> {
    let ciphertext = files::read(path, MAX_CIPHERTEXT)?;
    require(digest(&ciphertext) == latest.ciphertext_digest)?;
    let mut package = validate(
        decrypt(&ciphertext, identity)?,
        intended,
        checker,
        protected_original,
    )?;
    require(
        package.preview == latest.preview
            && package.preview.recipient_commitment == recipient_commitment(&identity.to_public()),
    )?;
    package.receipt = Some(latest.clone());
    Ok(package)
}
fn recipient_commitment(recipient: &Recipient) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CEC-SWAPS-S08-RECIPIENT-v1\0");
    h.update(recipient.to_string());
    h.finalize().into()
}
fn decrypt(ciphertext: &[u8], identity: &Identity) -> Result<Zeroizing<Vec<u8>>> {
    require(
        ciphertext.len() > 8 && ciphertext.len() <= MAX_CIPHERTEXT && ciphertext.starts_with(OUTER),
    )?;
    let decryptor =
        age::Decryptor::new_buffered(&ciphertext[8..]).map_err(|_| WalletError::Artifact)?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Crypto)?;
    let mut raw = Zeroizing::new(Vec::new());
    reader
        .take(MAX_PLAINTEXT as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Artifact)?;
    require(raw.len() <= MAX_PLAINTEXT)?; // below cap requires authenticated EOF
    Ok(raw)
}
fn validate(
    raw: Zeroizing<Vec<u8>>,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    protected_original: bool,
) -> Result<InactivePackage> {
    let p = wire::decode(&raw)?;
    require(
        p.inputs == intended.inputs
            && p.inputs.owner != [0; 32]
            && p.inputs.trade != [0; 32]
            && p.checkpoint == intended.native.checkpoint()
            && p.checkpoint != [0; 32],
    )?;
    require(
        digest(&p.selection) == intended.selection_digest
            && external(p.journal.checkpoint())? == intended.journal,
    )?;
    let signed = external(SignedTerms::from_canonical(&p.inputs.signed_terms))?;
    let expected = external(ExpectedTerms::decode_private(
        &p.inputs.expected_terms,
        p.inputs.role,
        p.inputs.identity,
    ))?;
    external(signed.verify_retained(&expected))?;
    let intent = external(cec_swap_core::nam_intent::native_intent(
        &signed.offer.terms,
    ))?;
    external(cec_swap_core::nam_intent::ApprovedNativeIntent::restore(
        &signed,
        &expected,
        &p.inputs.native_context,
        &intent,
    ))?;
    let beneficiary = match p.inputs.role {
        Role::NativeContributor => intent.refund_owner,
        Role::ExternalContributor => intent.claim_owner,
    };
    require(beneficiary.bytes() == p.inputs.owner)?;
    validate_external(&p, &signed, &expected)?;
    match &intended.native {
        NativeExpectation::Original {
            trust,
            expected,
            kit_digest,
            card_digest,
            checkpoint,
        } => {
            require(
                !p.synthetic
                    && digest(&p.kit) == *kit_digest
                    && digest(&p.card) == *card_digest
                    && parse_card(&p.card)? == *trust,
            )?;
            require(
                expected.owner == p.inputs.owner
                    && expected.network == p.inputs.native_context.network
                    && expected.config == p.inputs.native_context.configuration
                    && expected.profile == p.inputs.native_context.nam.proof
                    && expected.genesis == p.inputs.native_context.nam.genesis,
            )?;
            crate::swap_recovery_activation::validate_native_snapshot(
                &p.native,
                p.inputs.owner,
                p.inputs.trade,
                p.inputs.role,
                *checkpoint,
            )?;
            crate::swap_recovery_activation::validate_native_inputs(&p.native, &p.inputs)?;
            let original =
                crate::wallet_store::swap_owner_store::NativeRecoveryState::from_canonical(
                    &p.native,
                )?;
            original.external.require_legacy_signer()?;
            require(original.external.selection == digest(&p.selection))?;
            let selected: crate::swap_owner::ExternalSelection =
                serde_json::from_slice(&p.selection).map_err(|_| WalletError::Artifact)?;
            let pin = match &selected {
                crate::swap_owner::ExternalSelection::Bitcoin(s) => &s.signer_key,
                crate::swap_owner::ExternalSelection::Evm(s) => &s.signer_key,
            };
            require(pin.path == original.external.signer_key_path)?;
            let scratch = files::Scratch::new(&checker.workspace)?;
            let kit = scratch.path.join("original-kit");
            let check = if protected_original {
                files::publish_tmpfs_new(&kit, &p.kit)?;
                SoftwareRecoveryKitV1::self_check_expected_protected
            } else {
                files::publish_new(&kit, &p.kit)?;
                SoftwareRecoveryKitV1::self_check_expected
            };
            check(
                &KitCheckRequest {
                    trust: trust.clone(),
                    factor: RecoveryFactor::SoftwareRecoveryKitV1,
                    kit,
                    worker: ArchiveWorkerPin {
                        path: checker.worker.path.clone(),
                        sha256: checker.worker.sha256,
                    },
                    workspace: scratch.path.join("check"),
                },
                expected,
            )?;
            scratch.finish()?;
        }
        #[cfg(test)]
        NativeExpectation::SyntheticComponent { .. } => {
            require(p.synthetic && p.native.is_empty() && p.kit.is_empty() && p.card.is_empty())?
        }
    }
    let preview = Preview {
        owner: p.inputs.owner,
        trade: p.inputs.trade,
        role: p.inputs.role,
        content_digest: digest(&raw),
        recipient_commitment: p.recipient,
        journal: intended.journal,
        native_checkpoint: p.checkpoint,
    };
    Ok(InactivePackage {
        raw,
        payload: p,
        preview,
        native_expectation: intended.native.clone(),
        receipt: None,
    })
}
fn validate_external(p: &Payload, signed: &SignedTerms, expected: &ExpectedTerms) -> Result<()> {
    let selected: crate::swap_owner::ExternalSelection =
        serde_json::from_slice(&p.selection).map_err(|_| WalletError::Artifact)?;
    match selected {
        crate::swap_owner::ExternalSelection::Bitcoin(s) => {
            require(
                p.inputs.backend == Backend::Bitcoin
                    && s.signer_key.sha256_hex == hex::encode(digest(p.signer.as_slice())),
            )?;
            let signer = cec_swap_btc::SoftwareSigner::new(
                cec_swap_btc::bitcoin::secp256k1::SecretKey::from_slice(p.signer.as_slice())
                    .map_err(|_| WalletError::Artifact)?,
            );
            let public = match p.inputs.role {
                Role::NativeContributor => s.policy.escrow.claim_key,
                Role::ExternalContributor => s.policy.escrow.refund_key,
            };
            require(signer.public_key() == public)?;
            external(cec_swap_btc::nam::LocalNamAdapter::validate_portable(
                &p.journal,
                signed,
                expected,
                &p.inputs.native_context,
                &s.policy,
            ))?;
        }
        crate::swap_owner::ExternalSelection::Evm(s) => {
            require(
                p.inputs.backend == Backend::LocalEvm
                    && s.rpc.ip().is_loopback()
                    && s.rpc.port() != 0
                    && s.signer_key.sha256_hex == hex::encode(digest(p.signer.as_slice())),
            )?;
            let destination = match p.inputs.role {
                Role::NativeContributor => &signed.offer.terms.beneficiaries.external_claim,
                Role::ExternalContributor => &signed.offer.terms.beneficiaries.external_refund,
            };
            let cec_swap_core::nam_terms::ExternalDestination::EvmAddress(address) = destination
            else {
                return Err(WalletError::RecoveryGuarded);
            };
            require(
                cec_swap_base::transaction::address_for_key(&p.signer)
                    .map_err(|_| WalletError::Artifact)?
                    == *address,
            )?;
            external(cec_swap_base::nam::LocalNamAdapter::validate_portable(
                &p.journal,
                signed,
                expected,
                &p.inputs.native_context,
                &s.policy,
                s.emergency_reserve,
            ))?;
        }
    }
    Ok(())
}

pub fn parse_card(raw: &[u8]) -> Result<KitTrust> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Card {
        original: String,
        receive_root: String,
        change_root: String,
        required_until: u64,
        transport: TransportMode,
    }
    require(raw.len() <= MAX_CARD)?;
    let card: Card = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
        require(
            s.len() == N * 2
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        )?;
        hex::decode(s)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)
    }
    Ok(KitTrust {
        original: bytes(&card.original)?,
        receive_root: bytes(&card.receive_root)?,
        change_root: bytes(&card.change_root)?,
        required_until: card.required_until,
        transport: card.transport,
    })
}
