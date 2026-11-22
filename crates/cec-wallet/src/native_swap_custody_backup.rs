//! Protected original selection and the mandatory FullWallet companion.
use super::*;
use crate::{
    native_restore_staging::{RestoreExpectations, RestoreOpening, StagedRestore},
    native_swap_original::NativeSwapOriginal,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{InactiveImport, MethodMaterial, SavedFileVerification},
    },
};
use age::x25519::{Identity, Recipient};
use cec_swap_core::store::EncryptedJournal;
use std::io::Read;

pub use crate::native_swap_original::{
    NativeSwapOriginalSummary, OriginalPreimageCoverage, PreFundSwapExpectation, PreFundSwapPolicy,
};

const ORIGINALS: &str = "external-swap-originals-v1";
const MAX_ORIGINALS: usize = 9 * 1024 * 1024;
const MAX_COMPANION: usize = 40 * 1024 * 1024;
const MAGIC: &[u8] = b"CEC-W21-EXTERNAL-SWAP-COMPANION-v1\0";

pub struct ExternalSwapOriginalSource<'a> {
    pub journal: &'a EncryptedJournal,
    pub policy: PreFundSwapPolicy,
    pub expected: &'a PreFundSwapExpectation,
    pub owned_preimage: Option<&'a Zeroizing<Id>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalRecord {
    version: u16,
    attempt: Id,
    network: Id,
    accounts: ExternalSwapAccounts,
    originals: [Vec<u8>; 2],
}

impl Drop for OriginalRecord {
    fn drop(&mut self) {
        for raw in &mut self.originals {
            raw.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSwapOriginals {
    pub revision: Id,
    pub originals: [NativeSwapOriginalSummary; 2],
}

pub struct ExternalSwapOriginalSelection<'a> {
    token: ViewToken,
    generation: u64,
    vault: Id,
    network: Id,
    selected: ExternalSwapAccounts,
    attempt: Id,
    record: Vec<u8>,
    digest: Id,
    journals: [&'a EncryptedJournal; 2],
    summaries: [NativeSwapOriginalSummary; 2],
    authorization: ActionPreview,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSwapOriginalPin {
    vault: Id,
    generation: u64,
    network: Id,
    selected: ExternalSwapAccounts,
    attempt: Id,
    digest: Id,
    summaries: [NativeSwapOriginalSummary; 2],
}

impl ExternalSwapOriginalSelection<'_> {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.authorization
    }

    pub fn originals(&self) -> &[NativeSwapOriginalSummary; 2] {
        &self.summaries
    }

    pub fn continuation(&self) -> ExternalSwapOriginalPin {
        ExternalSwapOriginalPin {
            vault: self.vault,
            generation: self.generation,
            network: self.network,
            selected: self.selected.clone(),
            attempt: self.attempt,
            digest: self.digest,
            summaries: self.summaries,
        }
    }
}

fn parse_originals(raw: &[u8], accounts: &ExternalSwapAccounts) -> Result<OriginalRecord> {
    require(raw.len() <= MAX_ORIGINALS)?;
    let record: OriginalRecord = serde_json::from_slice(raw).map_err(refused)?;
    require(
        record.version == 1
            && record.attempt != [0; 32]
            && record.network != [0; 32]
            && &record.accounts == accounts
            && encode(&record)?.as_slice() == raw,
    )?;
    Ok(record)
}

fn read_originals(key: &SelectedRecordKey, path: &Path, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    key.open(path, RecordPurpose::ExternalSwapCustody, raw, MAX_ORIGINALS)
        .map_err(refused)
}

fn check_context(input: &PreFundSwapExpectation, account: &AccountRoute) -> Result<()> {
    let installed = account.context();
    let original = &input.inputs.native_context;
    require(
        original.network == installed.network
            && original.configuration == installed.configuration
            && original.profile == installed.profile
            && original.nam.genesis == installed.genesis,
    )
}

fn check_originals(
    record: &OriginalRecord,
    accounts: &ExternalSwapAccounts,
    keys: &AccountRecord,
    expected: [&PreFundSwapExpectation; 2],
) -> Result<[NativeSwapOriginalSummary; 2]> {
    let (btc, evm) = keys.signers()?;
    let [bitcoin, ethereum] = expected;
    require(bitcoin.inputs.native_context == ethereum.inputs.native_context)?;
    let [btc_raw, evm_raw] = record
        .originals
        .each_ref()
        .map(|raw| Zeroizing::new(raw.clone()));
    let reopen = |raw, intended, account, signer| {
        NativeSwapOriginal::reopen_pre_fund(
            raw,
            intended,
            account,
            signer,
            accounts.source,
            accounts.owner,
        )
        .map(|original| original.summary())
    };
    let btc = reopen(btc_raw, bitcoin, &accounts.bitcoin, &btc)?;
    let evm = reopen(evm_raw, ethereum, &accounts.evm, &evm)?;
    require(btc.trade != evm.trade)?;
    Ok([btc, evm])
}

impl NativeWallet {
    /// Freeze both known pre-Fund originals while their journal owners hold
    /// the original writer leases. The draft retains only encrypted bytes.
    pub fn prepare_external_swap_originals<'a>(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
        selected: &ExternalSwapAccounts,
        attempt: Id,
        [bitcoin, evm]: [ExternalSwapOriginalSource<'a>; 2],
    ) -> Result<ExternalSwapOriginalSelection<'a>> {
        require(attempt != [0; 32] && matches!(current, Credential::Password { .. }))?;
        let token = network.token()?;
        let (source, owner) = self.external_swap_source(session, network, &token, account)?;
        let custody = self.open_external_swap_custody(current)?;
        account.authenticate_external_swap_source(&custody)?;
        let _selection = network.original_protection_lease(&token)?()?;
        require(custody.external_swap_originals_anchor()?.is_none())?;
        let (revision, record) =
            load_record(&custody, source, owner)?.ok_or(WalletError::RecoveryGuarded)?;
        require(&record.accounts(revision)? == selected)?;
        let (btc_signer, evm_signer) = record.signers()?;
        check_context(bitcoin.expected, account)?;
        check_context(evm.expected, account)?;
        require(bitcoin.expected.inputs.native_context == evm.expected.inputs.native_context)?;
        let journals = [bitcoin.journal, evm.journal];
        let capture = |input: ExternalSwapOriginalSource<'a>, identity, signer| {
            NativeSwapOriginal::capture_pre_fund(
                input.journal,
                input.policy,
                input.expected,
                identity,
                signer,
                source,
                owner,
                input.owned_preimage,
            )
        };
        let bitcoin = capture(bitcoin, &selected.bitcoin, &btc_signer)?;
        let evm = capture(evm, &selected.evm, &evm_signer)?;
        let summaries = [bitcoin.summary(), evm.summary()];
        require(summaries[0].trade != summaries[1].trade)?;
        let candidate = OriginalRecord {
            version: 1,
            attempt,
            network: network.external_swap_selection_pin(&token)?,
            accounts: selected.clone(),
            originals: [
                bitcoin.retained_bytes().to_vec(),
                evm.retained_bytes().to_vec(),
            ],
        };
        let raw = encode(&candidate)?;
        let digest = digest(&raw);
        let key = custody.external_swap_record_key(source)?;
        let record = key
            .seal(
                &key.root().join(ORIGINALS),
                RecordPurpose::ExternalSwapCustody,
                &raw,
                MAX_ORIGINALS,
            )
            .map_err(refused)?;
        let authorization = self
            .authority
            .preview_local(session, LocalAction::ExternalSwapOriginals, &digest)
            .map_err(refused)?;
        Ok(ExternalSwapOriginalSelection {
            token,
            generation: custody.generation(),
            vault: self.vault_id,
            network: candidate.network,
            selected: selected.clone(),
            attempt,
            record,
            digest,
            journals,
            summaries,
            authorization,
        })
    }

    pub fn retain_external_swap_originals(
        &mut self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        selection: &ExternalSwapOriginalSelection<'_>,
        current: Credential<'_>,
    ) -> Result<ExternalSwapOriginals> {
        require(matches!(current, Credential::Password { .. }))?;
        let (source, owner) =
            self.external_swap_source(session, network, &selection.token, account)?;
        require(
            selection.generation == self.configuration_generation
                && (source, owner) == (selection.selected.source, selection.selected.owner),
        )?;
        let mut custody = self.open_external_swap_custody(borrow_credential(&current))?;
        account.authenticate_external_swap_source(&custody)?;
        let _selection = network.original_protection_lease(&selection.token)?()?;
        require(custody.external_swap_anchor()? == Some(selection.selected.revision))?;
        let key = custody.external_swap_record_key(source)?;
        let path = key.root().join(ORIGINALS);
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &selection.authorization)
            .map_err(refused)?;
        self.authority
            .consume_local(
                &grant,
                LocalAction::ExternalSwapOriginals,
                &selection.digest,
            )
            .map_err(refused)?;
        let revision = self
            .authority
            .publish_session(session, || -> Result<Id> {
                for (journal, original) in selection.journals.iter().zip(selection.summaries) {
                    journal.check_current().map_err(refused)?;
                    require(
                        journal.sequence() == original.journal.sequence
                            && journal.head() == original.journal.head,
                    )?;
                }
                let anchor = custody.external_swap_originals_anchor()?;
                let selected = if files::exists(&path)? {
                    let retained = files::read(&path, MAX_ORIGINALS + OVERHEAD)?;
                    require(digest(&read_originals(&key, &path, &retained)?) == selection.digest)?;
                    files::resync(&path, &retained)?;
                    digest(&retained)
                } else {
                    require(anchor.is_none())?;
                    files::publish_new(&path, &selection.record)?;
                    digest(&selection.record)
                };
                if let Some(anchor) = anchor {
                    require(anchor == selected)?;
                } else {
                    custody.select_external_swap_record(
                        current,
                        ExternalSwapRecord::Originals {
                            accounts: selection.selected.revision,
                        },
                        selection.attempt,
                        selected,
                    )?;
                }
                Ok(selected)
            })
            .map_err(refused)??;
        drop(custody);
        self.lock()?;
        Ok(ExternalSwapOriginals {
            revision,
            originals: selection.summaries,
        })
    }

    pub fn resume_external_swap_originals(
        directory: &Path,
        current: Credential<'_>,
        pinned: &ExternalSwapOriginalPin,
        expected: [&PreFundSwapExpectation; 2],
    ) -> Result<ExternalSwapOriginals> {
        require(matches!(current, Credential::Password { .. }))?;
        let mut custody =
            ProtectedSetup::open_external_swap_pending(directory, pinned.vault, &current)?;
        let (_view_lease, network) = custody.lease_external_swap_network()?;
        require(network == pinned.network)?;
        let key = custody.external_swap_record_key(pinned.selected.source)?;
        let account_path = key.root().join(RECORD);
        let raw_accounts = files::read(&account_path, ACCOUNT_BYTES + OVERHEAD)?;
        require(digest(&raw_accounts) == pinned.selected.revision)?;
        let accounts = read_record(&key, &account_path, &raw_accounts)?;
        require(accounts.accounts(pinned.selected.revision)? == pinned.selected)?;
        let path = key.root().join(ORIGINALS);
        let encrypted = files::read(&path, MAX_ORIGINALS + OVERHEAD)?;
        let plaintext = read_originals(&key, &path, &encrypted)?;
        require(digest(&plaintext) == pinned.digest)?;
        let record = parse_originals(&plaintext, &pinned.selected)?;
        require(record.attempt == pinned.attempt && record.network == pinned.network)?;
        let originals = check_originals(&record, &pinned.selected, &accounts, expected)?;
        require(originals == pinned.summaries)?;
        let revision = digest(&encrypted);
        files::resync(&path, &encrypted)?;
        custody.resume_external_swap_record(
            current,
            ExternalSwapRecord::Originals {
                accounts: pinned.selected.revision,
            },
            pinned.attempt,
            pinned.generation,
            revision,
        )?;
        Ok(ExternalSwapOriginals {
            revision,
            originals,
        })
    }

    /// Read the retained pair on a newly authenticated native selection.
    pub fn external_swap_originals(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
        accounts: &ExternalSwapAccounts,
        expected: [&PreFundSwapExpectation; 2],
    ) -> Result<Option<ExternalSwapOriginals>> {
        require(matches!(current, Credential::Password { .. }))?;
        let token = network.token()?;
        let (source, owner) = self.external_swap_source(session, network, &token, account)?;
        let custody = self.open_external_swap_custody(current)?;
        account.authenticate_external_swap_source(&custody)?;
        let _selection = network.original_protection_lease(&token)?()?;
        let (revision, keys) =
            load_record(&custody, source, owner)?.ok_or(WalletError::RecoveryGuarded)?;
        require(&keys.accounts(revision)? == accounts)?;
        let key = custody.external_swap_record_key(source)?;
        let path = key.root().join(ORIGINALS);
        let selected = match custody.external_swap_originals_anchor()? {
            Some(revision) => {
                let encrypted = files::read(&path, MAX_ORIGINALS + OVERHEAD)?;
                require(digest(&encrypted) == revision)?;
                let plaintext = read_originals(&key, &path, &encrypted)?;
                let originals = check_originals(
                    &parse_originals(&plaintext, accounts)?,
                    accounts,
                    &keys,
                    expected,
                )?;
                Some(ExternalSwapOriginals {
                    revision,
                    originals,
                })
            }
            None => {
                require(!files::exists(&path)?)?;
                None
            }
        };
        self.authority
            .publish_session(session, || selected)
            .map_err(refused)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapRecoveryGap {
    SelectedNativeRecoveryFactor,
    NativeSwapCheckpoint,
    OwnedPreimage,
    IndependentBitcoinHistoryAndMaturity,
    IndependentEvmHistoryNonceAndGas,
    CurrentNativeAuthorityAndApproval,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSwapCoverage {
    Partial { missing: Vec<SwapRecoveryGap> },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSwapBackupPreview {
    pub attempt: Id,
    pub native_package: Id,
    pub native_ciphertext: Id,
    pub native_bytes: u64,
    pub recipient_fingerprint: Id,
    pub catalog_generation: u64,
    pub catalog_digest: Id,
    pub accounts: ExternalSwapAccounts,
    pub originals: ExternalSwapOriginals,
    pub coverage: ExternalSwapCoverage,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSwapBackupReceipt {
    pub preview: ExternalSwapBackupPreview,
    pub ciphertext: Id,
    pub bytes: u64,
}

pub struct ExternalSwapBackup {
    token: ViewToken,
    generation: u64,
    destination: super::super::views::CapturedDestination,
    native_path: PathBuf,
    native_file: SavedFileVerification,
    catalog: cec_wallet_catalog::Expectation,
    output: Vec<u8>,
    receipt: ExternalSwapBackupReceipt,
    approval: ActionPreview,
    pending: bool,
}

impl ExternalSwapBackup {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }

    pub fn reviewed_receipt(&self) -> &ExternalSwapBackupReceipt {
        &self.receipt
    }
}

/// Inactive readback retains public identities and the proven recovery scope.
/// The original bytes stay in the saved pair and can be independently opened.
pub struct ExternalSwapRestore {
    receipt: ExternalSwapBackupReceipt,
}

impl ExternalSwapRestore {
    pub fn receipt(&self) -> &ExternalSwapBackupReceipt {
        &self.receipt
    }
}

pub struct SavedExternalSwap<'a> {
    pub path: &'a Path,
    pub factor: &'a Identity,
    pub receipt: &'a ExternalSwapBackupReceipt,
    pub originals: [&'a PreFundSwapExpectation; 2],
}

pub struct SavedNativeSwapOwner<'a> {
    pub path: &'a Path,
    pub expected: &'a RestoreExpectations,
    pub factor: MethodMaterial,
    pub checker: &'a OfflineChecker,
    pub helpers: &'a cec_disclosure::account_view::PinnedHelpers,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Companion {
    version: u16,
    preview: ExternalSwapBackupPreview,
    account: AccountRecord,
    originals: OriginalRecord,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParkedSwapBackup {
    version: u16,
    receipt: ExternalSwapBackupReceipt,
    companion: Companion,
}

fn coverage(
    owner: Id,
    native: &crate::wallet_recovery_package::portable::InactiveImport,
    originals: &ExternalSwapOriginals,
    expected: &PreFundSwapExpectation,
) -> ExternalSwapCoverage {
    let mut missing = Vec::new();
    let context = &expected.inputs.native_context;
    if !native.summary().accounts.iter().any(|account| {
        account.owner == owner
            && account.native_context
                == [
                    context.network,
                    context.configuration,
                    context.profile,
                    context.nam.genesis,
                ]
    }) {
        missing.push(SwapRecoveryGap::SelectedNativeRecoveryFactor);
    }
    if originals
        .originals
        .iter()
        .any(|original| original.owned_preimage == OriginalPreimageCoverage::Missing)
    {
        missing.push(SwapRecoveryGap::OwnedPreimage);
    }
    missing.extend([
        SwapRecoveryGap::NativeSwapCheckpoint,
        SwapRecoveryGap::IndependentBitcoinHistoryAndMaturity,
        SwapRecoveryGap::IndependentEvmHistoryNonceAndGas,
        SwapRecoveryGap::CurrentNativeAuthorityAndApproval,
    ]);
    ExternalSwapCoverage::Partial { missing }
}

fn recipient_fingerprint(recipient: &Recipient) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-W21-S07-RECOVERY-RECIPIENT-v1\0");
    hash.update(recipient.to_string());
    hash.finalize().into()
}

fn protect_companion(companion: &Companion, recipient: &Recipient) -> Result<Vec<u8>> {
    let raw = encode(companion)?;
    require(raw.len() <= MAX_COMPANION - 4096)?;
    let mut output = MAGIC.to_vec();
    output.extend(age::encrypt(recipient, &raw).map_err(|_| WalletError::Crypto)?);
    require(output.len() <= MAX_COMPANION)?;
    Ok(output)
}

fn decrypt_companion(raw: &[u8], identity: &Identity) -> Result<Companion> {
    let body = raw.strip_prefix(MAGIC).ok_or(WalletError::Artifact)?;
    let mut reader = age::Decryptor::new_buffered(body)
        .map_err(refused)?
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(refused)?;
    let mut decoded = Zeroizing::new(Vec::new());
    Read::by_ref(&mut reader)
        .take(MAX_COMPANION as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(refused)?;
    require(decoded.len() <= MAX_COMPANION)?;
    let result: Companion = serde_json::from_slice(&decoded).map_err(refused)?;
    require(result.version == 1 && encode(&result)?.as_slice() == decoded.as_slice())?;
    Ok(result)
}

#[cfg(test)]
thread_local! {
    pub(super) static CUT_AFTER_COMPANION_PUBLICATION: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

impl NativeWallet {
    /// Compose the exact saved FullWallet-v3 with the selected, already retained
    /// pair. The encrypted companion has its own independently retained factor.
    pub fn prepare_external_swap_backup(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
        accounts: &ExternalSwapAccounts,
        originals: &ExternalSwapOriginals,
        expected: [&PreFundSwapExpectation; 2],
        native_path: &Path,
        native_expected: &RestoreExpectations,
        native_factor: MethodMaterial,
        native_checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        recipient: &Recipient,
        attempt: Id,
        destination: &Path,
    ) -> Result<ExternalSwapBackup> {
        require(attempt != [0; 32] && matches!(current, Credential::Password { .. }))?;
        let token = network.token()?;
        let (source, owner) = self.external_swap_source(session, network, &token, account)?;
        let custody = self.open_external_swap_custody(current)?;
        account.authenticate_external_swap_source(&custody)?;
        let _selection = network.original_protection_lease(&token)?()?;
        let (revision, keys) =
            load_record(&custody, source, owner)?.ok_or(WalletError::RecoveryGuarded)?;
        require(
            &keys.accounts(revision)? == accounts
                && custody.external_swap_originals_anchor()? == Some(originals.revision),
        )?;
        let key = custody.external_swap_record_key(source)?;
        let path = key.root().join(ORIGINALS);
        let encrypted = files::read(&path, MAX_ORIGINALS + OVERHEAD)?;
        require(digest(&encrypted) == originals.revision)?;
        let plaintext = read_originals(&key, &path, &encrypted)?;
        require(
            check_originals(
                &parse_originals(&plaintext, accounts)?,
                accounts,
                &keys,
                expected,
            )? == originals.originals,
        )?;
        let _catalog_lease =
            custody.check_external_swap_catalog(native_expected.setup_intended())?;
        let native =
            native_expected.verify_saved(native_path, native_factor, native_checker, helpers)?;
        native.check_external_swap_derived_owner(owner)?;
        let catalog = native.summary().catalog.clone();
        let preview = ExternalSwapBackupPreview {
            attempt,
            native_package: native.package_id(),
            native_ciphertext: native.ciphertext_digest(),
            native_bytes: native.saved_file_verification()?.ciphertext_len(),
            recipient_fingerprint: recipient_fingerprint(recipient),
            catalog_generation: catalog.generation,
            catalog_digest: catalog.digest,
            accounts: accounts.clone(),
            originals: originals.clone(),
            coverage: coverage(owner, &native, originals, expected[0]),
        };
        let native_file = native.into_saved_file_verification()?;
        let destination = super::super::views::CapturedDestination::capture(destination)?;
        let output = protect_companion(
            &Companion {
                version: 1,
                preview: preview.clone(),
                account: keys,
                originals: parse_originals(&plaintext, accounts)?,
            },
            recipient,
        )?;
        let receipt = ExternalSwapBackupReceipt {
            preview,
            ciphertext: digest(&output),
            bytes: output.len() as u64,
        };
        let binding = backup_binding(&receipt, &destination)?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::ExternalSwapRecovery, &binding)
            .map_err(refused)?;
        Ok(ExternalSwapBackup {
            token,
            generation: custody.generation(),
            destination,
            native_path: native_path.into(),
            native_file,
            catalog,
            output,
            receipt,
            approval,
            pending: false,
        })
    }

    pub fn save_external_swap_backup(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
        backup: &mut ExternalSwapBackup,
    ) -> Result<ExternalSwapBackupReceipt> {
        let custody =
            self.check_external_swap_backup(session, network, account, current, backup)?;
        let _selection = network.original_protection_lease(&backup.token)?()?;
        let _catalog = custody.lease_external_swap_catalog(&backup.catalog)?;
        require(!backup.pending)?;
        backup.destination.validate()?;
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &backup.approval)
            .map_err(refused)?;
        let binding = backup_binding(&backup.receipt, &backup.destination)?;
        self.authority
            .consume_local(&grant, LocalAction::ExternalSwapRecovery, &binding)
            .map_err(refused)?;
        backup.pending = true;
        let result = self
            .authority
            .publish_session(session, || {
                files::publish_new_bound(
                    &backup.destination.path,
                    &backup.output,
                    backup.destination.parent_identity(),
                )?;
                #[cfg(test)]
                if CUT_AFTER_COMPANION_PUBLICATION.replace(false) {
                    return Err(WalletError::PersistenceUncertain);
                }
                backup.readback()
            })
            .map_err(refused)?;
        drop(custody);
        result
    }

    /// Lost replies reconcile the same bytes. Failure or missing output causes
    /// refusal without creating or replacing the destination.
    pub fn reconcile_external_swap_backup(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
        backup: &ExternalSwapBackup,
    ) -> Result<ExternalSwapBackupReceipt> {
        require(backup.pending)?;
        let custody =
            self.check_external_swap_backup(session, network, account, current, backup)?;
        let _selection = network.original_protection_lease(&backup.token)?()?;
        let _catalog = custody.lease_external_swap_catalog(&backup.catalog)?;
        self.authority
            .publish_session(session, || backup.readback())
            .map_err(refused)?
    }

    fn check_external_swap_backup(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
        backup: &ExternalSwapBackup,
    ) -> Result<ProtectedSetup> {
        require(matches!(current, Credential::Password { .. }))?;
        let (source, owner) =
            self.external_swap_source(session, network, &backup.token, account)?;
        let selected = &backup.receipt.preview;
        require(
            backup.generation == self.configuration_generation
                && (selected.accounts.source, selected.accounts.owner) == (source, owner),
        )?;
        let custody = self.open_external_swap_custody(current)?;
        account.authenticate_external_swap_source(&custody)?;
        let key = custody.external_swap_record_key(source)?;
        for (name, max, revision) in [
            (RECORD, ACCOUNT_BYTES, selected.accounts.revision),
            (ORIGINALS, MAX_ORIGINALS, selected.originals.revision),
        ] {
            require(digest(&files::read(&key.root().join(name), max + OVERHEAD)?) == revision)?;
        }
        require(
            custody.external_swap_anchor()? == Some(selected.accounts.revision)
                && custody.external_swap_originals_anchor()? == Some(selected.originals.revision),
        )?;
        backup.native_file.verify_location(&backup.native_path)?;
        Ok(custody)
    }
}

fn backup_binding(
    receipt: &ExternalSwapBackupReceipt,
    destination: &super::super::views::CapturedDestination,
) -> Result<Id> {
    let mut hash = Sha256::new();
    hash.update(b"CEC-W21-EXTERNAL-SWAP-PUBLICATION-v1\0");
    hash.update(encode(receipt)?);
    let path = destination.path.as_os_str().as_encoded_bytes();
    hash.update((path.len() as u64).to_be_bytes());
    hash.update(path);
    let (dev, ino) = destination.parent_identity();
    hash.update(dev.to_be_bytes());
    hash.update(ino.to_be_bytes());
    Ok(hash.finalize().into())
}

impl ExternalSwapBackup {
    fn readback(&self) -> Result<ExternalSwapBackupReceipt> {
        files::resync_bound(
            &self.destination.path,
            &self.output,
            self.destination.parent_identity(),
        )?;
        Ok(self.receipt.clone())
    }
}

/// Checked inactive import from separately selected saved files and trusted
/// receipts. It yields no device writer, signer capability or action grant.
pub fn open_external_swap_backup(
    path: &Path,
    identity: &Identity,
    receipt: &ExternalSwapBackupReceipt,
    expected: [&PreFundSwapExpectation; 2],
    native_path: &Path,
    native_expected: &RestoreExpectations,
    native_factor: MethodMaterial,
    native_checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
) -> Result<ExternalSwapRestore> {
    authenticate_saved_pair(
        SavedExternalSwap {
            path,
            factor: identity,
            receipt,
            originals: expected,
        },
        SavedNativeSwapOwner {
            path: native_path,
            expected: native_expected,
            factor: native_factor,
            checker: native_checker,
            helpers,
        },
    )?;
    Ok(ExternalSwapRestore {
        receipt: receipt.clone(),
    })
}

fn authenticate_saved_pair(
    external: SavedExternalSwap<'_>,
    native: SavedNativeSwapOwner<'_>,
) -> Result<(Companion, InactiveImport)> {
    let SavedExternalSwap {
        path,
        factor,
        receipt,
        originals,
    } = external;
    let file = files::SavedRead::open(path, MAX_COMPANION)?;
    require(
        digest(file.bytes()) == receipt.ciphertext && file.bytes().len() as u64 == receipt.bytes,
    )?;
    require(recipient_fingerprint(&factor.to_public()) == receipt.preview.recipient_fingerprint)?;
    let saved = decrypt_companion(file.bytes(), factor)?;
    let preview = &receipt.preview;
    check_companion(&saved, receipt, originals)?;
    let native =
        native
            .expected
            .verify_saved(native.path, native.factor, native.checker, native.helpers)?;
    native.check_external_swap_derived_owner(preview.accounts.owner)?;
    let catalog = &native.summary().catalog;
    require(
        native.package_id() == preview.native_package
            && native.ciphertext_digest() == preview.native_ciphertext
            && native.saved_file_verification()?.ciphertext_len() == preview.native_bytes
            && catalog.generation == preview.catalog_generation
            && catalog.digest == preview.catalog_digest
            && coverage(
                preview.accounts.owner,
                &native,
                &preview.originals,
                originals[0],
            ) == preview.coverage,
    )?;
    let actual = file.finish()?;
    require(actual.digest() == receipt.ciphertext && actual.len() == receipt.bytes)?;
    Ok((saved, native))
}

fn check_companion(
    saved: &Companion,
    receipt: &ExternalSwapBackupReceipt,
    expected: [&PreFundSwapExpectation; 2],
) -> Result<()> {
    let preview = &receipt.preview;
    require(
        saved.version == 1
            && &saved.preview == preview
            && saved.account.accounts(preview.accounts.revision)? == preview.accounts
            && saved.originals.accounts == preview.accounts
            && saved.originals.version == 1
            && saved.originals.attempt != [0; 32]
            && saved.originals.network != [0; 32],
    )?;
    let reopened = check_originals(
        &saved.originals,
        &preview.accounts,
        &saved.account,
        expected,
    )?;
    require(reopened == preview.originals.originals)
}

/// Restore the exact backed-up root and external records into a distinct
/// protected destination. Confirming the destination authorizes local data
/// storage through the existing inactive restore owner.
pub fn stage_external_swap_backup(
    opening: RestoreOpening,
    external: SavedExternalSwap<'_>,
    native: SavedNativeSwapOwner<'_>,
    operation: Id,
    slot: [u8; 16],
    password: &[u8],
) -> Result<(StagedRestore, Id)> {
    let path = native.path;
    let expected = native.expected.clone();
    let receipt = external.receipt;
    let (saved, native) = authenticate_saved_pair(external, native)?;
    let mut destination = opening
        .prepare_verified(path, expected, native)?
        .confirm_password(slot, password)?;
    let parked = ParkedSwapBackup {
        version: 1,
        receipt: receipt.clone(),
        companion: saved,
    };
    let anchor = destination.park_external_swap(
        Credential::Password { slot, password },
        operation,
        &receipt.preview,
        &encode(&parked)?,
    )?;
    Ok((destination, anchor))
}

/// Confirm the same paired data against an already staged native destination.
/// This covers a stop after native selection and before the first external
/// write. The destination checks its original native source and current factor.
pub fn stage_external_swap_for_existing_restore(
    destination: &mut StagedRestore,
    external: SavedExternalSwap<'_>,
    native: SavedNativeSwapOwner<'_>,
    operation: Id,
    current: Credential<'_>,
) -> Result<Id> {
    let receipt = external.receipt;
    let (saved, _) = authenticate_saved_pair(external, native)?;
    let parked = ParkedSwapBackup {
        version: 1,
        receipt: receipt.clone(),
        companion: saved,
    };
    destination.park_external_swap(current, operation, &receipt.preview, &encode(&parked)?)
}

/// Continue only the previously written external records of this inactive
/// destination. Use the native restore continuation for its own initial write.
pub fn resume_staged_external_swap_backup(
    opening: RestoreOpening,
    external: SavedExternalSwap<'_>,
    native: SavedNativeSwapOwner<'_>,
    operation: Id,
    slot: [u8; 16],
    password: &[u8],
) -> Result<(StagedRestore, Id)> {
    let checker = native.checker;
    let helpers = native.helpers;
    let receipt = external.receipt;
    let (saved, _) = authenticate_saved_pair(external, native)?;
    let parked = ParkedSwapBackup {
        version: 1,
        receipt: receipt.clone(),
        companion: saved,
    };
    let anchor = opening.resume_parked_external_swap(
        Credential::Password { slot, password },
        operation,
        &receipt.preview,
        &encode(&parked)?,
    )?;
    Ok((
        opening.open_password(slot, password, checker, helpers)?,
        anchor,
    ))
}

impl StagedRestore {
    /// Compare a freshly opened, inactive destination against independently
    /// retained expectations. This returns no signing or writer capability.
    pub fn reopen_parked_external_swap(
        &self,
        revision: Id,
        receipt: &ExternalSwapBackupReceipt,
        expected: [&PreFundSwapExpectation; 2],
    ) -> Result<ExternalSwapRestore> {
        let raw = self.read_parked_external_swap(revision, &receipt.preview)?;
        let parked: ParkedSwapBackup = serde_json::from_slice(&raw).map_err(refused)?;
        require(
            parked.version == 1
                && &parked.receipt == receipt
                && encode(&parked)?.as_slice() == raw.as_slice(),
        )?;
        check_companion(&parked.companion, receipt, expected)?;
        self.publish_external_swap_readback(|| ExternalSwapRestore {
            receipt: receipt.clone(),
        })
    }
}
