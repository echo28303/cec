//! Local external accounts under the original protected Derived allocation.
//! The public session retains neither an external key nor a journal writer.
use super::*;
pub use crate::native_swap_signer::{ExternalAccountIdentity, ExternalAddress, ExternalChain};
use crate::{
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_swap_signer::ExternalSigner,
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    protected_setup::ExternalSwapRecord,
    wallet_recovery_package::files,
};
#[path = "native_swap_custody_backup.rs"]
mod backup;
#[path = "native_swap_quote_route.rs"]
mod quote_route;
pub use quote_route::{
    NativeSwapQuoteContext, SwapQuoteFindReview, SwapQuoteFindScope, SwapQuoteReadError,
    SwapQuoteReview,
};
pub use backup::{
    ExternalSwapBackup, ExternalSwapBackupPreview, ExternalSwapBackupReceipt, ExternalSwapCoverage,
    ExternalSwapOriginalPin, ExternalSwapOriginalSelection, ExternalSwapOriginalSource,
    ExternalSwapOriginals, ExternalSwapRestore, NativeSwapOriginalSummary,
    OriginalPreimageCoverage, PreFundSwapExpectation, PreFundSwapPolicy, SavedExternalSwap,
    SavedNativeSwapOwner, SwapRecoveryGap, open_external_swap_backup,
    resume_staged_external_swap_backup, stage_external_swap_backup,
    stage_external_swap_for_existing_restore,
};
#[cfg(test)]
#[path = "native_swap_signer_integration_tests.rs"]
mod signer_integration_tests;
#[cfg(test)]
#[path = "native_swap_custody_tests.rs"]
mod tests;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub(crate) const RECORD: &str = crate::wallet_store::swap_owner_store::PROTECTED_EXTERNAL_SWAP_RECORD;
const ACCOUNT_BYTES: usize = 8192;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    attempt: Id,
    source: Id,
    owner: Id,
    network: Id,
    bitcoin: ExternalChain,
    evm: ExternalChain,
}

/// The approved external chain scope, bound to the native selection that
/// produced it. Reopening or selecting A → B → A requires a new review.
pub struct ExternalSwapEnrollment {
    selection: ViewToken,
    generation: u64,
    request: Enrollment,
    authorization: ActionPreview,
    vault: Id,
}

impl ExternalSwapEnrollment {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.authorization
    }

    pub fn chains(&self) -> (&ExternalChain, &ExternalChain) {
        (&self.request.bitcoin, &self.request.evm)
    }

    /// Retain this exact selection independently before executing it if
    /// CURRENT may need reconciliation after interruption.
    pub fn continuation(&self) -> ExternalSwapEnrollmentPin {
        ExternalSwapEnrollmentPin {
            vault: self.vault,
            generation: self.generation,
            request: self.request.clone(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSwapEnrollmentPin {
    vault: Id,
    generation: u64,
    request: Enrollment,
}

/// Private native display data. Signing and financial readiness are independent
/// of this custody observation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSwapAccounts {
    pub source: Id,
    pub owner: Id,
    pub revision: Id,
    pub bitcoin: ExternalAccountIdentity,
    pub evm: ExternalAccountIdentity,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRecord {
    version: u16,
    request: Enrollment,
    bitcoin_key: Id,
    evm_key: Id,
}

/// Independently installed W21 local policy, including the exact disposable
/// funding candidate already available to these two selected participants.
#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectedBitcoinPolicy {
    pub(crate) policy: cec_swap_btc::nam::SelectedLocalPolicy,
    pub(crate) funding_input: cec_swap_btc::bitcoin::OutPoint,
    pub(crate) funding_fee_sats: u64,
}

/// One resident's authenticated original Bitcoin custody and independently
/// selected local execution policy. The actor only opens the key for an owning
/// command and the capability dies with the managed runtime.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) struct SelectedBitcoinRuntime {
    records: SelectedRecordKey,
    revision: Id,
    source: Id,
    owner: Id,
    account: ExternalAccountIdentity,
    native: cec_swap_core::nam_terms::NativeContext,
    role: cec_swap_core::nam_terms::Role,
    selected: SelectedBitcoinPolicy,
    policy_pin: crate::pndr_owner_runtime::PinnedFile,
    selection: Id,
    lease_selection: Arc<dyn Fn() -> Result<std::fs::File> + Send + Sync>,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl SelectedBitcoinRuntime {
    pub(crate) fn check_custody(&self, owner_directory: &Path, vault: Id, owner: Id) -> Result<()> {
        require(
            owner_directory.parent() == Some(self.records.root())
                && self.records.vault_id() == vault
                && self.owner == owner,
        )
    }

    pub(crate) fn check_runtime(
        &self,
        descriptor: &cec_ledger::descriptor::NetworkDescriptor,
        owner_directory: &Path,
    ) -> Result<()> {
        use cec_core::pndr_swaps_s09_binding as binding;
        let root = Path::new(binding::native_wallet_owner_root(owner_directory)
            .ok_or(WalletError::Network)?);
        require(
            descriptor.swaps_s09_local()
                && self.policy_pin.path.as_os_str()
                    == root.join("w21-s09-bitcoin-policy.json").as_os_str()
                && self.selected.policy.datadir.as_os_str() == root.join("core/data").as_os_str()
                && crate::swap_owner::native_context_for_descriptor(descriptor)? == self.native,
        )?;
        let authorization = descriptor
            .local_pndr_authorization()
            .filter(|permit| {
                descriptor.network_admission_allowed()
                    && permit.manifest()["schema_version"] == binding::AUTHORIZATION_SCHEMA
            })
            .ok_or(WalletError::Network)?;
        let selected = binding::verify(&authorization.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        require(
            selected
                .owners
                .iter()
                .any(|owner| owner.owner_root == owner_directory && owner.owner_key == self.owner),
        )
    }

    pub(crate) fn policy(&self) -> &cec_swap_btc::nam::SelectedLocalPolicy {
        &self.selected.policy
    }

    pub(crate) fn roster_scope(
        &self,
    ) -> Result<(cec_swap_core::nam_terms::Role, cec_swap_core::nam_terms::External)> {
        use cec_swap_core::nam_terms::External;
        let ExternalChain::BitcoinRegtest { genesis } = &self.account.chain else {
            return Err(WalletError::RecoveryGuarded);
        };
        Ok((
            self.role,
            External::Bitcoin {
                genesis: *genesis,
                script_template: self.selected.policy.script_template().map_err(refused)?,
            },
        ))
    }

    pub(crate) fn funding_candidate(&self) -> (cec_swap_btc::bitcoin::OutPoint, u64) {
        (self.selected.funding_input, self.selected.funding_fee_sats)
    }

    pub(crate) fn policy_path(&self) -> &Path {
        &self.policy_pin.path
    }

    pub(crate) fn selection(&self) -> Id {
        self.selection
    }

    pub(crate) fn custody_path(&self) -> PathBuf {
        self.records.root().join(RECORD)
    }

    pub(crate) fn lease(&self) -> Result<(std::fs::File, std::fs::File)> {
        let current = crate::protected_setup::current_read_lease(self.records.root())?;
        let selection = (self.lease_selection)()?;
        self.policy_pin.private_bytes(32768).map_err(refused)?;
        Ok((current, selection))
    }

    pub(crate) fn check_terms(
        &self,
        terms: &cec_swap_core::nam_terms::Terms,
        role: cec_swap_core::nam_terms::Role,
    ) -> Result<()> {
        use cec_swap_core::nam_terms::External;
        let ExternalChain::BitcoinRegtest { genesis } = &self.account.chain else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(
            self.role == role
                && self.native == terms.context
                && matches!(&terms.external, External::Bitcoin { genesis: other, .. } if genesis == other),
        )?;
        self.selected.policy.check(terms).map_err(refused)
    }

    pub(crate) fn signer(&self) -> Result<cec_swap_btc::SoftwareSigner> {
        let record = read_selected_record(&self.records, self.revision, self.source, self.owner)?;
        let signer = record.bitcoin_signer()?;
        require(
            signer.identity(self.source, &record.request.bitcoin)? == self.account
                && signer.bitcoin_public_key()?
                    == bitcoin_role_key(&self.selected.policy, self.role),
        )?;
        cec_swap_btc::bitcoin::secp256k1::SecretKey::from_slice(signer.protected_bytes())
            .map(cec_swap_btc::SoftwareSigner::new)
            .map_err(refused)
    }
}

#[cfg(feature = "pndr-local-network-candidate")]
fn bitcoin_role_key(
    policy: &cec_swap_btc::nam::SelectedLocalPolicy,
    role: cec_swap_core::nam_terms::Role,
) -> cec_swap_btc::bitcoin::PublicKey {
    use cec_swap_core::nam_terms::Role;
    match role {
        Role::NativeContributor => policy.escrow.claim_key,
        Role::ExternalContributor => policy.escrow.refund_key,
    }
}

impl Drop for AccountRecord {
    fn drop(&mut self) {
        self.bitcoin_key.zeroize();
        self.evm_key.zeroize();
    }
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(refused)
}

impl Enrollment {
    fn validate(&self) -> Result<()> {
        require(
            ![self.attempt, self.source, self.owner, self.network].contains(&[0; 32])
                && matches!(self.bitcoin, ExternalChain::BitcoinRegtest { .. })
                && matches!(self.evm, ExternalChain::EvmLocal { .. }),
        )?;
        self.bitcoin.validate()?;
        self.evm.validate()?;
        Ok(())
    }
}

impl AccountRecord {
    fn new(request: Enrollment) -> Result<Self> {
        let bitcoin = ExternalSigner::generate()?;
        let evm = ExternalSigner::generate()?;
        require(bitcoin.protected_bytes() != evm.protected_bytes())?;
        Ok(Self {
            version: 1,
            request,
            bitcoin_key: *bitcoin.protected_bytes(),
            evm_key: *evm.protected_bytes(),
        })
    }

    fn bitcoin_signer(&self) -> Result<ExternalSigner> {
        require(self.version == 1 && self.bitcoin_key != self.evm_key)?;
        self.request.validate()?;
        ExternalSigner::from_bytes(Zeroizing::new(self.bitcoin_key))
    }

    fn signers(&self) -> Result<(ExternalSigner, ExternalSigner)> {
        Ok((
            self.bitcoin_signer()?,
            ExternalSigner::from_bytes(Zeroizing::new(self.evm_key))?,
        ))
    }

    fn accounts(&self, revision: Id) -> Result<ExternalSwapAccounts> {
        let (bitcoin, evm) = self.signers()?;
        let source = self.request.source;
        Ok(ExternalSwapAccounts {
            source,
            owner: self.request.owner,
            revision,
            bitcoin: bitcoin.identity(source, &self.request.bitcoin)?,
            evm: evm.identity(source, &self.request.evm)?,
        })
    }
}

fn read_record(key: &SelectedRecordKey, path: &Path, raw: &[u8]) -> Result<AccountRecord> {
    let plaintext = key
        .open(path, RecordPurpose::ExternalSwapCustody, raw, ACCOUNT_BYTES)
        .map_err(refused)?;
    let result: AccountRecord = serde_json::from_slice(&plaintext).map_err(refused)?;
    require(encode(&result)?.as_slice() == plaintext.as_slice())?;
    Ok(result)
}

fn load_record(
    custody: &ProtectedSetup,
    source: Id,
    owner: Id,
) -> Result<Option<(Id, AccountRecord)>> {
    let key = custody.external_swap_record_key(source)?;
    let path = key.root().join(RECORD);
    let Some(anchor) = custody.external_swap_anchor()? else {
        require(!files::exists(&path)?)?;
        return Ok(None);
    };
    Ok(Some((
        anchor,
        read_selected_record(&key, anchor, source, owner)?,
    )))
}

fn read_selected_record(
    key: &SelectedRecordKey,
    revision: Id,
    source: Id,
    owner: Id,
) -> Result<AccountRecord> {
    let path = key.root().join(RECORD);
    let raw = files::read(&path, ACCOUNT_BYTES + OVERHEAD)?;
    require(digest(&raw) == revision)?;
    let record = read_record(key, &path, &raw)?;
    require(record.request.source == source && record.request.owner == owner)?;
    Ok(record)
}

impl NativeWallet {
    fn check_external_swap_owner(&self) -> Result<()> {
        require(
            self.protected && !self.recovered && !self.recovery_only && self.runtime.is_none(),
        )?;
        #[cfg(feature = "pndr-local-network-candidate")]
        require(self.shared_writer.is_none())?;
        Ok(())
    }

    fn external_swap_source(
        &self,
        session: &Session,
        network: &NativeNetwork,
        token: &ViewToken,
        account: &AccountRoute,
    ) -> Result<(Id, Id)> {
        self.check_external_swap_owner()?;
        network.external_swap_binding(token, self, session, account)
    }

    fn open_external_swap_custody(&self, current: Credential<'_>) -> Result<ProtectedSetup> {
        let custody = ProtectedSetup::open(&self.directory, self.vault_id, current)?;
        require(custody.is_protected()? && custody.generation() == self.configuration_generation)?;
        Ok(custody)
    }

    pub fn prepare_external_swap_enrollment(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        attempt: Id,
        bitcoin: ExternalChain,
        evm: ExternalChain,
    ) -> Result<ExternalSwapEnrollment> {
        let selection = network.token()?;
        let (source, owner) = self.external_swap_source(session, network, &selection, account)?;
        let request = Enrollment {
            attempt,
            source,
            owner,
            network: network.external_swap_selection_pin(&selection)?,
            bitcoin,
            evm,
        };
        request.validate()?;
        let authorization = self
            .authority
            .preview_local(
                session,
                LocalAction::ExternalSwapEnrollment,
                &encode(&request)?,
            )
            .map_err(refused)?;
        Ok(ExternalSwapEnrollment {
            selection,
            generation: self.configuration_generation,
            request,
            authorization,
            vault: self.vault_id,
        })
    }

    /// The native enrolled factor confirms this one exact enrollment. The
    /// vault lock serializes generation and selection across processes.
    /// Successful selection requires a fresh native open before further use.
    pub fn enroll_external_swap_accounts(
        &mut self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        action: &ExternalSwapEnrollment,
        current: Credential<'_>,
    ) -> Result<ExternalSwapAccounts> {
        require(matches!(current, Credential::Password { .. }))?;
        let (source, owner) =
            self.external_swap_source(session, network, &action.selection, account)?;
        require(
            action.generation == self.configuration_generation
                && (source, owner) == (action.request.source, action.request.owner),
        )?;
        let mut custody = self.open_external_swap_custody(borrow_credential(&current))?;
        account.authenticate_external_swap_source(&custody)?;
        let _selection = network.original_protection_lease(&action.selection)?()?;
        let key = custody.external_swap_record_key(source)?;
        let path = key.root().join(RECORD);
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &action.authorization)
            .map_err(refused)?;
        self.authority
            .consume_local(
                &grant,
                LocalAction::ExternalSwapEnrollment,
                &encode(&action.request)?,
            )
            .map_err(refused)?;
        let accounts = self
            .authority
            .publish_session(session, || -> Result<ExternalSwapAccounts> {
                let anchor = custody.external_swap_anchor()?;
                let (raw, record) = if files::exists(&path)? {
                    let raw = files::read(&path, ACCOUNT_BYTES + OVERHEAD)?;
                    let record = read_record(&key, &path, &raw)?;
                    require(record.request == action.request)?;
                    files::resync(&path, &raw)?;
                    (raw, record)
                } else {
                    require(anchor.is_none())?;
                    let record = AccountRecord::new(action.request.clone())?;
                    let raw = key
                        .seal(
                            &path,
                            RecordPurpose::ExternalSwapCustody,
                            &encode(&record)?,
                            ACCOUNT_BYTES,
                        )
                        .map_err(refused)?;
                    files::publish_new(&path, &raw)?;
                    (Zeroizing::new(raw), record)
                };
                let revision = digest(&raw);
                let accounts = record.accounts(revision)?;
                if let Some(selected) = anchor {
                    require(selected == revision)?;
                } else {
                    custody.select_external_swap_record(
                        current,
                        ExternalSwapRecord::Accounts,
                        action.request.attempt,
                        revision,
                    )?;
                }
                Ok(accounts)
            })
            .map_err(refused)??;
        drop(custody);
        self.lock()?;
        Ok(accounts)
    }

    /// An authenticated current custody read. No external chain is contacted.
    pub fn external_swap_accounts(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        current: Credential<'_>,
    ) -> Result<Option<ExternalSwapAccounts>> {
        let selection = network.token()?;
        self.read_external_swap_record(
            session,
            network,
            &selection,
            account,
            current,
            |revision, record| record.accounts(revision),
        )
    }

    fn read_external_swap_record<T>(
        &self,
        session: &Session,
        network: &NativeNetwork,
        selection: &ViewToken,
        account: &AccountRoute,
        current: Credential<'_>,
        project: impl FnOnce(Id, &AccountRecord) -> Result<T>,
    ) -> Result<Option<T>> {
        require(matches!(current, Credential::Password { .. }))?;
        let (source, owner) = self.external_swap_source(session, network, selection, account)?;
        let custody = self.open_external_swap_custody(current)?;
        account.authenticate_external_swap_source(&custody)?;
        let _selection = network.original_protection_lease(selection)?()?;
        let result = load_record(&custody, source, owner)?
            .map(|(revision, record)| project(revision, &record))
            .transpose()?;
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn selected_bitcoin_runtime(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        native: &cec_swap_core::nam_terms::NativeContext,
        current: Credential<'_>,
        policy_pin: &crate::pndr_owner_runtime::PinnedFile,
        role: cec_swap_core::nam_terms::Role,
    ) -> Result<SelectedBitcoinRuntime> {
        require(matches!(current, Credential::Password { .. }))?;
        crate::native_swap_quote::check_installed_context(native, account.context())
            .map_err(refused)?;
        let raw_policy = policy_pin.private_bytes(32768).map_err(refused)?;
        let selected: SelectedBitcoinPolicy =
            serde_json::from_slice(&raw_policy).map_err(refused)?;
        let policy = &selected.policy;
        require(
            selected.funding_fee_sats != 0
                && ![policy.claim_fee_reserve, policy.refund_fee_reserve]
                    .contains(&selected.funding_input),
        )?;
        let token = network.token()?;
        let (source, owner) = self.external_swap_source(session, network, &token, account)?;
        let custody = self.open_external_swap_custody(current)?;
        account.authenticate_external_swap_source(&custody)?;
        let lease_selection = network.original_protection_lease(&token)?;
        let _selection = lease_selection()?;
        let records = custody.external_swap_record_key(source)?;
        let revision = custody
            .external_swap_anchor()?
            .ok_or(WalletError::RecoveryGuarded)?;
        let record = read_selected_record(&records, revision, source, owner)?;
        let signer = record.bitcoin_signer()?;
        let identity = signer.identity(source, &record.request.bitcoin)?;
        require(signer.bitcoin_public_key()? == bitcoin_role_key(policy, role))?;
        let policy_digest = digest(&raw_policy);
        let scope = encode(&(native, role, &policy_pin.path, &selected))?;
        let selection = cec_nam::digest(
            b"CEC/W21/S09/bitcoin-runtime/v1",
            &[
                &self.vault_id,
                &source,
                &owner,
                &revision,
                &identity.id,
                &policy_digest,
                &scope,
            ],
        );
        self.authority
            .publish_session(session, || SelectedBitcoinRuntime {
                records,
                revision,
                source,
                owner,
                account: identity,
                native: native.clone(),
                role,
                selected,
                policy_pin: policy_pin.clone(),
                selection,
                lease_selection,
            })
            .map_err(refused)
    }

    /// Requires an independently retained exact selection and a current
    /// password. It selects only the previously approved durable record.
    pub fn resume_external_swap_enrollment(
        directory: &Path,
        current: Credential<'_>,
        pinned: &ExternalSwapEnrollmentPin,
    ) -> Result<ExternalSwapAccounts> {
        require(matches!(current, Credential::Password { .. }))?;
        pinned.request.validate()?;
        let mut custody =
            ProtectedSetup::open_external_swap_pending(directory, pinned.vault, &current)?;
        let (_view_lease, network) = custody.lease_external_swap_network()?;
        require(pinned.request.network == network)?;
        let key = custody.external_swap_record_key(pinned.request.source)?;
        let path = directory.join(RECORD);
        let raw = files::read(&path, ACCOUNT_BYTES + OVERHEAD)?;
        let record = read_record(&key, &path, &raw)?;
        require(record.request == pinned.request)?;
        let revision = digest(&raw);
        let accounts = record.accounts(revision)?;
        files::resync(&path, &raw)?;
        custody.resume_external_swap_record(
            current,
            ExternalSwapRecord::Accounts,
            pinned.request.attempt,
            pinned.generation,
            revision,
        )?;
        Ok(accounts)
    }
}

#[cfg(test)]
pub(super) fn with_test_swap_signers<T>(
    wallet: &NativeWallet,
    session: &Session,
    network: &NativeNetwork,
    account: &AccountRoute,
    current: Credential<'_>,
    expected: &ExternalSwapAccounts,
    check: impl FnOnce(&ExternalSigner, &ExternalSigner) -> Result<T>,
) -> Result<T> {
    let selection = network.token()?;
    let (source, owner) = wallet.external_swap_source(session, network, &selection, account)?;
    let custody = wallet.open_external_swap_custody(current)?;
    account.authenticate_external_swap_source(&custody)?;
    let _selection = network.original_protection_lease(&selection)?()?;
    let (revision, record) =
        load_record(&custody, source, owner)?.ok_or(WalletError::RecoveryGuarded)?;
    require(&record.accounts(revision)? == expected)?;
    let (bitcoin, evm) = record.signers()?;
    wallet
        .authority
        .publish_session(session, || check(&bitcoin, &evm))
        .map_err(refused)?
}
