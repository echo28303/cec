//! Narrow host adapter for the owned W16-W20 S03 monetary fixture.
//! It stages only authenticated original service inputs on checked tmpfs. The
//! normal setup, provider, proof, release and checkpoint owners remain in charge.
use crate::{
    Result, WalletError,
    native_session::{NativeWallet, Session},
    pndr_owner_runtime::{
        ArchiveCodecSettings, PinnedFile, RecipientServiceSettings, ServiceSettings,
    },
    pndr_owner_setup::SetupEnvironment,
};
use cec_core::Id;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

mod gui_s05_accounting;
pub use gui_s05_accounting::{GuiS05Accounting, GuiS05Incoming, GuiS05OriginalAccounting};
pub use crate::protected_master_recovery::wallet_gui_s25_audit::gui_s25_recovered_audit;

pub const ROOT: &str = cec_core::pndr_s28_grant::WALLET_W16_W20_S03_ROOT;
/// Exact isolated selections that share the ordinary protected setup paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixture {
    S03,
    S05Atomic,
    S05Split,
    S05AtomicRepair,
    S05SplitRepair,
    S06FeesR1,
    S06FeesR2,
    S06FeesR3,
    S06FeesR4,
    S06FeesR5,
    S07LifecycleR1,
    S07LifecycleR2,
    S07LifecycleR3,
    S08DirectR1,
    S08DirectR2,
    W21Repeat,
    W21RepeatR2,
    W21RepeatR3,
    W21ManagedBalance,
    W21ManagedBalanceR2,
    GuiS02,
    GuiS02R2,
    GuiS02R3,
    GuiS03R1,
    GuiS04R1,
    GuiS05R1,
    GuiS05R2,
    GuiS05R3,
    GuiS07R1,
    GuiS07R2,
    GuiS07R3,
    GuiS18,
    GuiS25,
    InstalledWallet,
    W21ProtectionRepair,
}
impl Fixture {
    pub fn root(self) -> &'static Path {
        Path::new(match self {
            Self::S03 => ROOT,
            Self::S05Atomic => cec_core::pndr_s28_grant::WALLET_W16_W20_S05_ROOT,
            Self::S05Split => cec_core::pndr_s28_grant::WALLET_W16_W20_S05_SPLIT_ROOT,
            Self::S05AtomicRepair => {
                cec_core::pndr_s28_grant::WALLET_W16_W20_S05_ATOMIC_REPAIR_ROOT
            }
            Self::S05SplitRepair => cec_core::pndr_s28_grant::WALLET_W16_W20_S05_SPLIT_REPAIR_ROOT,
            Self::S06FeesR1 => cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS[0],
            Self::S06FeesR2 => cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS[1],
            Self::S06FeesR3 => cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS[2],
            Self::S06FeesR4 => cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS[3],
            Self::S06FeesR5 => cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS[4],
            Self::S07LifecycleR1 => cec_core::pndr_dpos_s06_binding::LIFECYCLE_ROOT,
            Self::S07LifecycleR2 => cec_core::pndr_dpos_s06_binding::LIFECYCLE_R2_ROOT,
            Self::S07LifecycleR3 => cec_core::pndr_dpos_s06_binding::LIFECYCLE_R3_ROOT,
            Self::S08DirectR1 => cec_core::pndr_dpos_s06_binding::DIRECT_R1_ROOT,
            Self::S08DirectR2 => cec_core::pndr_dpos_s06_binding::DIRECT_R2_ROOT,
            Self::W21Repeat => cec_core::pndr_dpos_s06_binding::REPEAT_ROOT,
            Self::W21RepeatR2 => cec_core::pndr_dpos_s06_binding::REPEAT_R2_ROOT,
            Self::W21RepeatR3 => cec_core::pndr_dpos_s06_binding::REPEAT_R3_ROOT,
            Self::W21ManagedBalance => cec_core::pndr_dpos_s06_binding::MANAGED_BALANCE_ROOT,
            Self::W21ManagedBalanceR2 => cec_core::pndr_dpos_s06_binding::MANAGED_BALANCE_R2_ROOT,
            Self::GuiS02 => cec_core::pndr_dpos_s06_binding::GUI_S02_ROOT,
            Self::GuiS02R2 => cec_core::pndr_dpos_s06_binding::GUI_S02_R2_ROOT,
            Self::GuiS02R3 => cec_core::pndr_dpos_s06_binding::GUI_S02_R3_ROOT,
            Self::GuiS03R1 => cec_core::pndr_dpos_s06_binding::GUI_S03_R1_ROOT,
            Self::GuiS04R1 => cec_core::pndr_dpos_s06_binding::GUI_S04_R1_ROOT,
            Self::GuiS05R1 => cec_core::pndr_dpos_s06_binding::GUI_S05_R1_ROOT,
            Self::GuiS05R2 => cec_core::pndr_dpos_s06_binding::GUI_S05_R2_ROOT,
            Self::GuiS05R3 => cec_core::pndr_dpos_s06_binding::GUI_S05_R3_ROOT,
            Self::GuiS07R1 => cec_core::pndr_dpos_s06_binding::GUI_S07_R1_ROOT,
            Self::GuiS07R2 => cec_core::pndr_dpos_s06_binding::GUI_S07_R2_ROOT,
            Self::GuiS07R3 => cec_core::pndr_dpos_s06_binding::GUI_S07_R3_ROOT,
            Self::GuiS18 => cec_core::pndr_dpos_s06_binding::GUI_S18_R1_ROOT,
            Self::GuiS25 => cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT,
            Self::InstalledWallet => cec_core::pndr_wallet_installed_binding::RUN_ROOT,
            Self::W21ProtectionRepair => cec_core::pndr_s28_grant::WALLET_W21_W27_S04_ROOT,
        })
    }

    pub fn is_dpos_financial_fixture(self) -> bool {
        self.is_fee_fixture()
            || self.is_lifecycle_fixture()
            || self.is_direct_fixture()
            || matches!(self, Self::W21ManagedBalance | Self::W21ManagedBalanceR2)
            || self.gui_payment_selection_schema().is_some()
    }

    pub fn gui_payment_selection_schema(self) -> Option<&'static str> {
        match self {
            Self::GuiS02 => Some("cec-wallet-gui-s02-direct-selection-v1"),
            Self::GuiS02R2 => Some("cec-wallet-gui-s02-direct-r2-selection-v1"),
            Self::GuiS02R3 => Some("cec-wallet-gui-s02-direct-r3-selection-v1"),
            Self::GuiS03R1 => Some("cec-wallet-gui-s03-incoming-r1-selection-v1"),
            Self::GuiS04R1 => Some("cec-wallet-gui-s04-requests-r1-selection-v1"),
            Self::GuiS05R1 => Some("cec-wallet-gui-s05-batch-r1-selection-v1"),
            Self::GuiS05R2 => Some("cec-wallet-gui-s05-batch-r2-selection-v1"),
            Self::GuiS05R3 => Some("cec-wallet-gui-s05-batch-r3-selection-v1"),
            Self::GuiS07R1 => Some("cec-wallet-gui-s07-repeat-r1-selection-v1"),
            Self::GuiS07R2 => Some("cec-wallet-gui-s07-repeat-r2-selection-v1"),
            Self::GuiS07R3 => Some("cec-wallet-gui-s07-composition-r3-selection-v1"),
            Self::GuiS18 | Self::GuiS25 => Some("cec-wallet-gui-s18-installed-r1-fixture-v1"),
            Self::InstalledWallet => Some("cec-wallet-installed-local-selection-v1"),
            _ => None,
        }
    }

    pub fn gui_payment_funded_seconds(self) -> Option<u64> {
        match self {
            Self::GuiS02 | Self::GuiS02R2 => Some(1_800),
            Self::GuiS02R3 | Self::GuiS03R1 => Some(3_600),
            Self::GuiS18 | Self::GuiS25 | Self::InstalledWallet => Some(3_600),
            Self::GuiS04R1 => Some(cec_core::pndr_dpos_s06_binding::GUI_S04_SERVICE_SECONDS),
            Self::GuiS05R1 | Self::GuiS05R2 | Self::GuiS05R3 => Some(cec_core::pndr_dpos_s06_binding::GUI_S05_SERVICE_SECONDS),
            Self::GuiS07R1 | Self::GuiS07R2 | Self::GuiS07R3 => Some(cec_core::pndr_dpos_s06_binding::GUI_S07_SERVICE_SECONDS),
            _ => None,
        }
    }

    pub fn is_gui_s05(self) -> bool {
        matches!(self, Self::GuiS05R1 | Self::GuiS05R2 | Self::GuiS05R3)
    }

    pub fn is_gui_s07(self) -> bool {
        matches!(self, Self::GuiS07R1 | Self::GuiS07R2 | Self::GuiS07R3)
    }

    pub fn is_direct_fixture(self) -> bool {
        self.is_repeat_fixture() || matches!(self, Self::S08DirectR1 | Self::S08DirectR2)
    }

    pub fn is_repeat_fixture(self) -> bool {
        matches!(
            self,
            Self::W21Repeat | Self::W21RepeatR2 | Self::W21RepeatR3
        )
    }

    pub fn is_lifecycle_fixture(self) -> bool {
        matches!(
            self,
            Self::S07LifecycleR1 | Self::S07LifecycleR2 | Self::S07LifecycleR3
        )
    }

    pub fn is_fee_fixture(self) -> bool {
        matches!(
            self,
            Self::S06FeesR1 | Self::S06FeesR2 | Self::S06FeesR3 | Self::S06FeesR4 | Self::S06FeesR5
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Payer,
    Recipient,
    Onward,
}
impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Payer => "p",
            Self::Recipient => "q",
            Self::Onward => "r",
        }
    }
    fn next(self) -> &'static str {
        match self {
            Self::Payer => "q",
            Self::Recipient => "r",
            Self::Onward => "p",
        }
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workers {
    pub archive: PinnedFile,
    pub verifier: PinnedFile,
    pub envelope: PinnedFile,
    pub provider: PinnedFile,
    pub coordinator: PinnedFile,
    pub contact: PinnedFile,
    pub seal: PinnedFile,
    #[serde(default)]
    pub request: Option<PinnedFile>,
}
/// No deserializer or public constructor: each slot comes from real custody.
pub struct EnrolledServiceOwner {
    fixture: Fixture,
    role: Role,
    original: [u8; 160],
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

fn fixture_genesis_funding(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    reservation: Option<(Id, Id)>,
) -> Result<BTreeMap<u64, Id>> {
    let mut checked = wallet.pndr_ordinary_validation(view)?;
    let mut funding = BTreeMap::new();
    for note in wallet.store.nam_notes(None, 32)? {
        let opening = note.opening()?;
        if opening.asset != cec_nam::note::NATIVE {
            continue;
        }
        require([30, 40, 1000].contains(&opening.amount))?;
        let lock = wallet.store.lock_data(&note.nullifier)?;
        if let Some((input, command)) = reservation.filter(|(input, _)| *input == note.nullifier) {
            require(
                input == note.nullifier
                    && opening.amount == 1000
                    && lock.is_some_and(|lock| lock.original == command),
            )?;
        } else {
            require(lock.is_none())?;
        }
        require(view.spend(&note.nullifier).map_err(|_| WalletError::History)?.is_none())?;
        let association = wallet.store.pndr_association(&note.nullifier)?.ok_or(WalletError::Note)?;
        wallet.pndr_eligible_note_at_cut(view, &note, &association, &mut checked)?;
        require(funding.insert(opening.amount, note.nullifier).is_none())?;
    }
    require(funding.len() == 3 && reservation.is_none_or(|(input, _)| funding[&1000] == input))?;
    Ok(funding)
}
fn root() -> &'static Path {
    Path::new(ROOT)
}
fn gui_payment_payer_root(directory: &Path) -> Result<&'static Path> {
    cec_core::pndr_dpos_s06_binding::GUI_PAYMENT_BINDINGS
        .into_iter()
        .map(|(root, _)| Path::new(root))
        .chain([Fixture::InstalledWallet.root()])
        .find(|root| directory == root.join("custody/p/account"))
        .ok_or(WalletError::RecoveryGuarded)
}

/// Authenticate the exact installed q admission from the independent local
/// peer. This witness opens no q account and has no q spending capability.
#[doc(hidden)]
pub fn fixture_verify_installed_receiver(
    env: &SetupEnvironment<'_>,
    selection: Id,
    destination: Id,
    contact_root: Id,
    required_until: u64,
) -> Result<()> {
    use cec_core::pndr_wallet_installed_binding as installed;

    let permit = env.genesis.ledger().descriptor().local_pndr_authorization()
        .ok_or(WalletError::Network)?;
    let binding = installed::verify_manifest(permit.manifest()).map_err(|_| WalletError::Network)?;
    crate::installed_setup::verify_managed_funding_recipient(
        Fixture::InstalledWallet.root(), selection, binding.owners[1].owner_key,
        destination, contact_root, required_until,
    )
}
fn private_tmpfs(path: &Path) -> Result<()> {
    crate::pndr_owner_setup::private_directory(path)?;
    crate::protected_worker::require_tmpfs(path)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    private_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)
}
fn digest_pin(path: PathBuf, bytes: &[u8]) -> PinnedFile {
    PinnedFile {
        path,
        sha256_hex: hex::encode(Sha256::digest(bytes)),
    }
}
fn tmpfs_pin(path: PathBuf, max: usize) -> Result<PinnedFile> {
    private_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
    let bytes = crate::secret_store::read_private(&path, max)?;
    Ok(digest_pin(path, &bytes))
}
fn executable(pin: &PinnedFile) -> Result<()> {
    require(
        pin.path
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            == pin.path,
    )?;
    let m = fs::symlink_metadata(&pin.path).map_err(|_| WalletError::Io)?;
    require(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o222 == 0
            && m.mode() & 0o111 != 0
            && m.mode() & 0o7000 == 0
            && m.len() <= 2 * 1024 * 1024 * 1024,
    )?;
    let bytes = fs::read(&pin.path).map_err(|_| WalletError::Io)?;
    require(hex::encode(Sha256::digest(&bytes)) == pin.sha256_hex)
}
fn blob(out: &mut Vec<u8>, path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let raw = path.as_os_str().as_bytes();
    require(raw.len() <= 1000)?;
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw);
    Ok(())
}
/// Closed authenticated retained facts only; absence is scoped to this exact
/// original and selected financial head, never a cancellation or release.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct S03GuardedOriginalDisposition {
    pub retained_public_height: u64,
    pub workflow_present: bool,
    pub retained: Option<S03GuardedNativeDisposition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_preproof: Option<GuiS18GuardedPreproof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_owner_reserved_inputs: Option<usize>,
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct GuiS18GuardedPreproof {
    pub request_sha256: Id,
    pub reserved_inputs: usize,
}
#[doc(hidden)]
pub struct GuiS18GuardedOutbox {
    pub candidate: Id,
    pub candidate_sha256: Id,
    pub proof_sha256: Id,
    pub retained_public_height: u64,
    pub retained_public_block_sha256: Id,
    pub retained_public_state_sha256: Id,
    pub frame_count: usize,
    pub reserved_inputs: usize,
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct S03GuardedNativeDisposition {
    pub send_request_present: bool,
    pub intent: S03GuardedIntentState,
    pub proof_dispatched: bool,
    pub outbox_present: bool,
    pub potential_external_exposure: bool,
    pub receipt_present: bool,
}
#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum S03GuardedIntentState {
    Absent,
    Prepared,
    Proved,
}
#[derive(serde::Serialize)]
pub struct S06GuardedFeeOriginalEvidence {
    pub command_id: String,
    pub initial_protection: bool,
    pub proof_dispatched: bool,
    pub candidate_sha256_hex: String,
}

#[derive(serde::Serialize)]
pub struct S06GuardedFeeReadback {
    pub fees: Vec<crate::pndr_api::FeeFacts>,
    pub balances: crate::ordinary_balances::OrdinaryBalances,
    pub originals: Vec<S06GuardedFeeOriginalEvidence>,
}

#[doc(hidden)]
pub struct GuiS02Accounting {
    pub fees: crate::pndr_api::FeeFacts,
    pub balances: crate::ordinary_balances::OrdinaryBalances,
    pub candidate: Id,
    pub candidate_sha256: Id,
    pub proof_sha256: Id,
    pub inputs: Vec<Id>,
    pub input_origins: Vec<GuiS18AccountingInput>,
    pub outputs: Vec<GuiS02AccountingOutput>,
    pub fixed_request: Option<GuiS04FixedRequestEvidence>,
}

pub struct GuiS18AccountingInput {
    pub origin: Id,
    pub output_index: u16,
    pub commitment: Id,
    pub nullifier: Id,
    pub atoms: u64,
}

#[doc(hidden)]
pub struct GuiS02AccountingOutput {
    pub index: u16,
    pub commitment: Id,
    pub atoms: u64,
    pub change: bool,
}

/// Private qualification evidence for the single installed S25 funding note.
#[doc(hidden)]
pub struct GuiS25SourceNote {
    pub height: u64,
    pub commitment: Id,
    pub nullifier: Id,
    pub atoms: u64,
    pub empty_operation_inventory: Id,
}

/// Exact public and reduced reader inputs for the one S25 source account.
#[doc(hidden)]
pub struct GuiS25RecoveryInputs {
    pub path: cec_wallet_keys::DerivationPath,
    pub card: crate::pndr_recovery_kit::KitTrust,
    pub change_bundle: Vec<u8>,
    pub receiver_evidence: zeroize::Zeroizing<Vec<u8>>,
    pub source_writer_evidence: serde_json::Value,
}

#[doc(hidden)]
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct GuiS04FixedRequestEvidence {
    pub request_id: Id,
    pub content_id: Id,
    pub signed_sha256: Id,
    pub issuer: Id,
    pub amount: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub memo_sha256: Id,
    pub memo_bytes: usize,
}

#[doc(hidden)]
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct GuiS04RecipientCorrelation {
    pub issued: GuiS04FixedRequestEvidence,
    pub other: GuiS04FixedRequestEvidence,
    pub candidate: Id,
    pub commitment: Id,
    pub output_index: u16,
    pub position: u64,
    pub accepted_height: u64,
    pub same_amount_other_request_refused: bool,
    pub balances: crate::ordinary_balances::OrdinaryBalances,
}

fn fixed_request_evidence(
    row: &crate::wallet_store::pndr_workflow_store::WorkflowFixedRequest,
) -> Result<GuiS04FixedRequestEvidence> {
    let signed = row.parsed()?;
    let body = signed.body();
    Ok(GuiS04FixedRequestEvidence {
        request_id: body.request_id,
        content_id: body.content_id().map_err(|_| WalletError::Request)?,
        signed_sha256: Sha256::digest(&row.signed).into(),
        issuer: body.requester.contact_exchange_bytes(),
        amount: body.amount,
        issued_at: body.issued_at,
        expires_at: body.expires_at,
        memo_sha256: Sha256::digest(&body.memo).into(),
        memo_bytes: body.memo.len(),
    })
}

pub struct S07HistoricalFeePresentation<'a> {
    pub network: &'a crate::native_network::NativeNetwork,
    pub account: &'a crate::native_network::AccountRoute,
    pub client: &'a std::sync::Arc<crate::runtime_client::RuntimeClient>,
}

pub struct S07HistoricalFeeDisplay {
    pub selected: crate::native_network::NativeFeeDisplay,
    pub hidden: crate::native_network::NativeFeeDisplay,
}

/// Private controller bindings for one disposable, already sealed original.
pub struct W21StagedProtection {
    original: [u8; 16],
    pub command: Id,
    recipient_route: Id,
    pub ciphertext_sha256: Id,
    quote: crate::pndr_api::Quote,
    pub financial_state: Id,
}

fn w21_s04_financial_state(
    store: &mut crate::wallet_store::WalletStore,
    command: Id,
) -> Result<Id> {
    let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
    let locks = store.inspection_locks()?;
    require(
        store.pndr_workflow_proof_dispatched(&command)?
            && store.pndr_workflow_initial_protection(&command)?
            && store.receipt(&outbox.tx)?.is_none()
            && locks.len() == 1
            && locks[0].1.original == outbox.tx,
    )?;
    let mut state = Sha256::new();
    state.update(store.pndr_send_local_state(&command)?);
    state.update(serde_json::to_vec(&locks).map_err(|_| WalletError::Artifact)?);
    Ok(state.finalize().into())
}

fn w21_stage<T>(stage: &str, result: Result<T>) -> Result<T> {
    result.inspect_err(|error| eprintln!("W21_S04_FIXTURE_STAGE stage={stage} class={error}"))
}

fn protect_w21_original(
    current: &mut crate::CurrentWallet,
    services: &crate::pndr_owner_services::PndrOwnerServices,
    operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    deadline: Instant,
) -> Result<W21StagedProtection> {
    use crate::{
        pndr_api::Command,
        pndr_owner_services::ProtectionNext,
        wallet_store::{IntentState, pndr_send_store::ExposureObservation},
    };

    let Command::Confirm { command_id, quote } = operation.fee_original()? else {
        return Err(WalletError::Request);
    };
    require(command_id == hex::encode(operation.command))?;
    let command = operation.native_command;
    let store = &mut current.wallet.store;
    let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
    let request = store
        .pndr_send_request(&command)?
        .ok_or(WalletError::Artifact)?;
    let frames = store.pndr_frames(&command)?.ok_or(WalletError::Artifact)?;
    require(
        outbox.outputs.len() == 2
            && request.legs.len() == 1
            && frames.len() == 2
            && store.pndr_workflow_proof_dispatched(&command)?
            && !store.pndr_workflow_initial_protection(&command)?
            && matches!(store.intent_state(&command)?, Some(IntentState::Proved { tx }) if tx == outbox.tx)
            && store.receipt(&outbox.tx)?.is_none()
            && Instant::now() < deadline,
    )?;
    eprintln!(
        "W21_S04_FIXTURE_STAGE stage=FRAMES_RETAINED outputs={}",
        frames.len()
    );

    let _request_deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let (authority, _) = w21_stage(
        "CURRENT_WRITER",
        services.checked_retained_publication(current.view.selection_hash()),
    )?;
    let absent_escape = |wallet: &mut crate::wallet_v2::WalletV2| -> Result<()> {
        require(matches!(
            wallet.store.pndr_recovered_exposure(&command, &authority)?,
            ExposureObservation::Unknown
        ))
    };
    w21_stage("CHECK_UNRELEASED", absent_escape(&mut current.wallet))?;
    let job = w21_stage(
        "PREPARE_PROTECTION",
        services.prepare_protection(&mut current.wallet, command),
    )?;
    let result = w21_stage("UPLOAD_AND_CHALLENGE", job.run())?;
    let next = w21_stage(
        "RETAIN_INITIAL_PROTECTION",
        services.observe_protection(&mut current.wallet, &mut current.view, result, true),
    )?;
    let refreshed = match next {
        ProtectionNext::Reprotect(job) | ProtectionNext::ReleaseRefresh(job) => {
            w21_stage("CHALLENGE_CURRENT_PROTECTION", job.run())?
        }
    };
    w21_stage(
        "CHECK_CURRENT_PROTECTION",
        services.check_protection_result(&mut current.wallet, &refreshed),
    )?;
    w21_stage("CHECK_NO_RELEASE", absent_escape(&mut current.wallet))?;
    let financial_state = w21_stage(
        "FINANCIAL_STATE",
        w21_s04_financial_state(&mut current.wallet.store, command),
    )?;
    Ok(W21StagedProtection {
        original: operation.command,
        command,
        recipient_route: request.legs[0].recipient.recovery_locator,
        ciphertext_sha256: Sha256::digest(&frames[0].note).into(),
        quote,
        financial_state,
    })
}

impl NativeWallet {
    /// Prepare the one synthetic test original before observing protection.
    /// Its signer/worker preflight is identical to an ordinary local send.
    /// This path has no release target and never calls escape or submission.
    #[doc(hidden)]
    pub fn fixture_stage_w21_protection(
        &self,
        session: &Session,
        request: &crate::pndr_owner_setup::CreateWallet,
        env: &SetupEnvironment<'_>,
        settings: &ServiceSettings,
        workers: &Workers,
        original: [u8; 16],
        deadline: Instant,
    ) -> Result<W21StagedProtection> {
        use crate::{
            NamPaymentLeg, NamPaymentRequest, pndr_api::PaymentLeg,
            pndr_contact_runtime::ContactRuntime, pndr_send_contact::PinnedContactWorker,
            wallet_v2::pndr_send::PndrBegin,
        };
        use cec_crypto::{NativeCrypto, pndr_contacts::RequestContext, pndr_nd1};
        use cec_nam::note::{FieldBytes, NATIVE};

        let fixture = Fixture::W21ProtectionRepair;
        let root = fixture.root();
        let selected = self.selected(session)?;
        require(
            selected.directory() == root.join("custody/p/account")
                && settings.endpoint_root == root.join("p")
                && matches!(settings.archive_codec, ArchiveCodecSettings::S28LocalV1)
                && env.original_height == 2
                && env.genesis.ledger().staking().is_none()
                && env
                    .genesis
                    .ledger()
                    .descriptor()
                    .network_admission_allowed()
                && original != [0; 16]
                && Instant::now() < deadline,
        )?;
        crate::pndr_owner_setup::private_directory(root)?;
        private_tmpfs(root)?;
        let intent_path = root.join("s04-fixture-original-intent");
        // A failed stage retains its one-use duty and guarded original. It is
        // never permissible to generate replacement bytes under the same run.
        write_new(&intent_path, &original)?;

        let mut current = selected.open_current(request, env, settings, deadline)?;
        require(current.view.height() == env.original_height)?;
        self.authority
            .check_chain_snapshot(
                &env.genesis,
                current.view.height(),
                current.view.state_hash(),
                current.view.root(),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let services = crate::pndr_owner_setup::selected_services(selected, env, settings)?;
        let context = env.genesis.ledger().context();
        let context = RequestContext {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: env.genesis.ledger().genesis_hash(),
        };
        let network = context.network;
        let bundle = |path: &str| crate::secret_store::read_private(&root.join(path), 16384);
        let own = bundle("p-receive.public")?;
        let change = bundle("p-change.public")?;
        let recipient = bundle("q-receive.public")?;
        let root_id = |bundle: &[u8]| -> Result<Id> {
            bundle
                .get(11..43)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)
        };
        executable(&workers.contact)?;
        executable(&workers.seal)?;
        let pin = |worker: &PinnedFile| -> Result<Id> {
            hex::decode(&worker.sha256_hex)
                .map_err(|_| WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)
        };
        let contact = ContactRuntime {
            own_root: root_id(&own)?,
            change_root: root_id(&change)?,
            context,
            worker: PinnedContactWorker::pin(&workers.contact.path, pin(&workers.contact)?)?,
        };
        let recipient_root = hex::encode(root_id(&recipient)?);
        let now = services.trusted_now()?;
        for (label, bundle) in [
            ("Disposable payer change", &change),
            ("Disposable recipient", &recipient),
        ] {
            let root_hex = hex::encode(root_id(bundle)?);
            let history = [cec_api::encode(bundle)];
            let (review, _) =
                contact.preview_contact(&mut current.wallet, &root_hex, label, &history, now)?;
            let acceptance =
                hex::encode(crate::wallet_recovery_package::portable::random_package_id()?);
            contact.accept_contact(
                &mut current.wallet,
                &acceptance,
                &review,
                label,
                &history,
                now,
            )?;
            current.wallet.refresh_view(&mut current.view)?;
        }
        let legs = [PaymentLeg {
            root_hex: recipient_root,
            asset_hex: hex::encode(NATIVE),
            amount: 17,
        }];
        let (quote, receivers, sender) = contact.delivery_with_policies(
            &mut current.wallet,
            &current.view,
            &legs,
            1,
            "",
            None,
            now,
            false,
        )?;
        let (operation, fresh) = contact.confirm(
            &mut current.wallet,
            &current.view,
            &hex::encode(original),
            &quote,
            now,
        )?;
        require(fresh && receivers.len() == 1)?;
        current.wallet.refresh_view(&mut current.view)?;
        let command = operation.native_command;
        let request = NamPaymentRequest {
            admission: quote.admission,
            network,
            legs: vec![NamPaymentLeg {
                asset: NATIVE,
                receiver: FieldBytes::new(receivers[0].destination())
                    .map_err(|_| WalletError::Artifact)?,
                amount: 17,
            }],
            fee: quote.fee,
        };
        let PndrBegin::Proof(mut proof) = current.wallet.pndr_begin_contact_send(
            &mut current.view,
            command,
            &request,
            &receivers,
            &sender,
            now,
            b"",
        )?
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        current.wallet.refresh_view(&mut current.view)?;
        let capacity = services.preflight_full_workflow(
            &mut current.wallet,
            command,
            services.send_publication_bound(),
        )?;
        require(capacity.service_credit_authorization_verified)?;
        current.wallet.pndr_prepare_current_proof(
            &mut current.view,
            &mut proof,
            services.trusted_now()?,
            deadline,
        )?;
        current
            .wallet
            .pndr_mark_owner_proof_dispatch(original, command)?;
        current.wallet.refresh_view(&mut current.view)?;
        let capacity = services.preflight_full_workflow(
            &mut current.wallet,
            command,
            services.send_publication_bound(),
        )?;
        require(
            capacity.service_credit_authorization_verified
                && capacity.admitted_head == Some(current.view.selection_hash())
                && capacity.admission_commitment.is_some()
                && Instant::now() < deadline,
        )?;
        let crypto = NativeCrypto::new();
        let proved = w21_stage("PROVE", proof.prove_current(&crypto))?;
        w21_stage(
            "RETAIN_PROVED",
            current
                .wallet
                .pndr_commit_signed_until(&mut current.view, &crypto, proved, deadline),
        )?;
        w21_stage(
            "SYNC_PROVED",
            current.wallet.refresh_view(&mut current.view),
        )?;
        let store = &mut current.wallet.store;
        let outbox = w21_stage(
            "READ_OUTBOX",
            store
                .pndr_outbox(&command)
                .and_then(|outbox| outbox.ok_or(WalletError::Artifact)),
        )?;
        let saved = w21_stage(
            "READ_ORIGINAL_REQUEST",
            store
                .pndr_send_request(&command)
                .and_then(|request| request.ok_or(WalletError::Artifact)),
        )?;
        w21_stage(
            "OUTPUT_SHAPE",
            require(outbox.outputs.len() == 2 && saved.legs.len() == 1),
        )?;
        let sealer = w21_stage(
            "PIN_SEALER",
            crate::pndr_seal::PinnedSealWorker::pin(&workers.seal.path, pin(&workers.seal)?)
                .map_err(|_| WalletError::Artifact),
        )?;
        for (index, output) in outbox.outputs.iter().enumerate() {
            let (key, context) = match (output.role, output.leg) {
                (1, Some(0)) => (
                    &saved.legs[0].recipient.key,
                    &saved.legs[0].recipient.context,
                ),
                (2, None) => (&saved.sender_key, &saved.change_context),
                _ => return w21_stage("OUTPUT_ROLE", Err(WalletError::Artifact)),
            };
            let context = w21_stage(
                "OUTPUT_CONTEXT",
                pndr_nd1::Context::decode(context).map_err(|_| WalletError::Artifact),
            )?;
            let frame = w21_stage(
                "SEAL_OUTPUT",
                crate::pndr_seal::seal(
                    &sealer,
                    key,
                    &output.payload,
                    &context,
                    deadline
                        .checked_duration_since(Instant::now())
                        .ok_or(WalletError::RecoveryGuarded)?
                        .min(Duration::from_secs(120)),
                )
                .map_err(|_| WalletError::Artifact),
            )?;
            w21_stage(
                "RETAIN_FRAME",
                current.wallet.store.pndr_retain_frame(
                    command,
                    index,
                    pndr_nd1::Purpose::Delivery,
                    frame.frame(),
                ),
            )?;
            w21_stage("SYNC_FRAME", current.wallet.refresh_view(&mut current.view))?;
        }
        let staged = protect_w21_original(&mut current, &services, &operation, deadline)?;
        selected.check_store(&mut current.wallet.store)?;
        self.selected(session)?;
        Ok(staged)
    }

    /// Authenticate the already protected fixture original without invoking its
    /// proof, seal, upload, or initial-protection paths again.
    #[doc(hidden)]
    pub fn fixture_load_w21_protected_original(
        &self,
        session: &Session,
        original_intent_sha256: Id,
    ) -> Result<W21StagedProtection> {
        use crate::{pndr_api::Command, wallet_store::IntentState};

        let root = Fixture::W21ProtectionRepair.root();
        let selected = self.selected(session)?;
        require(selected.directory() == root.join("custody/p/account"))?;
        let intent =
            crate::secret_store::read_private(&root.join("s04-fixture-original-intent"), 16)?;
        require(<Id>::from(Sha256::digest(&intent)) == original_intent_sha256)?;
        let original: [u8; 16] = intent.try_into().map_err(|_| WalletError::Artifact)?;
        let _lease = selected.setup_lease()?;
        let mut store = selected.open_guarded_financial_store()?;
        let operation = store
            .pndr_workflow_operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        let Command::Confirm { command_id, quote } = operation.fee_original()? else {
            return Err(WalletError::Request);
        };
        let command = operation.native_command;
        let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
        let request = store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let frames = store.pndr_frames(&command)?.ok_or(WalletError::Artifact)?;
        require(
            operation.command == original
                && command_id == hex::encode(original)
                && store.pndr_send_commands(2)? == vec![command]
                && outbox.outputs.len() == 2
                && matches!(
                    (outbox.outputs[0].role, outbox.outputs[0].leg),
                    (1, Some(0))
                )
                && matches!((outbox.outputs[1].role, outbox.outputs[1].leg), (2, None))
                && request.legs.len() == 1
                && frames.len() == 2
                && matches!(store.intent_state(&command)?, Some(IntentState::Proved { tx }) if tx == outbox.tx),
        )?;
        let financial_state = w21_s04_financial_state(&mut store, command)?;
        self.selected(session)?;
        Ok(W21StagedProtection {
            original,
            command,
            quote,
            recipient_route: request.legs[0].recipient.recovery_locator,
            ciphertext_sha256: Sha256::digest(&frames[0].note).into(),
            financial_state,
        })
    }

    /// Bind the already retained fixture original to the managed native client.
    #[doc(hidden)]
    pub fn fixture_bind_w21_protection_route(
        &self,
        session: &Session,
        network: &crate::native_network::NativeNetwork,
        account: &crate::native_network::AccountRoute,
        client: &std::sync::Arc<crate::runtime_client::RuntimeClient>,
        staged: &W21StagedProtection,
    ) -> Result<crate::runtime_client::OriginalCommandRoute> {
        let root = Fixture::W21ProtectionRepair.root();
        require(self.selected(session)?.directory() == root.join("custody/p/account"))?;
        let pinned =
            crate::secret_store::read_private(&root.join("s04-fixture-original-intent"), 16)?;
        require(pinned.as_slice() == staged.original)?;
        network.retain_managed_original(
            self,
            session,
            &network.token()?,
            account,
            client,
            crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm {
                    command_id: hex::encode(staged.original),
                    quote: staged.quote.clone(),
                },
            },
        )
    }

    /// Compare selected retained payment DATA after stopping the native actor.
    #[doc(hidden)]
    pub fn fixture_w21_protection_financial_state(
        &self,
        session: &Session,
        command: Id,
    ) -> Result<Id> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == Fixture::W21ProtectionRepair
                    .root()
                    .join("custody/p/account"),
        )?;
        let _lease = selected.setup_lease()?;
        let mut store = selected.open_guarded_financial_store()?;
        let result = w21_s04_financial_state(&mut store, command)?;
        self.selected(session)?;
        Ok(result)
    }

    /// A selected disposable fixture coordinator alone supports this cut.
    #[doc(hidden)]
    pub fn fixture_lose_w21_recipient_copy(
        &self,
        session: &Session,
        staged: &W21StagedProtection,
    ) -> Result<()> {
        let root = Fixture::W21ProtectionRepair.root();
        let selected = self.selected(session)?;
        require(
            selected.directory() == root.join("custody/p/account")
                && staged.recipient_route != [0; 32]
                && staged.command != [0; 32]
                && staged.ciphertext_sha256 != [0; 32],
        )?;
        crate::pndr_owner_setup::private_directory(root)?;
        private_tmpfs(root)?;
        let mut frame = staged.recipient_route.to_vec();
        frame.push(54);
        frame.extend(staged.command);
        frame.extend(staged.ciphertext_sha256);
        let response = crate::pndr_send_protection::coordinator_request_for_capacity(
            &root.join("p/c.sock"),
            45,
            &frame,
            cec_core::pndr_publication::Capacity::S28LocalV1,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        require(response == b"PNDRS04LOSS\x01")
    }
    /// Read the three owned genesis funding notes before the managed actor takes
    /// the writer lease. Exact review still freshly verifies each chosen note.
    pub fn fixture_fee_funding(
        &self,
        session: &Session,
        request: &crate::pndr_owner_setup::CreateWallet,
        env: &SetupEnvironment<'_>,
        settings: &ServiceSettings,
        deadline: Instant,
    ) -> Result<BTreeMap<u64, Id>> {
        let selected = self.selected(session)?;
        let historical_fee_payer = cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS
            .into_iter()
            .any(|root| selected.directory() == Path::new(root).join("custody/p/account"));
        let direct = [
            Fixture::S08DirectR1,
            Fixture::S08DirectR2,
            Fixture::W21Repeat,
            Fixture::W21RepeatR2,
            Fixture::W21RepeatR3,
            Fixture::GuiS02,
            Fixture::GuiS02R2,
            Fixture::GuiS02R3,
            Fixture::GuiS03R1,
            Fixture::GuiS04R1,
            Fixture::GuiS18,
            Fixture::GuiS25,
            Fixture::InstalledWallet,
        ]
        .into_iter()
        .find(|fixture| selected.directory() == fixture.root().join("custody/p/account"));
        let descriptor = env.genesis.ledger().descriptor();
        let direct_payer = direct.is_some_and(|fixture| {
            descriptor.dpos_s06_local()
                && descriptor.local_pndr_authorization().is_some_and(|permit| {
                    use cec_core::pndr_dpos_s06_binding::{lifecycle_binding_schema, verify};

                    let binding = &permit.manifest()["pndr_binding"];
                    let checked = if fixture == Fixture::GuiS25 {
                        cec_core::pndr_wallet_gui_s25_binding::verify_manifest(permit.manifest())
                    } else if fixture == Fixture::InstalledWallet {
                        cec_core::pndr_wallet_installed_binding::verify_manifest(permit.manifest())
                    } else if binding["schema_version"].as_str()
                        == lifecycle_binding_schema(fixture.root())
                    {
                        verify(binding)
                    } else {
                        return false;
                    };
                    checked.is_ok_and(|binding| {
                        binding.owners.first().is_some_and(|owner| {
                            owner.owner_root == selected.directory()
                                && (!matches!(fixture, Fixture::GuiS25 | Fixture::InstalledWallet)
                                    || selected.public_owner().is_ok_and(|key| key == owner.owner_key))
                        })
                    })
                })
        });
        require(historical_fee_payer || direct_payer)?;
        let mut current = selected.open_current(request, env, settings, deadline)?;
        fixture_genesis_funding(&mut current.wallet, &mut current.view, None)
    }

    /// Verify the existing S25 payer allocation against its stopped signed
    /// joint head and the exact already approved principal reservation.
    pub fn fixture_gui_s25_preproof_funding(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        original: [u8; 16],
    ) -> Result<BTreeMap<u64, Id>> {
        use cec_core::pndr_wallet_gui_s25_binding as s25;

        let selected = self.selected(session)?;
        let permit = env.genesis.ledger().descriptor().local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = s25::verify_manifest(permit.manifest()).map_err(|_| WalletError::Network)?;
        require(
            self.runtime_is_finished()
                && selected.directory().as_os_str() == binding.owners[0].owner_root.as_os_str()
                && selected.public_owner()? == binding.owners[0].owner_key,
        )?;
        let _lease = selected.setup_lease()?;
        let mut store = selected.open_guarded_financial_store()?;
        let operation = store.pndr_workflow_operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        let command = operation.native_command;
        let intent = store.intent_data(&command)?;
        let [input] = intent.inputs.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(
            operation.command == original
                && matches!(store.intent_state(&command)?, Some(crate::wallet_store::IntentState::Prepared))
                && !store.pndr_workflow_proof_dispatched(&command)?
                && store.pndr_outbox(&command)?.is_none()
                && store.inspection_locks()?.len() == 1
                && matches!(store.check_native_writable(), Err(WalletError::PersistenceUncertain)),
        )?;
        let mut view = cec_abci::incremental::VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        ).map_err(|_| WalletError::History)?;
        let mut wallet = crate::wallet_v2::WalletV2::from_store(store);
        let funding = fixture_genesis_funding(&mut wallet, &mut view, Some((*input, command)))?;
        self.selected(session)?;
        Ok(funding)
    }

    /// Disposable mixed-asset GUI payer input evidence. Each note passes the owning
    /// ordinary eligibility checks at the authenticated current cut.
    pub fn fixture_gui_mixed_funding(
        &self,
        session: &Session,
        request: &crate::pndr_owner_setup::CreateWallet,
        env: &SetupEnvironment<'_>,
        settings: &ServiceSettings,
        deadline: Instant,
    ) -> Result<Vec<(Id, u64, Id)>> {
        use cec_core::pndr_dpos_s06_binding::{gui_mixed_service_seconds, gui_runtime_role_root, verify};
        let selected = self.selected(session)?;
        let descriptor = env.genesis.ledger().descriptor();
        require(descriptor.dpos_s06_local() && descriptor.network_admission_allowed())?;
        let permit = descriptor.local_pndr_authorization().ok_or(WalletError::Request)?;
        let binding = &permit.manifest()["pndr_binding"];
        require(gui_runtime_role_root(&binding["schema_version"])
            .and_then(gui_mixed_service_seconds)
            .is_some())?;
        let binding = verify(binding).map_err(|_| WalletError::Request)?;
        let payer = binding.owners.first().ok_or(WalletError::Request)?;
        require(payer.owner_root == selected.directory() && payer.owner_key == selected.public_owner()?)?;
        let mut current = selected.open_current(request, env, settings, deadline)?;
        let mut checked = current.wallet.pndr_ordinary_validation(&mut current.view)?;
        let mut funding = Vec::new();
        for note in current.wallet.store.nam_notes(None, 32)? {
            let opening = note.opening()?;
            require(current.wallet.store.lock_data(&note.nullifier)?.is_none())?;
            let association = current.wallet.store.pndr_association(&note.nullifier)?
                .ok_or(WalletError::Note)?;
            current.wallet.pndr_eligible_note_at_cut(&mut current.view, &note, &association, &mut checked)?;
            funding.push((opening.asset, opening.amount, note.nullifier));
        }
        funding.sort_unstable();
        Ok(funding)
    }

    /// Reconcile only the retained selected original against existing signed history.
    /// This runs no recipient discovery, proof, signing or payment submission.
    /// Current publication custody, native replay and inclusion owners still
    /// authenticate and commit every public/private transition.
    pub fn fixture_reconcile_original_history(
        &self,
        session: &Session,
        fixture: Fixture,
        request: &crate::pndr_owner_setup::CreateWallet,
        env: &SetupEnvironment<'_>,
        settings: &ServiceSettings,
        original: [u8; 16],
        deadline: Instant,
    ) -> Result<u64> {
        require(matches!(fixture, Fixture::S03 | Fixture::S05AtomicRepair))?;
        let selected = self.selected(session)?;
        require(selected.directory() == fixture.root().join("custody/p/account"))?;
        require(original != [0; 16] && Instant::now() < deadline)?;
        let origin = u64::from_be_bytes(
            crate::secret_store::read_private(&fixture.root().join("funding-origin"), 8)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        require(settings.required_until == origin.checked_add(1800).ok_or(WalletError::Limit)?)?;
        let mut current = selected.open_current(request, env, settings, deadline)?;
        require(matches!(current.view.height(), 2 | 4))?;
        self.authority
            .check_chain_snapshot(
                &env.genesis,
                current.view.height(),
                current.view.state_hash(),
                current.view.root(),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let operation = current
            .wallet
            .store
            .pndr_workflow_operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        require(matches!(
            operation.intent,
            crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_)
        ))?;
        require(
            current
                .wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .is_some(),
        )?;
        let services = crate::pndr_owner_setup::selected_services(selected, env, settings)?;
        let result = services.advance_recovered_original_history(
            &mut current.wallet,
            &mut current.view,
            4,
            deadline,
            operation.native_command,
        );
        // Old cut grants cannot survive a partially or fully committed import.
        self.authority
            .retire_chain_grants()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        result?;
        require(current.view.height() == 4)?;
        selected.check_store(&mut current.wallet.store)?;
        self.selected(session)?;
        Ok(current.view.height())
    }
    /// Authenticate the selected original's retained DATA after service expiry.
    /// This opens an explicitly guarded head, verifies independent native custody
    /// and anti-rewind state, and refuses any writable financial capability.
    /// Returned facts do not establish submission, finality or current services.
    pub fn fixture_guarded_original_disposition(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        original: [u8; 16],
    ) -> Result<S03GuardedOriginalDisposition> {
        fn checked<T>(stage: &str, result: Result<T>) -> Result<T> {
            result.inspect_err(|error| eprintln!("S03 guarded read {stage}: {error:?}"))
        }
        let selected = self.selected(session)?;
        let installed_q = fixture == Fixture::GuiS18 && role == Role::Recipient;
        let installed_funding = matches!(fixture, Fixture::GuiS25 | Fixture::InstalledWallet)
            && role == Role::Payer;
        if installed_q || installed_funding {
            require(self.runtime_is_finished())?;
        }
        let expected = if installed_q {
            cec_core::pndr_dpos_s06_binding::financial_owner_root(fixture.root(), role.name())
        } else {
            fixture
                .root()
                .join("custody")
                .join(role.name())
                .join("account")
        };
        require(selected.directory() == expected)?;
        require(original != [0; 16])?;
        let _lease = selected.setup_lease()?;
        let mut store = checked("guarded open", selected.open_guarded_financial_store())?;
        let retained_public_height = store
            .joint_head()?
            .replay_height()
            .map_err(crate::indexed_store::joint_error)?;
        let installed_locks = (installed_q || installed_funding)
            .then(|| store.inspection_locks())
            .transpose()?;
        let installed_owner_reserved_inputs = installed_locks.as_ref().map(Vec::len);
        let operation = checked("operation", store.pndr_workflow_operation(&original))?;
        let Some(operation) = operation else {
            self.selected(session)?;
            return Ok(S03GuardedOriginalDisposition {
                retained_public_height,
                workflow_present: false,
                retained: None,
                installed_preproof: None,
                installed_owner_reserved_inputs,
            });
        };
        checked("operation identity", require(operation.command == original))?;
        let native = operation.native_command;
        let request = store.pndr_send_request(&native)?;
        if let Some(request) = &request {
            // Ordinary Send creates its own durable release ID. It is not the
            // workflow command ID; join the request through the native intent.
            let intent = store.intent_data(&native)?;
            checked(
                "request identity",
                require(
                    request.command == native
                        && request.local_command != [0; 16]
                        && request.matches_intent(&intent)?,
                ),
            )?;
        }
        let intent = match store.intent_state(&native)? {
            None => S03GuardedIntentState::Absent,
            Some(crate::wallet_store::IntentState::Prepared) => S03GuardedIntentState::Prepared,
            Some(crate::wallet_store::IntentState::Proved { .. }) => S03GuardedIntentState::Proved,
        };
        let proof_dispatched = checked(
            "proof dispatch",
            store.pndr_workflow_proof_dispatched(&native),
        )?;
        let outbox = checked("outbox", store.pndr_outbox(&native))?;
        let receipt_present = match &outbox {
            Some(outbox) => store.receipt(&outbox.tx)?.is_some(),
            None => false,
        };
        let installed_preproof = if let Some(locks) = installed_locks
            && matches!(intent, S03GuardedIntentState::Prepared)
            && !proof_dispatched
            && outbox.is_none()
        {
            require(
                request.is_some()
                    && matches!(
                        operation.intent,
                        crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_)
                    ),
            )?;
            let prepared = store.intent_data(&native)?;
            let locked: Vec<_> = locks
                .into_iter()
                .filter_map(|(nullifier, lock)| (lock.original == native).then_some(nullifier))
                .collect();
            require(
                locked.len() == prepared.inputs.len()
                    && prepared.inputs.iter().all(|input| locked.contains(input)),
            )?;
            let request_sha256 = crate::native_session_operation_review::original_request_sha256(
                &operation.fee_original()?,
            )?;
            Some(GuiS18GuardedPreproof {
                request_sha256,
                reserved_inputs: locked.len(),
            })
        } else {
            None
        };
        require(matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(S03GuardedOriginalDisposition {
            retained_public_height,
            workflow_present: true,
            retained: Some(S03GuardedNativeDisposition {
                send_request_present: request.is_some(),
                intent,
                proof_dispatched,
                outbox_present: outbox.is_some(),
                potential_external_exposure: outbox.is_some(),
                receipt_present,
            }),
            installed_preproof,
            installed_owner_reserved_inputs,
        })
    }

    /// Inspect one proved but unacknowledged installed q payment. The caller
    /// supplies the owner-bound genesis from the signed installed admission.
    pub(crate) fn fixture_guarded_gui_s18_outbox(
        &self,
        session: &Session,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        original: [u8; 16],
        request_sha256: Id,
    ) -> Result<GuiS18GuardedOutbox> {
        use crate::wallet_store::{
            CurrentState, IntentState, pndr_send_store::ExposurePresumption,
            pndr_workflow_store::WorkflowIntent,
        };
        use cec_nam::operation::{Candidate, Kind};

        let owner = self.selected(session)?;
        let expected = cec_core::pndr_dpos_s06_binding::financial_owner_root(
            Fixture::GuiS18.root(),
            Role::Recipient.name(),
        );
        require(
            owner.directory() == expected
                && self.runtime_is_finished()
                && original != [0; 16]
                && request_sha256 != [0; 32],
        )?;
        let _lease = owner.setup_lease()?;
        let mut store = owner.open_guarded_financial_store()?;
        let mut view = cec_abci::incremental::VerifiedIncremental::restore(
            genesis,
            store.joint_head()?,
            &owner.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;

        let operation = store
            .pndr_workflow_operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        require(
            operation.command == original
                && matches!(operation.intent, WorkflowIntent::Payment(_))
                && operation.fee_original_hash()? == hex::encode(request_sha256),
        )?;
        let command = operation.native_command;
        let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
        let candidate = Candidate::decode(&outbox.bytes).map_err(|_| WalletError::Artifact)?;
        let frames = store.pndr_frames(&command)?.ok_or(WalletError::Artifact)?;
        let intent = store.intent_data(&command)?;
        let state = store.state_data(&outbox.tx)?;
        let acknowledgment = store.pndr_submission_acknowledgment(&command, Some(&outbox))?;
        require(
            candidate.body.kind == Kind::Transfer
                && !candidate.proof.is_empty()
                && matches!(store.intent_state(&command)?, Some(IntentState::Proved { tx }) if tx == outbox.tx)
                && state.is_some_and(|row| row.state == CurrentState::Pending)
                && matches!(outbox.exposure, ExposurePresumption::PotentialExternalExposure)
                && store.pndr_workflow_proof_dispatched(&command)?
                && store.pndr_workflow_initial_protection(&command)?
                && acknowledgment.is_none()
                && store.receipt(&outbox.tx)?.is_none(),
        )?;
        for input in &intent.inputs {
            require(
                store
                    .lock_data(input)?
                    .is_some_and(|lock| lock.original == outbox.tx),
            )?;
        }
        // The same protected public cut checks the existing proof and input
        // eligibility. This verification creates neither a proof nor a receipt.
        let included = view.applied(&outbox.tx).map_err(|_| WalletError::History)?;
        require(included.is_none())?;
        let verified = view
            .validate_retained_payment(&outbox.bytes)
            .map_err(|_| WalletError::History)?;
        require(verified == outbox.tx)?;
        let retained_public_height = view.height();
        let (retained_public_state_sha256, retained_public_block_sha256, _) = view
            .native_block_anchor_at(retained_public_height)
            .map_err(|_| WalletError::History)?;
        store.check_joint_selection(view.selection_hash())?;
        require(matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(GuiS18GuardedOutbox {
            candidate: outbox.tx,
            candidate_sha256: Sha256::digest(&outbox.bytes).into(),
            proof_sha256: Sha256::digest(&candidate.proof).into(),
            retained_public_height,
            retained_public_block_sha256,
            retained_public_state_sha256,
            frame_count: frames.len(),
            reserved_inputs: intent.inputs.len(),
        })
    }

    #[doc(hidden)]
    pub fn fixture_gui_s02_guarded_reservation_count(&self, session: &Session) -> Result<usize> {
        let owner = self.selected(session)?;
        require(self.runtime_is_finished())?;
        gui_payment_payer_root(owner.directory())?;
        let _lease = owner.setup_lease()?;
        let mut store = owner.open_guarded_financial_store()?;
        let count = store.inspection_locks()?.len();
        require(matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(count)
    }

    /// Authenticate a stopped disposable payer's exact original through the
    /// same projection used by the live owner, without opening an actor.
    #[doc(hidden)]
    pub fn fixture_gui_s02_retained_observation(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        original: &str,
        request_sha256: &str,
    ) -> Result<Option<crate::pndr_api::PassiveOriginalObservation>> {
        let root = gui_payment_payer_root(self.selected(session)?.directory())?;
        require(env.history_blocks == root.join("history"))?;
        self.open_retained_activity_owner(session, &env.genesis)?
            .with_read(|reader| reader.observe_original(original, request_sha256))
    }

    fn fixture_gui_s25_stopped_source(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
    ) -> Result<&crate::protected_setup::SelectedOwner> {
        use cec_core::pndr_wallet_gui_s25_binding as s25;

        let selected = self.selected(session)?;
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = s25::verify_manifest(permit.manifest()).map_err(|_| WalletError::Network)?;
        require(
            self.runtime_is_finished()
                && descriptor.dpos_s06_local()
                && selected.directory().as_os_str() == Path::new(s25::OWNER_ROOT).as_os_str()
                && binding.owners[1].owner_key == selected.public_owner()?
                && env.history_blocks == Path::new(s25::RUN_ROOT).join("history"),
        )?;
        Ok(selected)
    }

    /// Verify one exact disposable source note after closing the ordinary app.
    /// This guarded read owns no live runtime or financial authority.
    #[doc(hidden)]
    pub fn fixture_gui_s25_source_note(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        incoming: Id,
        commitment: Id,
    ) -> Result<GuiS25SourceNote> {
        let selected = self.fixture_gui_s25_stopped_source(session, env)?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = cec_abci::incremental::VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let mut wallet = crate::wallet_v2::WalletV2::from_store(store);
        let empty_operation_inventory = wallet.store.recovered_start_inventory()?;
        let state = selected.directory().join("runtime-client");
        for directory in [selected.records().root(), state.as_path()] {
            crate::secret_store::private_dir(directory)?;
            for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
                let name = entry.map_err(|_| WalletError::Io)?.file_name();
                require(!name.as_encoded_bytes().ends_with(b".route.json"))?;
            }
        }
        let notes = wallet.store.nam_notes(None, 2)?;
        let [note] = notes.as_slice() else {
            return Err(WalletError::Note);
        };
        require(
            note.origin == incoming
                && note.commitment == commitment
                && note.output_index == 0
                && !note.internal
                && wallet.store.inspection_locks()?.is_empty()
                && view.spend(&note.nullifier).map_err(|_| WalletError::History)?.is_none(),
        )?;
        let association = wallet
            .store
            .pndr_association(&note.nullifier)?
            .ok_or(WalletError::Note)?;
        let mut validation = wallet.pndr_ordinary_validation(&mut view)?;
        let checked = wallet.pndr_eligible_note_at_cut(&mut view, note, &association, &mut validation)?;
        require(
            checked.opening.asset == cec_nam::note::NATIVE
                && matches!(
                    wallet.store.check_native_writable(),
                    Err(WalletError::PersistenceUncertain)
                ),
        )?;
        self.selected(session)?;
        Ok(GuiS25SourceNote {
            height: view.height(),
            commitment,
            nullifier: note.nullifier,
            atoms: checked.opening.amount,
            empty_operation_inventory,
        })
    }

    /// Export only S25's independently checked original card DATA, public
    /// change policy and narrow recipient-reader evidence from stopped custody.
    #[doc(hidden)]
    pub fn fixture_gui_s25_recovery_inputs(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        install: &crate::installed_setup::InstalledSetup,
        credential: crate::protected_setup::Credential<'_>,
    ) -> Result<GuiS25RecoveryInputs> {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        use crate::pndr_send_contact::CheckedReceivingPolicy;

        let selected = self.fixture_gui_s25_stopped_source(session, env)?;
        let path = crate::protected_setup::ProtectedSetup::open(
            &self.directory, self.vault_id, credential,
        )?
        .fixture_gui_s25_source_derivation()?;
        let _lease = selected.setup_lease()?;
        let card = selected.retained_recovery_trust()?;
        let change_bundle = selected.read(
            &selected.directory().join("change-bundle"),
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )?;
        let context = env.genesis.ledger().context();
        let delivery = Context::new(
            context.network, context.config, context.profile, env.genesis.ledger().genesis_hash(),
            Purpose::Delivery, 2, 1,
        ).map_err(|_| WalletError::Artifact)?;
        let change = CheckedReceivingPolicy::verify_archival_original(
            &change_bundle, card.change_root, &delivery,
        )?;
        require(
            change.generation() == 1
                && change.parent() == [0; 32]
                && change.destination() == selected.public_owner()?
                && change.valid_until() == card.required_until,
        )?;
        let receiver_evidence = install.fixture_guarded_s25_receiver_evidence(self, session)?;
        let source_writer_evidence =
            crate::protected_master_recovery::wallet_gui_s25_audit::source_writer(
                env, selected, &card, &receiver_evidence,
            )?;
        self.selected(session)?;
        Ok(GuiS25RecoveryInputs {
            path,
            card,
            change_bundle: change_bundle.to_vec(),
            receiver_evidence,
            source_writer_evidence,
        })
    }

    /// Reconcile only the retained S22 payer original proved in independently
    /// verified inclusion and its immediate signed successor. This local
    /// writer has no payment actor.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn fixture_reconcile_s22_released_history(
        &self,
        session: &Session,
        request: &crate::pndr_owner_setup::CreateWallet,
        env: &SetupEnvironment<'_>,
        settings: &ServiceSettings,
        original: [u8; 16],
        request_sha256: &str,
        candidate: Id,
        inclusion_height: u64,
        proof: &cec_abci::observer::VerifiedReplay,
        deadline: Instant,
    ) -> Result<()> {
        let selected = self.selected(session)?;
        let root = Fixture::GuiS18.root();
        let successor_height = inclusion_height.checked_add(1).ok_or(WalletError::Limit)?;
        require(
            self.runtime_is_finished()
                && selected.directory() == root.join("custody/p/account")
                && env.history_blocks == root.join("history")
                && proof.engine_genesis_sha256() == env.genesis.engine_sha256()
                && inclusion_height > 0
                && proof.ledger().height() == successor_height
                && proof.ledger().genesis_hash() == env.genesis.ledger().genesis_hash()
                && proof.ledger().context() == env.genesis.ledger().context()
                && proof.ledger().applied().get(&candidate).is_some_and(|entry| entry.0 == inclusion_height)
                && original != [0; 16]
                && candidate != [0; 32]
                && Instant::now() < deadline,
        )?;
        let (mut current, _) = selected.open_current_for_direct_history_repair(
            request, env, settings, deadline, None,
        )?;
        let operation = current.wallet.store.pndr_workflow_operation(&original)?
            .ok_or(WalletError::UnknownOperation)?;
        let native = operation.native_command;
        let outbox = current.wallet.store.pndr_outbox(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let committed = proof.ledger().committed_payments().iter()
            .find(|row| *row.payment().tx_id() == candidate)
            .ok_or(WalletError::History)?;
        require(
            operation.command == original
                && operation.fee_original_hash()? == request_sha256
                && matches!(operation.intent, crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_))
                && outbox.command == native
                && outbox.tx == candidate
                && outbox.bytes == committed.payment().bytes()
                && current.wallet.store.pndr_workflow_proof_dispatched(&native)?
                && current.wallet.store.pndr_workflow_initial_protection(&native)?
                && current.wallet.store.pndr_submission_acknowledgment(&native, Some(&outbox))?.is_some(),
        )?;
        let settings = crate::pndr_owner_setup::selected_services(selected, env, settings)?;
        let height = successor_height.max(current.view.height());
        settings.advance_recovered_original_history(
            &mut current.wallet, &mut current.view, height, deadline, native,
        )?;
        require(
            current.view.applied(&candidate).map_err(|_| WalletError::History)?
                .is_some_and(|entry| entry.0 == inclusion_height)
                && current.wallet.store.inspection_locks()?.is_empty(),
        )?;
        selected.check_store(&mut current.wallet.store)?;
        self.selected(session)?;
        Ok(())
    }

    /// Read one settled S02 disposable payment from the authenticated stopped
    /// store. Only accounting facts leave this method, never payload openings,
    /// frames, proof bytes or a live owner handle.
    #[doc(hidden)]
    pub fn fixture_guarded_gui_s02_accounting(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        original: [u8; 16],
    ) -> Result<GuiS02Accounting> {
        self.fixture_guarded_gui_s02_accounting_inner(session, env, original, None)
    }

    #[doc(hidden)]
    pub fn fixture_guarded_gui_s22_payer_accounting(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        original: [u8; 16],
        initial: [u8; 16],
    ) -> Result<GuiS02Accounting> {
        self.fixture_guarded_gui_s02_accounting_inner(session, env, original, Some(initial))
    }

    fn fixture_guarded_gui_s02_accounting_inner(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        original: [u8; 16],
        initial: Option<[u8; 16]>,
    ) -> Result<GuiS02Accounting> {
        use cec_nam::{note::NATIVE, operation::Candidate, private::Payload};

        let selected = self.selected(session)?;
        let installed_root = [Fixture::GuiS18.root(), Fixture::InstalledWallet.root()]
            .into_iter()
            .find(|root| selected.directory() == root.join("desktop/source/account"));
        let root = if let Some(root) = installed_root {
            root
        } else {
            gui_payment_payer_root(selected.directory())?
        };
        let installed = installed_root.is_some();
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = &permit.manifest()["pndr_binding"];
        let operational = root == Fixture::InstalledWallet.root();
        let authenticated = if operational {
            cec_core::pndr_wallet_installed_binding::verify_manifest(permit.manifest())
        } else {
            require(binding["schema_version"].as_str()
                == cec_core::pndr_dpos_s06_binding::lifecycle_binding_schema(root))?;
            cec_core::pndr_dpos_s06_binding::verify(binding)
        }
        .map_err(|_| WalletError::Network)?;
        let owner = authenticated.owners.get(usize::from(installed)).ok_or(WalletError::Network)?;
        // This operational permit appoints the issuer as q's enrollment
        // anchor. The InstalledSetup audit caller separately verifies the
        // completed owner admission against q's actual Derived owner.
        let owner_key_is_appointed_directly = if operational { !installed } else { installed };
        require(
            original != [0; 16]
                && self.runtime_is_finished()
                && descriptor.dpos_s06_local()
                && env.history_blocks == root.join("history")
                && owner.owner_root == selected.directory()
                && (!owner_key_is_appointed_directly || selected.public_owner()? == owner.owner_key),
        )?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = cec_abci::incremental::VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let mut wallet = crate::wallet_v2::WalletV2::from_store(store);
        let (operations, more) = wallet.store.pndr_workflow_operation_page(None, 3)?;
        require(!more && operations.len() == 1 + usize::from(initial.is_some()))?;
        if let Some(initial) = initial {
            require(!installed && root == Fixture::GuiS18.root() && initial != original
                && operations.iter().any(|row| row.command == initial
                    && matches!(row.intent, crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_))))?;
        }
        let operation = operations.iter().find(|row| row.command == original)
            .ok_or(WalletError::UnknownOperation)?;
        require(
            operation.command == original
                && matches!(
                    &operation.intent,
                    crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_)
                ),
        )?;
        let command = operation.native_command;
        let quote = operation.payment_quote()?;
        let [recipient] = quote.legs.as_slice() else {
            return Err(WalletError::Artifact);
        };
        let request_binding = if root == Fixture::GuiS04R1.root() {
            let Some((association, terms)) = wallet.store.pndr_request_binding(command)? else {
                return Err(WalletError::Request);
            };
            let row = wallet
                .store
                .pndr_workflow_fixed_request(&terms.request_id)?
                .ok_or(WalletError::Request)?;
            let evidence = fixed_request_evidence(&row)?;
            require(
                row.creation_command.is_none()
                    && association.request_format == 3
                    && association.digest == evidence.content_id
                    && quote.request_id.as_deref()
                        == Some(hex::encode(evidence.request_id).as_str())
                    && recipient.payment.root_hex == hex::encode(evidence.issuer)
                    && recipient.payment.amount == evidence.amount,
            )?;
            Some((association, evidence))
        } else {
            None
        };
        let outbox = wallet
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::History)?;
        let request = wallet
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::History)?;
        let intent = wallet.store.intent_data(&command)?;
        let candidate = Candidate::decode(&outbox.bytes).map_err(|_| WalletError::Artifact)?;
        let candidate_id = candidate.identity().map_err(|_| WalletError::Artifact)?;
        require(
            outbox.command == command
                && outbox.tx == candidate_id
                && request.command == command
                && request.matches_intent(&intent)?
                && request.fee == quote.fee
                && outbox.outputs.len() == 2
                && candidate.body.outputs.len() == 2
                && !candidate.proof.is_empty()
                && wallet.store.pndr_workflow_initial_protection(&command)?
                && wallet.store.pndr_workflow_proof_dispatched(&command)?
                && wallet
                    .store
                    .pndr_submission_acknowledgment(&command, Some(&outbox))?
                    .is_some(),
        )?;

        let notes = wallet.store.nam_notes(None, 32)?;
        let input_origins = if installed {
            intent.inputs.iter().map(|nullifier| {
                let note = notes.iter().find(|note| note.nullifier == *nullifier)
                    .ok_or(WalletError::Note)?;
                let opening = note.opening()?;
                require(opening.asset == NATIVE && !note.internal)?;
                Ok(GuiS18AccountingInput {
                    origin: note.origin, output_index: note.output_index,
                    commitment: note.commitment, nullifier: note.nullifier, atoms: opening.amount,
                })
            }).collect::<Result<Vec<_>>>()?
        } else { vec![] };
        let mut outputs = Vec::with_capacity(2);
        for (index, output) in outbox.outputs.iter().enumerate() {
            let payload = Payload::decode(&output.payload).map_err(|_| WalletError::Artifact)?;
            let commitment = payload
                .opening
                .commitment()
                .map_err(|_| WalletError::Artifact)?;
            require(
                payload.transaction == candidate_id
                    && usize::from(payload.output_index) == index
                    && payload.opening.asset == NATIVE
                    && commitment == candidate.body.outputs[index],
            )?;
            let change = match (output.role, output.leg) {
                (1, Some(0)) => {
                    require(payload.opening.amount == recipient.payment.amount)?;
                    if let Some((association, _)) = &request_binding {
                        require(index == 0 && payload.request.as_ref() == Some(association))?;
                        association
                            .check(
                                &view.network_descriptor().nam_context().identity(),
                                payload.output_index,
                                &payload.opening,
                                commitment,
                            )
                            .map_err(|_| WalletError::Note)?;
                    }
                    false
                }
                (2, None) => {
                    require(request.changes.as_slice() == [(NATIVE, payload.opening.amount)])?;
                    if request_binding.is_some() {
                        require(payload.request.is_none())?;
                    }
                    // Join the sender's imported internal change note to the
                    // output and prove this transaction no longer restricts it.
                    let note = notes
                        .iter()
                        .find(|note| note.commitment == commitment.bytes())
                        .ok_or(WalletError::Note)?;
                    require(
                        note.internal
                            && note.origin == candidate_id
                            && note.output_index == payload.output_index
                            && wallet.store.lock_data(&note.nullifier)?.is_none()
                            && view
                                .spend(&note.nullifier)
                                .map_err(|_| WalletError::History)?
                                .is_none(),
                    )?;
                    true
                }
                _ => return Err(WalletError::Artifact),
            };
            outputs.push(GuiS02AccountingOutput {
                index: payload.output_index,
                commitment: commitment.bytes(),
                atoms: payload.opening.amount,
                change,
            });
        }
        require(outputs.iter().filter(|output| output.change).count() == 1)?;
        let fees = wallet.pndr_fee_facts(&mut view, &env.genesis.crypto(), operation)?;
        let balances = wallet.ordinary_balances(&mut view)?;
        require(
            fees.valid_for_original(&operation.fee_original()?)
                && fees.context.cut == balances.cut
                && fees.collected.is_some()
                && fees.locked_funding.is_none()
                && fees.transaction_id_hex.as_deref() == Some(&hex::encode(candidate_id))
                && matches!(
                    wallet.store.check_native_writable(),
                    Err(WalletError::PersistenceUncertain)
                ),
        )?;
        self.selected(session)?;
        Ok(GuiS02Accounting {
            fees,
            balances,
            candidate: candidate_id,
            candidate_sha256: Sha256::digest(&outbox.bytes).into(),
            proof_sha256: Sha256::digest(&candidate.proof).into(),
            inputs: intent.inputs.clone(),
            input_origins,
            outputs,
            fixed_request: request_binding.map(|(_, evidence)| evidence),
        })
    }

    /// Reopen the exact disposable issuer under its own stopped custody and
    /// correlate the protected creation with the actual imported output.
    #[doc(hidden)]
    pub fn fixture_gui_s04_recipient_correlation(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        creation: [u8; 16],
        other_creation: [u8; 16],
        commitment: Id,
    ) -> Result<GuiS04RecipientCorrelation> {
        use crate::wallet_store::pndr_workflow_store::RequestDisposition;
        use cec_crypto::pndr_contacts::PayerRule;

        let selected = self.selected(session)?;
        let root = Fixture::GuiS04R1.root();
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = &permit.manifest()["pndr_binding"];
        require(
            creation != other_creation
                && creation != [0; 16]
                && other_creation != [0; 16]
                && self.runtime_is_finished()
                && selected.directory() == root.join("custody/q/account")
                && descriptor.dpos_s06_local()
                && env.history_blocks == root.join("history")
                && binding["schema_version"].as_str()
                    == cec_core::pndr_dpos_s06_binding::lifecycle_binding_schema(root)
                && cec_core::pndr_dpos_s06_binding::verify(binding).is_ok_and(|binding| {
                    binding
                        .owners
                        .get(1)
                        .is_some_and(|owner| owner.owner_root == selected.directory())
                }),
        )?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = cec_abci::incremental::VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let mut wallet = crate::wallet_v2::WalletV2::from_store(store);
        let destination = selected.public_owner()?;
        let mut read_creation =
            |command: &[u8; 16]| -> Result<(GuiS04FixedRequestEvidence, PayerRule)> {
                let row = wallet
                    .store
                    .pndr_workflow_created_fixed_request(command)?
                    .ok_or(WalletError::Request)?;
                require(row.disposition == RequestDisposition::Pending)?;
                let signed = row.parsed()?;
                let body = signed.body();
                require(
                    body.requester.contact_exchange_bytes() == selected.secrets()[128..160]
                        && body.asset == cec_nam::note::NATIVE
                        && body.destination == destination,
                )?;
                Ok((fixed_request_evidence(&row)?, body.payer_rule))
            };
        let (issued, rule) = read_creation(&creation)?;
        let (other, other_rule) = read_creation(&other_creation)?;
        require(
            matches!(
                (rule, other_rule),
                (PayerRule::AnyPayer, PayerRule::RestrictedPayer(_))
                    | (PayerRule::RestrictedPayer(_), PayerRule::AnyPayer)
            ) && issued.amount == other.amount
                && issued.memo_bytes != 0
                && issued.issuer == other.issuer
                && issued.content_id != other.content_id
                && issued.request_id != other.request_id,
        )?;
        let nullifier = wallet
            .store
            .pndr_imported_nullifier_for_commitment(&commitment)?
            .ok_or(WalletError::Note)?;
        let matched = wallet
            .pndr_verify_request_note(&mut view, issued.issuer, issued.request_id, nullifier)?
            .ok_or(WalletError::Note)?;
        require(matched.commitment == commitment && matched.nullifier == nullifier)?;
        require(matches!(
            wallet.pndr_verify_request_note(&mut view, other.issuer, other.request_id, nullifier),
            Err(WalletError::Request)
        ))?;
        let (operations, more) = wallet.store.pndr_workflow_operation_page(None, 1)?;
        require(operations.is_empty() && !more)?;
        let balances = wallet.ordinary_balances(&mut view)?;
        require(matches!(
            wallet.store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(GuiS04RecipientCorrelation {
            issued,
            other,
            candidate: matched.transaction,
            commitment: matched.commitment,
            output_index: matched.output_index,
            position: matched.position,
            accepted_height: matched.accepted_height,
            same_amount_other_request_refused: true,
            balances,
        })
    }

    /// Reopen the exact already selected S06 financial cut in guarded mode.
    /// The caller compares this cut with independently replayed signed history.
    /// This method has no actor, provider, release, or reconciliation path.
    pub fn fixture_guarded_s06_fee_readback(
        &self,
        session: &Session,
        fixture: Fixture,
        env: &SetupEnvironment<'_>,
        originals: [[u8; 16]; 2],
    ) -> Result<S06GuardedFeeReadback> {
        let selected = self.selected(session)?;
        let owner_root = fixture.root().join("custody/p/account");
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = &permit.manifest()["pndr_binding"];
        require(
            fixture.is_fee_fixture()
                && descriptor.dpos_s06_local()
                && selected.directory() == owner_root
                && env.history_blocks == fixture.root().join("history")
                && binding["schema_version"]
                    == cec_core::pndr_dpos_s06_binding::FINANCIAL_BINDING_SCHEMA
                && binding["restored_owner_root"]
                    == serde_json::json!(fixture.root().join("restored/bob"))
                && originals[0] != originals[1]
                && originals.iter().all(|id| *id != [0; 16]),
        )?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = cec_abci::incremental::VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &owner_root.join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let mut wallet = crate::wallet_v2::WalletV2::from_store(store);
        let mut fees = Vec::with_capacity(originals.len());
        let mut evidence = Vec::with_capacity(originals.len());
        for (index, local) in originals.into_iter().enumerate() {
            let operation = wallet
                .store
                .pndr_workflow_operation(&local)?
                .ok_or(WalletError::UnknownOperation)?;
            require(if index == 0 {
                operation.reserve_only()
            } else {
                operation
                    .contribution()
                    .is_some_and(|approval| approval.request.review.is_some())
            })?;
            let command = operation.native_command;
            let candidate = wallet
                .store
                .pndr_outbox(&command)?
                .ok_or(WalletError::History)?;
            let initial_protection = wallet.store.pndr_workflow_initial_protection(&command)?;
            let proof_dispatched = wallet.store.pndr_workflow_proof_dispatched(&command)?;
            require(initial_protection && proof_dispatched)?;
            let facts = wallet.pndr_fee_facts(&mut view, &env.genesis.crypto(), &operation)?;
            require(
                facts.valid_for_original(&operation.fee_original()?) && facts.collected.is_some(),
            )?;
            fees.push(facts);
            evidence.push(S06GuardedFeeOriginalEvidence {
                command_id: hex::encode(local),
                initial_protection,
                proof_dispatched,
                candidate_sha256_hex: hex::encode(Sha256::digest(&candidate.bytes)),
            });
        }
        let balances = wallet.ordinary_balances(&mut view)?;
        require(
            fees.iter().all(|facts| {
                facts.context.wallet_id == balances.wallet_id && facts.context.cut == balances.cut
            }) && fees[0].transaction_id_hex == fees[1].target_id_hex
                && fees[0].collected.as_ref().map(|fee| &fee.checkpoint)
                    == fees[1].collected.as_ref().map(|fee| &fee.checkpoint)
                && matches!(
                    wallet.store.check_native_writable(),
                    Err(WalletError::PersistenceUncertain)
                ),
        )?;
        self.selected(session)?;
        Ok(S06GuardedFeeReadback {
            fees,
            balances,
            originals: evidence,
        })
    }

    /// Exercise the Activity fee projection over the retained R5 cut. It
    /// uses a single guarded wallet read and the exact account's saved route.
    /// The additional hidden view needs no installation preference mutation.
    pub fn fixture_guarded_s07_fee_display(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        originals: [[u8; 16]; 2],
        presentation: S07HistoricalFeePresentation<'_>,
    ) -> Result<(S06GuardedFeeReadback, Vec<S07HistoricalFeeDisplay>)> {
        use crate::{
            native_network::NativeFeeDisplay,
            runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
        };
        let S07HistoricalFeePresentation {
            network,
            account,
            client,
        } = presentation;
        let (token, account_id, binding, _) = network.receiving_binding(self, session, account)?;
        let readback =
            self.fixture_guarded_s06_fee_readback(session, Fixture::S06FeesR5, env, originals)?;
        let mut displays = Vec::with_capacity(readback.fees.len());
        for facts in &readback.fees {
            let route = network.open_original_with_client(
                self,
                session,
                account,
                client,
                &facts.command_id,
            )?;
            require(
                route.account_identity() == account_id
                    && route.account_binding().backend == binding.backend
                    && route.context() == binding.context
                    && route.request_sha256_hex() == facts.original_request_sha256_hex,
            )?;
            let retained = route
                .resolve(client)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let TypedRuntimeCommand::ContactPayment { operation } = retained.command() else {
                return Err(WalletError::Artifact);
            };
            require(facts.valid_for_original(operation))?;
            let historical = route
                .recorded_response_for_resolved_original(client, &retained)
                .map_err(|_| WalletError::RecoveryGuarded)?
                .ok_or(WalletError::History)?
                .status;
            require(historical == ResponseStatus::Unknown)?;
            let display = network.publish_activity(&token, |hide| {
                let project = |hide| {
                    NativeFeeDisplay::project(
                        &retained,
                        Some(historical),
                        account_id,
                        binding.context,
                        Some(facts.clone()),
                        hide,
                    )
                };
                Ok::<_, WalletError>(S07HistoricalFeeDisplay {
                    selected: project(hide)?,
                    hidden: project(true)?,
                })
            })??;
            displays.push(display);
        }
        Ok((readback, displays))
    }

    /// Read the existing encrypted selected-owner status, including semantic
    /// saved-kit validation. The legacy plaintext status reader cannot inspect
    /// this custody and must never be treated as a readiness fallback.
    pub fn fixture_protection_status(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        enrollment: &crate::pndr_owner_setup::ProtectedEnrollment,
    ) -> Result<crate::pndr_owner_setup::SetupStatus> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        selected.protection_status(enrollment)
    }
    /// Materialize this one original into its exact service-only tmpfs slot.
    /// No spending key, callback, arbitrary output directory or grant escapes.
    pub fn fixture_prepare_services(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        env: &SetupEnvironment<'_>,
    ) -> Result<EnrolledServiceOwner> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let admitted = if fixture.is_dpos_financial_fixture() {
            require(descriptor.dpos_s06_local() && descriptor.nam_fee_local())?;
            let binding =
                cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| WalletError::Network)?;
            let key = selected.public_owner()?;
            binding.owners.iter().any(|owner| {
                owner.owner_root == selected.directory()
                    && owner.endpoint_root == fixture.root().join(role.name())
                    && owner.owner_key == key
            })
        } else {
            !descriptor.dpos_enabled()
                && permit.manifest()["schema_version"] == "cec-nam-local-network-authorization-v1"
        };
        require(admitted && descriptor.network_admission_allowed())?;
        let context = env.genesis.ledger().context();
        let original = selected.original()?.0;
        require(
            original[..128]
                == [
                    context.network,
                    context.config,
                    context.profile,
                    env.genesis.ledger().genesis_hash(),
                ]
                .concat(),
        )?;
        let destination = fixture.root().join("w").join(role.name());
        private_tmpfs(&destination)?;
        selected.with_service_bootstrap(|original, backend, receive, change, _| {
            for (name, bytes) in [
                ("original", original.as_slice()),
                ("recovery-backend", backend.as_slice()),
                ("receive-key.cipher", receive),
                ("change-key.cipher", change),
            ] {
                let path = destination.join(name);
                match fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        write_new(&path, bytes)?
                    }
                    Ok(_) => require(
                        crate::secret_store::read_private(&path, 65536)?.as_slice() == bytes,
                    )?,
                    Err(_) => return Err(WalletError::Io),
                }
            }
            Ok(())
        })?;
        Ok(EnrolledServiceOwner {
            fixture,
            role,
            original,
        })
    }
    /// Retain the existing NAM original-history format with this exact fresh
    /// owner/service/worker selection before the original recovery kit is made.
    pub fn fixture_retain_history(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        env: &SetupEnvironment<'_>,
        workers: &Workers,
        source_owners: [Id; 3],
    ) -> Result<PathBuf> {
        use crate::pndr_owner_restore::{
            CURRENT_HISTORY_SOURCE_SCHEMA, CurrentHistorySourceV2, DPOS_S06_HISTORY_SOURCE_SCHEMA,
            DposS06HistorySourceV3, HISTORY_SOURCE_SCHEMA, NAM_HISTORY_SOURCE_SCHEMA,
            NamHistorySourceV1, OriginalHistorySource,
        };
        use cec_core::pndr_wallet_gui_s25_binding as s25;
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        require(
            selected.public_owner()?
                == source_owners[[Role::Payer, Role::Recipient, Role::Onward]
                    .iter()
                    .position(|r| *r == role)
                    .ok_or(WalletError::Request)?],
        )?;
        let authorization = env
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let trust = env.genesis.initialization_trust();
        if fixture.is_dpos_financial_fixture() {
            let binding = &authorization.manifest()["pndr_binding"];
            let (schema, profile) = if fixture == Fixture::GuiS25 {
                s25::verify_manifest(authorization.manifest()).map_err(|_| WalletError::Network)?;
                (s25::HISTORY_SCHEMA, s25::PROFILE)
            } else {
                (DPOS_S06_HISTORY_SOURCE_SCHEMA, "dpos-s06-local-v3")
            };
            let address = authorization.manifest()["nodes"][0]["api_address"]
                .as_str()
                .ok_or(WalletError::Network)?
                .parse()
                .map_err(|_| WalletError::Network)?;
            let source = DposS06HistorySourceV3 {
                schema: schema.into(),
                history: CurrentHistorySourceV2 {
                    schema: CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                    profile: profile.into(),
                    source: OriginalHistorySource {
                        schema: HISTORY_SOURCE_SCHEMA.into(),
                        engine_genesis_sha256_hex: hex::encode(env.genesis.engine_sha256()),
                        address,
                    },
                    genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                    proof_hex: hex::encode(trust.genesis.proof),
                    policy_hex: hex::encode(trust.genesis.policy),
                    descriptor_hex: hex::encode(trust.descriptor),
                    local_authorization_b64: cec_api::encode(
                        &cec_core::cj::encode(authorization.manifest())
                            .map_err(|_| WalletError::Artifact)?,
                    ),
                },
                history_helper_path: env.history_helper.into(),
                history_helper_sha256_hex: hex::encode(Sha256::digest(
                    fs::read(env.history_helper).map_err(|_| WalletError::Io)?,
                )),
                binding: binding.clone(),
            };
            let raw = serde_json::to_vec(&source).map_err(|_| WalletError::Artifact)?;
            let original = selected.original()?.0;
            if fixture == Fixture::GuiS25 {
                CurrentHistorySourceV2::decode(&raw, &original)?;
            } else {
                DposS06HistorySourceV3::decode(&raw, &original)?;
            }
            let path = selected.directory().join("history-trust");
            selected.retain(&path, &raw, 262144)?;
            return Ok(path);
        }
        let selected_workers = [("archive",&workers.archive),("verifier",&workers.verifier),("envelope",&workers.envelope),("provider",&workers.provider),("current_discovery",&workers.provider),("contact",&workers.contact),("seal",&workers.seal)].into_iter().map(|(name,pin)| (name.to_owned(),serde_json::json!({"path":pin.path,"sha256_hex":pin.sha256_hex,"abi":cec_core::pndr_nam_binding::abi(name)}))).collect::<serde_json::Map<_,_>>();
        let owners = [("alice","p"),("bob","q"),("carol","r")].into_iter().zip(source_owners).map(|((name,role),key)| serde_json::json!({"owner":name,"owner_key_hex":hex::encode(key),"owner_root":fixture.root().join("w").join(role),"endpoint_root":fixture.root().join(role)})).collect::<Vec<_>>();
        let history = NamHistorySourceV1 {
            schema: NAM_HISTORY_SOURCE_SCHEMA.into(),
            history: CurrentHistorySourceV2 {
                schema: CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                profile: "nam-local-v1".into(),
                source: OriginalHistorySource {
                    schema: HISTORY_SOURCE_SCHEMA.into(),
                    engine_genesis_sha256_hex: hex::encode(env.genesis.engine_sha256()),
                    address: "127.0.0.1:29402"
                        .parse()
                        .map_err(|_| WalletError::Request)?,
                },
                genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                proof_hex: hex::encode(trust.genesis.proof),
                policy_hex: hex::encode(trust.genesis.policy),
                descriptor_hex: hex::encode(trust.descriptor),
                local_authorization_b64: cec_api::encode(
                    &cec_core::cj::encode(authorization.manifest())
                        .map_err(|_| WalletError::Artifact)?,
                ),
            },
            history_helper_path: env.history_helper.into(),
            history_helper_sha256_hex: hex::encode(Sha256::digest(
                fs::read(env.history_helper).map_err(|_| WalletError::Io)?,
            )),
            binding: serde_json::json!({"capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::S28LocalV1.identity()),"owners":owners,"workers":selected_workers,"restored_owner_root":fixture.root().join("restored/bob")}),
        };
        let raw = serde_json::to_vec(&history).map_err(|_| WalletError::Artifact)?;
        NamHistorySourceV1::decode(&raw, &selected.original()?.0)?;
        let path = selected.directory().join("history-trust");
        selected.retain(&path, &raw, 262144)?;
        Ok(path)
    }

    /// Construct pins by reading this authenticated owner's records and the
    /// actual coordinator's independently enrolled peer route.
    pub fn fixture_service_settings(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
        workers: &Workers,
        required_until: u64,
    ) -> Result<ServiceSettings> {
        let selected = self.selected(session)?;
        let owner = fixture
            .root()
            .join("custody")
            .join(role.name())
            .join("account");
        require(selected.directory() == owner && required_until > 0)?;
        let pin_own = |name: &str, max| -> Result<PinnedFile> {
            let path = owner.join(name);
            let bytes = selected.read(&path, max)?;
            Ok(digest_pin(path, &bytes))
        };
        let endpoint = fixture.root().join(role.name());
        let pin_projection = |path: PathBuf, max| {
            if fixture != Fixture::InstalledWallet {
                return tmpfs_pin(path, max);
            }
            require(crate::pndr_owner_services::installed_provider_projection(&owner, &path))?;
            crate::pndr_owner_setup::private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
            let bytes = crate::secret_store::read_private(&path, max)?;
            Ok(digest_pin(path, &bytes))
        };
        if fixture == Fixture::InstalledWallet {
            crate::pndr_owner_setup::private_directory(&endpoint)?;
        } else {
            private_tmpfs(&endpoint)?;
        }
        let mut recipients = BTreeMap::new();
        for peer in [Role::Payer, Role::Recipient, Role::Onward] {
            if peer == role || (fixture == Fixture::S03 && peer.name() != role.next()) {
                continue;
            }
            let peer_pin = tmpfs_pin(
                fixture
                    .root()
                    .join("w")
                    .join(peer.name())
                    .join("receive-key.cipher"),
                65536,
            )?;
            require(
                recipients
                    .insert(
                        peer_pin.sha256_hex.clone(),
                        RecipientServiceSettings {
                            enrollment: pin_projection(
                                endpoint
                                    .join("routes")
                                    .join(&peer_pin.sha256_hex)
                                    .join("enrollment"),
                                16384,
                            )?,
                            key_cipher: peer_pin,
                        },
                    )
                    .is_none(),
            )?;
        }
        Ok(ServiceSettings {
            archive_codec: if fixture.is_dpos_financial_fixture() {
                ArchiveCodecSettings::DposI5LocalV1
            } else {
                ArchiveCodecSettings::S28LocalV1
            },
            current_local_plan: Some({
                crate::pndr_owner_setup::private_directory(fixture.root())?;
                let path = fixture.root().join("provider-setup-plan");
                let bytes = crate::secret_store::read_private(&path, 16384)?;
                digest_pin(path, &bytes)
            }),
            endpoint_root: endpoint.clone(),
            enrollment: pin_projection(endpoint.join("enrollment"), 16384)?,
            receive_enrollment: pin_projection(endpoint.join("own-receive-enrollment"), 16384)?,
            writer_context: pin_projection(endpoint.join("writer-context"), 40)?,
            original: pin_own("original", 160)?,
            recovery_backend: pin_own("recovery-backend", 16384)?,
            replacement_bootstrap: None,
            clock: fixture.root().join("clock"),
            recipients,
            sender_key_cipher: pin_own("change-key.cipher", 65536)?,
            discovery_original: pin_projection(endpoint.join("own-receive-original"), 16384)?,
            discovery_key_cipher: pin_own("receive-key.cipher", 65536)?,
            archive_worker: workers.archive.clone(),
            archive_verifier: workers.verifier.clone(),
            envelope_worker: workers.envelope.clone(),
            provider_worker: workers.provider.clone(),
            // The installed read-only worker is appointed specifically to q.
            // Independent peers use their ordinary authenticated coordinator.
            current_discovery_worker: (fixture.is_dpos_financial_fixture()
                && !matches!(fixture, Fixture::GuiS25 | Fixture::InstalledWallet))
                .then(|| workers.provider.clone()),
            required_until,
        })
    }
    /// Provision the signed S04 fixture's isolated request-only worker.
    pub fn fixture_s04_request_signer(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        workers: &Workers,
    ) -> Result<crate::pndr_owner_runtime::RequestSettings> {
        use cec_core::pndr_dpos_s06_binding::{gui_s04_request_signer, verify};

        let selected = self.selected(session)?;
        let root = Fixture::GuiS04R1.root();
        let descriptor = env.genesis.ledger().descriptor();
        require(descriptor.dpos_s06_local() && descriptor.network_admission_allowed())?;
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = &permit.manifest()["pndr_binding"];
        let signer = gui_s04_request_signer(binding).map_err(|_| WalletError::Network)?;
        let checked = verify(binding).map_err(|_| WalletError::Network)?;
        let owner_key = selected.public_owner()?;
        require(
            selected.directory() == root.join("custody/q/account")
                && checked.owners.iter().any(|owner| {
                    owner.owner_root == selected.directory() && owner.owner_key == owner_key
                }),
        )?;
        let signer_worker = workers.request.as_ref().ok_or(WalletError::Artifact)?;
        require(
            signer_worker.path == signer.path
                && signer_worker.sha256_hex == hex::encode(signer.sha256),
        )?;
        executable(signer_worker)?;

        // Keep the disposable protected owner's request material in a private
        // namespace tmpfs for this supervisor only. The durable owner and signed
        // originals stay in their existing encrypted custody.
        let authority = root.join("request-signer/authority");
        let material = &selected.secrets()[96..128];
        write_new(&authority, material)?;
        Ok(crate::pndr_owner_runtime::RequestSettings {
            signer_worker: signer_worker.clone(),
            authority_file: digest_pin(authority, material),
            mailbox_worker: None,
            incoming_kit: None,
            outgoing_kits: BTreeMap::new(),
            incoming_floor: None,
            timeout_ms: 30_000,
        })
    }

    /// Retain the exact already authenticated writer bytes through normal
    /// encrypted owner custody, for the ordinary owner-contained runtime route.
    pub fn fixture_retain_runtime_writer(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
    ) -> Result<PinnedFile> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        let source = fixture.root().join(role.name()).join("writer-context");
        private_tmpfs(source.parent().ok_or(WalletError::Permissions)?)?;
        let bytes = crate::secret_store::read_private(&source, 40)?;
        require(bytes.len() == 40)?;
        let path = selected.directory().join("writer-context");
        selected.retain(&path, &bytes, 40)?;
        Ok(digest_pin(path, &bytes))
    }
    /// Reopen the isolated p public original and exact signed role-2 policy
    /// from its actual selected protected account.
    pub fn fixture_s22_payer_original(
        &self,
        session: &Session,
        context: crate::wallet_accounts::AccountContext,
        trusted_now: u64,
    ) -> Result<crate::pndr_owner_runtime::s22_funding::PayerOriginal> {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        use crate::pndr_owner_runtime::s22_funding::PayerOriginal;
        let selected = self.selected(session)?;
        let fixture = if selected.directory().as_os_str()
            == Fixture::InstalledWallet.root().join("custody/p/account").as_os_str()
        {
            Fixture::InstalledWallet
        } else if selected.directory().as_os_str()
            == Fixture::GuiS25.root().join("custody/p/account").as_os_str()
        {
            Fixture::GuiS25
        } else {
            Fixture::GuiS18
        };
        let [_, change] = self.fixture_signed_policies(session, fixture, Role::Payer)?;
        let owner = selected.public_owner()?;
        let delivery = Context::new(
            context.network, context.configuration, context.profile, context.genesis,
            Purpose::Delivery, 2, 1,
        ).map_err(|_| WalletError::Artifact)?;
        let policy = crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            &change,
            change[11..43].try_into().map_err(|_| WalletError::Artifact)?,
            &delivery,
            trusted_now,
        )?;
        require(policy.destination() == owner)?;
        Ok(PayerOriginal {
            owner,
            original: Sha256::digest(selected.original()?.0).into(),
            saved_recovery: selected.saved_recovery_binding()?,
            change_signed: Sha256::digest(&change).into(),
            change_bundle: policy.bundle_id(),
            change_policy: policy.policy_commitment(),
            valid_until: policy.valid_until(),
        })
    }

    /// Signed public policy DATA only, issued by actual completed protection.
    pub fn fixture_signed_policies(
        &self,
        session: &Session,
        fixture: Fixture,
        role: Role,
    ) -> Result<[Vec<u8>; 2]> {
        let selected = self.selected(session)?;
        require(
            selected.directory()
                == fixture
                    .root()
                    .join("custody")
                    .join(role.name())
                    .join("account"),
        )?;
        Ok([
            selected
                .read(
                    &selected.directory().join("receive-bundle"),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )?
                .to_vec(),
            selected
                .read(
                    &selected.directory().join("change-bundle"),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )?
                .to_vec(),
        ])
    }
}

/// Owns the actual finite coordinator and its provider children.
pub struct Services {
    child: Child,
}
impl Services {
    pub fn start(
        owners: [EnrolledServiceOwner; 3],
        workers: &Workers,
        deadline: Instant,
    ) -> Result<Self> {
        let fixture = owners[0].fixture;
        for (index, owner) in owners.iter().enumerate() {
            require(
                owner.fixture == fixture
                    && owner.role == [Role::Payer, Role::Recipient, Role::Onward][index]
                    && owner.original[..128] == owners[0].original[..128]
                    && owners[..index]
                        .iter()
                        .all(|prior| prior.original != owner.original),
            )?;
        }
        for pin in [&workers.archive, &workers.coordinator] {
            executable(pin)?;
        }
        let mut plan = b"PNDRCURRENTD\x01\x01".to_vec();
        for path in [
            fixture.root(),
            &fixture.root().join("clock"),
            &workers.archive.path,
        ] {
            blob(&mut plan, path)?;
        }
        plan.extend(hex::decode(&workers.archive.sha256_hex).map_err(|_| WalletError::Artifact)?);
        for role in ["p", "q", "r"] {
            for name in [
                "original",
                "recovery-backend",
                "receive-key.cipher",
                "change-key.cipher",
            ] {
                blob(&mut plan, &fixture.root().join("w").join(role).join(name))?;
            }
        }
        // The plan carries paths and public artifact pins, never private bytes.
        let path = fixture.root().join("provider-setup-plan");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| WalletError::Io)?;
        file.write_all(&plan)
            .and_then(|_| file.sync_all())
            .map_err(|_| WalletError::Io)?;
        let captures = fixture.root().join("runtime-captures");
        private_tmpfs(&captures)?;
        let log = |name| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(captures.join(name))
                .map_err(|_| WalletError::Io)
        };
        let mut command = Command::new(&workers.coordinator.path);
        command
            .args([std::ffi::OsStr::new("--local-current"), path.as_os_str()])
            .env_clear()
            .env("RAYON_NUM_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(log("coordinator.stdout")?)
            .stderr(log("coordinator.stderr")?);
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut services = Self {
            child: command.spawn().map_err(|_| WalletError::Io)?,
        };
        while !["p", "q", "r"]
            .iter()
            .all(|role| fixture.root().join(role).join("c.sock").exists())
        {
            require(
                Instant::now() < deadline
                    && services
                        .child
                        .try_wait()
                        .map_err(|_| WalletError::Io)?
                        .is_none(),
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(services)
    }
    /// Reopen only this retained original service selection. Missing retained
    /// authority refuses before the coordinator can initialize any namespace.
    pub fn resume(workers: &Workers, deadline: Instant) -> Result<Self> {
        Self::resume_with_server(workers, &workers.coordinator, deadline)
    }
    /// Corrected compatible server code can serve the same retained signed
    /// domains; all original RPC/crypto worker pins and grant bytes stay selected.
    pub fn resume_with_server(
        workers: &Workers,
        server: &PinnedFile,
        deadline: Instant,
    ) -> Result<Self> {
        Self::resume_fixture(Fixture::S03, workers, server, deadline)
    }

    /// Reopen the original authenticated service image for a selected reader.
    pub fn resume_fixture(
        fixture: Fixture,
        workers: &Workers,
        server: &PinnedFile,
        deadline: Instant,
    ) -> Result<Self> {
        executable(server)?;
        for pin in [&workers.archive, &workers.coordinator] {
            executable(pin)?;
        }
        crate::pndr_owner_setup::private_directory(fixture.root())?;
        let mut expected = b"PNDRCURRENTD\x01\x01".to_vec();
        for path in [
            fixture.root(),
            &fixture.root().join("clock"),
            &workers.archive.path,
        ] {
            blob(&mut expected, path)?;
        }
        expected
            .extend(hex::decode(&workers.archive.sha256_hex).map_err(|_| WalletError::Artifact)?);
        for role in ["p", "q", "r"] {
            private_tmpfs(&fixture.root().join("w").join(role))?;
            private_tmpfs(&fixture.root().join(role))?;
            for name in [
                "original",
                "recovery-backend",
                "receive-key.cipher",
                "change-key.cipher",
            ] {
                let path = fixture.root().join("w").join(role).join(name);
                crate::secret_store::read_private(&path, 65536)?;
                blob(&mut expected, &path)?;
            }
            for domain in ["sa", "sb", "ra", "rb"] {
                let path = fixture.root().join(role).join(domain);
                crate::pndr_owner_setup::private_directory(&path)?;
                for name in ["config", "seed"] {
                    crate::secret_store::read_private(&path.join(name), 16384)?;
                }
                crate::pndr_owner_setup::private_directory(&path.join("db"))?;
            }
            for name in [
                "enrollment",
                "original-recovery-kit",
                "own-receive-enrollment",
                "own-receive-original",
                "writer-context",
            ] {
                crate::secret_store::read_private(&fixture.root().join(role).join(name), 16384)?;
            }
        }
        for name in [
            "service-a",
            "service-b",
            "domain-a",
            "domain-b",
            "session-a",
            "session-b",
            "session-c",
            "provider-setup-inputs",
        ] {
            require(
                crate::secret_store::read_private(&fixture.root().join(name), 32)?.len() == 32,
            )?;
        }
        // Preserve the original funded clock byte-for-byte; no write or renewal.
        crate::secret_store::read_private(&fixture.root().join("clock"), 64)?;
        let plan = fixture.root().join("provider-setup-plan");
        require(crate::secret_store::read_private(&plan, 16384)? == expected)?;
        let captures = fixture.root().join("runtime-captures");
        private_tmpfs(&captures)?;
        let serial = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WalletError::Io)?
            .as_nanos();
        let log = |suffix| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(captures.join(format!("coordinator-resume-{serial}.{suffix}")))
                .map_err(|_| WalletError::Io)
        };
        let mut command = Command::new(&server.path);
        command
            .args([std::ffi::OsStr::new("--local-current"), plan.as_os_str()])
            .env_clear()
            .env("RAYON_NUM_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(log("stdout")?)
            .stderr(log("stderr")?);
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut services = Self {
            child: command.spawn().map_err(|_| WalletError::Io)?,
        };
        while !["p", "q", "r"]
            .iter()
            .all(|role| fixture.root().join(role).join("c.sock").exists())
        {
            require(
                Instant::now() < deadline
                    && services
                        .child
                        .try_wait()
                        .map_err(|_| WalletError::Io)?
                        .is_none(),
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(services)
    }
    pub fn stop(mut self) -> Result<()> {
        self.stop_inner()
    }
    fn stop_inner(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait().map_err(|_| WalletError::Io)? {
            return require(status.success());
        }
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| WalletError::Io)? {
                return require(status.success());
            }
            if Instant::now() >= deadline {
                return Err(WalletError::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Services {
    fn drop(&mut self) {
        if self.stop_inner().is_err() {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}
