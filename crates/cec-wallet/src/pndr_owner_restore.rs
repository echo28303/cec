//! Original-kit owner restoration. No old wallet/keyring, latest locator,
//! incoming payment ID or controller financial answer is accepted here.
//! Public history remains untrusted until the native exact-transcript replay.
use crate::{
    Result, WalletError,
    pndr_import_history::{self, HistoryPaths},
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices, WorkerPin},
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitImportRequest, RecoveryFactor, SoftwareRecoveryKitV1,
        TransportMode,
    },
    pndr_send_protection as protection,
    runtime_history::{self, HistoryConfig},
    wallet_store::{
        WalletStore,
        pndr_recovery::{Original, PinnedArchiveWorker},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    pndr_publication::{Authority, Floor},
    pndr_transport::UnixTransport,
};
use cec_core::pndr_publication::{
    Committed, FENCE, PUBLISH, Pair, Statement, device_fence::DeviceFenceRequest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Original public-history bootstrap saved in the authenticated kit. This is a
/// local functional carrier; it does not authorize public Internet transport.
/// The endpoint reports a captured tip; no latest target/hash is a restore input.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalHistorySource {
    pub schema: String,
    pub engine_genesis_sha256_hex: String,
    pub address: SocketAddr,
}
pub const HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-history-source-v1";
pub(crate) const I5_RESTORE_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
pub struct OwnerRestoreRequest {
    /// Expected trust is the documented original public recovery card, or
    /// trusted custody of the original saved kit; never a current-device file.
    pub kit: KitCheckRequest,
    /// Absent owner-private destination; partial failures remain guarded here.
    pub destination: PathBuf,
    /// Original declared owner-private coordinator endpoint, not a latest head.
    pub coordinator: PathBuf,
    pub archive_verifier: ArchiveWorkerPin,
    pub envelope_worker: ArchiveWorkerPin,
    pub provider_worker: ArchiveWorkerPin,
    pub history_helper: ArchiveWorkerPin,
    /// Generic public genesis bytes, authenticated against original HistoryTrust.
    pub engine_genesis: PathBuf,
    pub clock: PathBuf,
    pub archive_codec: ArchiveCodecSettings,
    pub timeout_seconds: u64,
}
/// Bounded output; no key material, payment identifiers or balance projection.
pub struct OwnerRestoreReport {
    pub destination: PathBuf,
    pub original_inputs: PathBuf,
    pub indexed_wallet: PathBuf,
    pub keyring: PathBuf,
    /// Successor epoch obtained from the authenticated provider fence. This is
    /// owner-local DATA for the ordinary runtime, never the lost-device epoch.
    pub writer_context: PathBuf,
    pub public_pages: PathBuf,
    pub history_cache: PathBuf,
    pub verified_height: u64,
    pub writer_generation: u64,
    pub available_received: usize,
    pub disk_reopened: bool,
    pub history_policy: &'static str,
}

fn guarded<T>(r: std::result::Result<T, impl Sized>) -> Result<T> {
    r.map_err(|_| WalletError::RecoveryGuarded)
}
fn safe(path: &Path) -> Result<()> {
    crate::secret_store::refuse_managed(path)?;
    safe_physical(path)
}
fn safe_physical(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
    {
        return Err(WalletError::Permissions);
    }
    for p in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(p).map_err(|_| WalletError::Permissions)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(WalletError::Permissions);
        }
    }
    let m = fs::symlink_metadata(path.parent().ok_or(WalletError::Permissions)?)
        .map_err(|_| WalletError::Permissions)?;
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
pub(crate) fn directory(path: &Path) -> Result<()> {
    safe(path)?;
    directory_physical(path)
}
fn directory_physical(path: &Path) -> Result<()> {
    safe_physical(path)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Permissions)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
pub(crate) fn write(path: &Path, raw: &[u8]) -> Result<()> {
    safe(path)?;
    write_physical(path, raw)
}
fn write_physical(path: &Path, raw: &[u8]) -> Result<()> {
    safe_physical(path)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Permissions)?;
    f.write_all(raw)
        .and_then(|_| f.sync_all())
        .map_err(|_| WalletError::Io)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
pub(crate) fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    safe(path)?;
    read_physical(path, max)
}
fn read_physical(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    safe_physical(path)?;
    Ok(Zeroizing::new(crate::secret_store::read_private(
        path, max,
    )?))
}
pub(crate) fn retain_exact(path: &Path, raw: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) if read(path, raw.len())?.as_slice() == raw => Ok(()),
        Ok(_) => Err(WalletError::JournalRollback),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => write(path, raw),
        Err(_) => Err(WalletError::Io),
    }
}
/// Narrow handoff helpers: only public current-selection/guard DATA bypasses
/// the legacy file-only guard; private records require selected encryption.
pub(crate) fn read_public_custodied(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("current-head" | "pndr-owner-handoff-incomplete")
    ) {
        return Err(WalletError::RecoveryGuarded);
    }
    read_physical(path, max)
}
pub(crate) fn retain_public_custodied(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.file_name().and_then(|n| n.to_str()) != Some("pndr-owner-handoff-incomplete")
        || bytes != b"CEC-OWNER-HANDOFF-INCOMPLETE-v1\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    match fs::symlink_metadata(path) {
        Ok(_) if read_physical(path, bytes.len())?.as_slice() == bytes => Ok(()),
        Ok(_) => Err(WalletError::JournalRollback),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => write_physical(path, bytes),
        Err(_) => Err(WalletError::Io),
    }
}
pub(crate) fn directory_custodied(
    path: &Path,
    records: &crate::protected_records::SelectedRecordKey,
) -> Result<()> {
    crate::private_authority_store::AuthorityProtection::validate_path(records, path, 1)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    directory_physical(path)
}

fn same_original_inputs(imported: &Path, retained: &Path) -> Result<()> {
    let names = |path: &Path| -> Result<BTreeSet<std::ffi::OsString>> {
        fs::read_dir(path)
            .map_err(|_| WalletError::Io)?
            .map(|entry| entry.map(|e| e.file_name()).map_err(|_| WalletError::Io))
            .collect()
    };
    let expected = names(imported)?;
    if expected != names(retained)? {
        return Err(WalletError::JournalRollback);
    }
    for name in expected {
        if read(&imported.join(&name), 262_144)?.as_slice()
            != read(&retained.join(name), 262_144)?.as_slice()
        {
            return Err(WalletError::JournalRollback);
        }
    }
    Ok(())
}
pub(crate) fn pre_history_resume(destination: &Path) -> Result<bool> {
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|e| e.file_name()).map_err(|_| WalletError::Io))
        .collect::<Result<BTreeSet<_>>>()?;
    Ok(names
        == BTreeSet::from([
            std::ffi::OsString::from("original-inputs"),
            std::ffi::OsString::from("engine-genesis.json"),
        ]))
}

// Phase DATA only. No imported archive, signing history or writer context may
// exist in this shape. Fresh signed discovery below must independently exclude
// a prior FENCE before this continuation can enter the ordinary import path.
fn empty_archive_resume(destination: &Path) -> Result<bool> {
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|e| e.file_name()).map_err(|_| WalletError::Io))
        .collect::<Result<BTreeSet<_>>>()?;
    let expected: BTreeSet<_> = [
        "original-inputs",
        "engine-genesis.json",
        "history-cache",
        "observer-verifier",
        "archive-work",
    ]
    .map(std::ffi::OsString::from)
    .into_iter()
    .collect();
    if names != expected {
        return Ok(false);
    }
    resume_private_file(&destination.join("engine-genesis.json"))?;
    for name in [
        "original-inputs",
        "history-cache",
        "observer-verifier",
        "archive-work",
    ] {
        let path = destination.join(name);
        safe(&path)?;
        let metadata = fs::symlink_metadata(&path).map_err(|_| WalletError::Permissions)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(WalletError::Permissions);
        }
        if name != "original-inputs"
            && fs::read_dir(path)
                .map_err(|_| WalletError::Io)?
                .next()
                .is_some()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

// Only the selected W03 engine calls this four-entry pre-import classifier.
// Empty work directories are DATA; the fresh signed discovery below must still
// exclude every FENCE before an archive or successor writer can be created.
fn w03_pre_archive_observer_resume(destination: &Path) -> Result<bool> {
    if !RecoveryProfile::from_destination(destination)?.is_wallet_w03_s07() {
        return Err(WalletError::Network);
    }
    w03_pre_archive_observer_shape(destination)
}
fn w03_pre_archive_observer_shape(destination: &Path) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| {
            entry
                .map(|entry| entry.file_name())
                .map_err(|_| WalletError::Io)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if names
        != BTreeSet::from(
            [
                "original-inputs",
                "engine-genesis.json",
                "history-cache",
                "observer-verifier",
            ]
            .map(std::ffi::OsString::from),
        )
    {
        return Ok(false);
    }
    resume_private_file(&destination.join("engine-genesis.json"))?;
    for name in ["original-inputs", "history-cache", "observer-verifier"] {
        let path = destination.join(name);
        crate::pndr_owner_setup::private_directory(&path)?;
        if name != "original-inputs"
            && fs::read_dir(path)
                .map_err(|_| WalletError::Io)?
                .next()
                .is_some()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) const IMPORTED_GUARDED_ARCHIVE_WORKER: &str =
    "archive-owner-98b7c405b50f62ec3f4fb8cf7257f282";

fn resume_private_file(path: &Path) -> Result<()> {
    safe(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| WalletError::Permissions)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

/// Classify only the retained imported I5 phase as DATA. Neither this shape nor
/// the absence of local takeover output establishes provider state or authority.
pub(crate) fn imported_guarded_resume(destination: &Path) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|e| e.file_name()).map_err(|_| WalletError::Io))
        .collect::<Result<BTreeSet<_>>>()?;
    if names
        != BTreeSet::from(
            [
                "original-inputs",
                "engine-genesis.json",
                "archive-work",
                "observer-verifier",
                "history-cache",
                "public-pages",
                "restored",
            ]
            .map(std::ffi::OsString::from),
        )
    {
        return Ok(false);
    }
    for name in [
        "original-inputs",
        "archive-work",
        "observer-verifier",
        "history-cache",
        "public-pages",
        "restored",
        "restored/data",
        "restored/data/objects",
        "restored/keyring",
    ] {
        crate::pndr_owner_setup::private_directory(&destination.join(name))?;
    }
    for name in [
        "engine-genesis.json",
        "restored/keyring/current-head",
        "restored/keyring/identity.txt",
        "restored/keyring/pndr-publication-v1",
        "restored/keyring/pndr-restore-incomplete",
        "restored/keyring/writer.lock",
    ] {
        resume_private_file(&destination.join(name))?;
    }
    let recovered = destination
        .join("archive-work")
        .join(IMPORTED_GUARDED_ARCHIVE_WORKER);
    crate::pndr_owner_setup::private_directory(&recovered)?;
    for name in ["descriptor.recovered", "native.recovered"] {
        resume_private_file(&recovered.join(name))?;
    }
    if read(
        &destination.join("restored/keyring/pndr-restore-incomplete"),
        29,
    )?
    .as_slice()
        != b"CEC-OWNER-RESTORE-INCOMPLETE\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(true)
}

/// Closed selection for exact original-pair owner recovery profiles.
/// Paths route untrusted data; the original kit and exact permit are still
/// authenticated independently before a writable owner can be opened.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryProfile<'a> {
    DposB04,
    DposB06,
    DposS02(&'a Path),
    WalletW04W05S01b,
    WalletW04W05S09,
    WalletW04W05S10,
    WalletW06W10S05b,
    WalletGuiS11,
    WalletGuiS25,
    WalletW06W10S06,
    WalletW06W10S06R2Primary,
    WalletW06W10S06R2Replacement,
    WalletW06W10S06R3,
    WalletW06W10S06R5Primary,
    WalletW06W10S06R4Primary,
    WalletW06W10S06R5Replacement,
    WalletW06W10S06R4Replacement,
    WalletW06W10S06R5Final,
    WalletW06W10S06R4Final,
    WalletW06W10S09Primary,
    WalletW06W10S09Replacement,
    WalletW06W10S09Final,
    WalletW06W10S09R2Primary,
    WalletW06W10S09R2Replacement,
    ReserveP10,
    ShareP11,
    NamS12,
    NamS12Preflight,
    DposS06,
    DposS06Preflight,
    WalletW03S07P,
    WalletW03S07Q,
    WalletW03S07R2P,
    WalletW03S07R2Q,
    SwapsS05,
    SwapsS08,
    SwapsS18,
    SwapsS18R3,
    SwapsS07,
    SwapsS06,
    SwapsS04,
    SwapsS04Preflight,
    SwapsS04R2,
    SwapsS04R3,
    SwapsS04R4,
    SwapsS04R5,
    SwapsS04R6,
    SwapsS04R7,
    SwapsS04R8,
    SwapsS04R9,
    SwapsS04R10,
    SwapsS04R11,
    SwapsS04R12,
    SwapsS04R13,
    SwapsS04R14,
    SwapsS04R15,
    SwapsS04R16,
    SwapsS04R17,
}
impl<'a> RecoveryProfile<'a> {
    pub(crate) const WALLET_W03_S07_PROFILES: [Self; 4] = [
        Self::WalletW03S07P,
        Self::WalletW03S07Q,
        Self::WalletW03S07R2P,
        Self::WalletW03S07R2Q,
    ];
    pub(crate) fn is_wallet_w03_s07(self) -> bool {
        Self::WALLET_W03_S07_PROFILES.contains(&self)
    }
    pub(crate) fn selected_owner(self) -> &'static str {
        if self.is_dpos_s02() {
            return "payer";
        }
        if matches!(
            self,
            Self::DposB04
                | Self::DposB06
                | Self::WalletW04W05S01b
                | Self::WalletW04W05S09
                | Self::WalletW04W05S10
                | Self::WalletW06W10S05b
                | Self::WalletGuiS11
                | Self::WalletW06W10S06R2Primary
                | Self::WalletW06W10S06R2Replacement
                | Self::WalletW06W10S06R3
                | Self::WalletW06W10S06R5Primary
                | Self::WalletW06W10S06R4Primary
                | Self::WalletW06W10S06R5Replacement
                | Self::WalletW06W10S06R4Replacement
                | Self::WalletW06W10S06R5Final
                | Self::WalletW06W10S06R4Final
                | Self::WalletW06W10S09Primary
                | Self::WalletW06W10S09Replacement
                | Self::WalletW06W10S09Final
                | Self::WalletW06W10S09R2Primary
                | Self::WalletW06W10S09R2Replacement
                | Self::WalletW06W10S06
                | Self::WalletW03S07P
                | Self::WalletW03S07R2P
        ) {
            "alice"
        } else {
            "bob"
        }
    }
    pub(crate) const SWAPS_S04_PROFILES: [Self; 18] = [
        Self::SwapsS04,
        Self::SwapsS04Preflight,
        Self::SwapsS04R2,
        Self::SwapsS04R3,
        Self::SwapsS04R4,
        Self::SwapsS04R5,
        Self::SwapsS04R6,
        Self::SwapsS04R7,
        Self::SwapsS04R8,
        Self::SwapsS04R9,
        Self::SwapsS04R10,
        Self::SwapsS04R11,
        Self::SwapsS04R12,
        Self::SwapsS04R13,
        Self::SwapsS04R14,
        Self::SwapsS04R15,
        Self::SwapsS04R16,
        Self::SwapsS04R17,
    ];
    pub(crate) fn from_destination(destination: &'a Path) -> Result<Self> {
        if destination.components().collect::<PathBuf>().as_os_str() != destination.as_os_str()
            || destination
                .components()
                .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
        {
            return Err(WalletError::Network);
        }
        if cec_core::pndr_dpos_s02_binding::run_for_restored(destination).is_some() {
            return Ok(Self::DposS02(destination));
        }
        if let Some(profile) = [
            Self::WalletW06W10S09Primary,
            Self::WalletW06W10S09Replacement,
            Self::WalletW06W10S09Final,
            Self::WalletW06W10S09R2Primary,
            Self::WalletW06W10S09R2Replacement,
        ]
        .into_iter()
        .find(|profile| destination == profile.restored_root())
        {
            return Ok(profile);
        }
        if destination == Self::DposB04.restored_root() {
            return Ok(Self::DposB04);
        }
        if destination == Self::DposB06.restored_root() {
            Ok(Self::DposB06)
        } else if destination == Self::WalletW06W10S06R5Primary.restored_root() {
            Ok(Self::WalletW06W10S06R5Primary)
        } else if destination == Self::WalletW06W10S06R5Replacement.restored_root() {
            Ok(Self::WalletW06W10S06R5Replacement)
        } else if destination == Self::WalletW06W10S06R5Final.restored_root() {
            Ok(Self::WalletW06W10S06R5Final)
        } else if destination == Self::WalletW06W10S06R4Primary.restored_root() {
            Ok(Self::WalletW06W10S06R4Primary)
        } else if destination == Self::WalletW06W10S06R4Replacement.restored_root() {
            Ok(Self::WalletW06W10S06R4Replacement)
        } else if destination == Self::WalletW06W10S06R4Final.restored_root() {
            Ok(Self::WalletW06W10S06R4Final)
        } else if destination == Self::WalletW06W10S06R3.restored_root() {
            Ok(Self::WalletW06W10S06R3)
        } else if destination == Self::WalletW06W10S06R2Primary.restored_root() {
            Ok(Self::WalletW06W10S06R2Primary)
        } else if destination == Self::WalletW06W10S06R2Replacement.restored_root() {
            Ok(Self::WalletW06W10S06R2Replacement)
        } else if destination == Self::WalletW06W10S06.restored_root() {
            Ok(Self::WalletW06W10S06)
        } else if destination == Self::WalletW06W10S05b.restored_root() {
            Ok(Self::WalletW06W10S05b)
        } else if destination == Self::WalletGuiS11.restored_root() {
            Ok(Self::WalletGuiS11)
        } else if cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(destination) {
            Ok(Self::WalletGuiS25)
        } else if destination == Self::WalletW04W05S10.restored_root() {
            Ok(Self::WalletW04W05S10)
        } else if destination == Self::WalletW04W05S09.restored_root() {
            Ok(Self::WalletW04W05S09)
        } else if destination == Self::WalletW04W05S01b.restored_root() {
            Ok(Self::WalletW04W05S01b)
        } else if destination.as_os_str()
            == Path::new(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT).as_os_str()
        {
            Ok(Self::ReserveP10)
        } else if destination.as_os_str()
            == Path::new(cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT).as_os_str()
        {
            Ok(Self::ShareP11)
        } else if destination == Self::NamS12.restored_root() {
            Ok(Self::NamS12)
        } else if destination == Self::NamS12Preflight.restored_root() {
            Ok(Self::NamS12Preflight)
        } else if destination == Self::DposS06.restored_root() {
            Ok(Self::DposS06)
        } else if destination == Self::DposS06Preflight.restored_root() {
            Ok(Self::DposS06Preflight)
        } else {
            Self::SWAPS_S04_PROFILES
                .into_iter()
                .chain(Self::WALLET_W03_S07_PROFILES)
                .chain([
                    Self::SwapsS05,
                    Self::SwapsS06,
                    Self::SwapsS07,
                    Self::SwapsS08,
                    Self::SwapsS18,
                    Self::SwapsS18R3,
                ])
                .find(|profile| destination.as_os_str() == profile.restored_root().as_os_str())
                .ok_or(WalletError::Network)
        }
    }

    pub(crate) fn is_swaps_s18(self) -> bool {
        matches!(self, Self::SwapsS18 | Self::SwapsS18R3)
    }
    pub(crate) fn is_swaps_s08(self) -> bool {
        self == Self::SwapsS08
    }
    pub(crate) fn is_swaps_s07(self) -> bool {
        self == Self::SwapsS07
    }
    pub(crate) fn is_swaps_s06(self) -> bool {
        self == Self::SwapsS06
    }
    pub(crate) fn is_swaps_s05(self) -> bool {
        self == Self::SwapsS05
    }
    pub(crate) fn is_swaps_local(self) -> bool {
        self.is_swaps_s04()
            || self.is_swaps_s05()
            || self.is_swaps_s06()
            || self.is_swaps_s08()
            || self.is_swaps_s18()
            || self.is_swaps_s07()
    }
    pub(crate) fn is_swaps_s04(self) -> bool {
        matches!(
            self,
            Self::SwapsS04
                | Self::SwapsS04Preflight
                | Self::SwapsS04R2
                | Self::SwapsS04R3
                | Self::SwapsS04R4
                | Self::SwapsS04R5
                | Self::SwapsS04R6
                | Self::SwapsS04R7
                | Self::SwapsS04R8
                | Self::SwapsS04R9
                | Self::SwapsS04R10
                | Self::SwapsS04R11
                | Self::SwapsS04R12
                | Self::SwapsS04R13
                | Self::SwapsS04R14
                | Self::SwapsS04R15
                | Self::SwapsS04R16
                | Self::SwapsS04R17
        )
    }
    pub(crate) fn is_nam_s12(self) -> bool {
        matches!(self, Self::NamS12 | Self::NamS12Preflight)
    }
    pub(crate) fn is_dpos_s06(self) -> bool {
        matches!(
            self,
            Self::DposS06
                | Self::DposS06Preflight
                | Self::WalletW04W05S01b
                | Self::WalletW04W05S09
                | Self::WalletW04W05S10
                | Self::WalletW06W10S05b
                | Self::WalletGuiS11
                | Self::WalletGuiS25
                | Self::WalletW06W10S06R2Primary
                | Self::WalletW06W10S06R2Replacement
                | Self::WalletW06W10S06R3
                | Self::WalletW06W10S06R5Primary
                | Self::WalletW06W10S06R4Primary
                | Self::WalletW06W10S06R5Replacement
                | Self::WalletW06W10S06R4Replacement
                | Self::WalletW06W10S06R5Final
                | Self::WalletW06W10S06R4Final
                | Self::WalletW06W10S09Primary
                | Self::WalletW06W10S09Replacement
                | Self::WalletW06W10S09Final
                | Self::WalletW06W10S09R2Primary
                | Self::WalletW06W10S09R2Replacement
                | Self::WalletW06W10S06
        ) || self.is_wallet_w03_s07()
    }
    pub(crate) fn requires_installed_receiver(self) -> bool {
        matches!(self, Self::WalletGuiS11 | Self::WalletGuiS25)
    }

    pub(crate) fn is_dpos_recovery(self) -> bool {
        matches!(
            self,
            Self::DposB04 | Self::DposB06 | Self::DposS02(_) | Self::SwapsS18 | Self::SwapsS18R3
        ) || self.is_dpos_s06()
    }
    pub(crate) fn is_dpos_s02(self) -> bool {
        matches!(self, Self::DposS02(_))
    }
    pub(crate) fn full_discovery(self) -> bool {
        self.is_nam_s12() || self.is_dpos_recovery() || self.is_swaps_local()
    }
    pub(crate) fn coordinator_role(self) -> &'static str {
        if matches!(
            self,
            Self::DposB04
                | Self::DposB06
                | Self::DposS02(_)
                | Self::WalletW04W05S01b
                | Self::WalletW04W05S09
                | Self::WalletW04W05S10
                | Self::WalletW06W10S05b
                | Self::WalletGuiS11
                | Self::WalletW06W10S06R2Primary
                | Self::WalletW06W10S06R2Replacement
                | Self::WalletW06W10S06R3
                | Self::WalletW06W10S06R5Primary
                | Self::WalletW06W10S06R4Primary
                | Self::WalletW06W10S06R5Replacement
                | Self::WalletW06W10S06R4Replacement
                | Self::WalletW06W10S06R5Final
                | Self::WalletW06W10S06R4Final
                | Self::WalletW06W10S09Primary
                | Self::WalletW06W10S09Replacement
                | Self::WalletW06W10S09Final
                | Self::WalletW06W10S09R2Primary
                | Self::WalletW06W10S09R2Replacement
                | Self::WalletW06W10S06
                | Self::WalletW03S07P
                | Self::WalletW03S07R2P
        ) {
            "p"
        } else if self.full_discovery() {
            "q"
        } else {
            "p"
        }
    }
    fn from_history(profile: &str) -> Option<Self> {
        match profile {
            "swaps-s18-local-v1" => Some(Self::SwapsS18),
            cec_core::pndr_wallet_w06_s09_binding::PRIMARY_PROFILE => {
                Some(Self::WalletW06W10S09Primary)
            }
            cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_PROFILE => {
                Some(Self::WalletW06W10S09Replacement)
            }
            cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_PROFILE => {
                Some(Self::WalletW06W10S09R2Primary)
            }
            cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_PROFILE => {
                Some(Self::WalletW06W10S09R2Replacement)
            }
            cec_core::pndr_wallet_w06_s09_binding::FINAL_PROFILE => {
                Some(Self::WalletW06W10S09Final)
            }
            cec_core::pndr_dpos_b04_binding::PROFILE => Some(Self::DposB04),
            cec_core::pndr_dpos_b06_binding::PROFILE => Some(Self::DposB06),
            "wallet-w04-w05-s01b-local-v1" | "wallet-w04-w05-s02-local-v1" => {
                Some(Self::WalletW04W05S01b)
            }
            cec_core::pndr_wallet_s05b_binding::PROFILE => Some(Self::WalletW06W10S05b),
            cec_core::pndr_wallet_gui_s11_binding::PROFILE => Some(Self::WalletGuiS11),
            cec_core::pndr_wallet_gui_s25_binding::PROFILE => Some(Self::WalletGuiS25),
            cec_core::pndr_wallet_w06_s06_binding::PROFILE => Some(Self::WalletW06W10S06),
            cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_PROFILE => {
                Some(Self::WalletW06W10S06R2Primary)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_PROFILE => {
                Some(Self::WalletW06W10S06R2Replacement)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::R3_PROFILE => Some(Self::WalletW06W10S06R3),
            cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_PROFILE => {
                Some(Self::WalletW06W10S06R5Final)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_PROFILE => {
                Some(Self::WalletW06W10S06R4Final)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_PROFILE => {
                Some(Self::WalletW06W10S06R5Replacement)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_PROFILE => {
                Some(Self::WalletW06W10S06R4Replacement)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_PROFILE => {
                Some(Self::WalletW06W10S06R5Primary)
            }
            cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_PROFILE => {
                Some(Self::WalletW06W10S06R4Primary)
            }
            cec_core::pndr_wallet_s10_binding::PROFILE => Some(Self::WalletW04W05S10),
            cec_core::pndr_wallet_s09_binding::PROFILE => Some(Self::WalletW04W05S09),
            "dpos-p10-local-v1" => Some(Self::ReserveP10),
            "dpos-p11-local-v1" => Some(Self::ShareP11),
            _ => None,
        }
    }
    pub(crate) fn run_root(self) -> &'a Path {
        Path::new(match self {
            Self::WalletW06W10S09Primary => cec_core::pndr_wallet_w06_s09_binding::PRIMARY.root,
            Self::WalletW06W10S09Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT.root
            }
            Self::WalletW06W10S09Final => cec_core::pndr_wallet_w06_s09_binding::FINAL.root,
            Self::WalletW06W10S09R2Primary => {
                cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY.root
            }
            Self::WalletW06W10S09R2Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT.root
            }
            Self::DposB04 => cec_core::pndr_dpos_b04_binding::RUN_ROOT,
            Self::DposB06 => cec_core::pndr_dpos_b06_binding::RUN_ROOT,
            Self::DposS02(destination) => return destination.parent().unwrap().parent().unwrap(),
            Self::WalletW06W10S05b => cec_core::pndr_wallet_s05b_binding::RUN_ROOT,
            Self::WalletGuiS11 => cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT,
            Self::WalletGuiS25 => cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT,
            Self::WalletW06W10S06 => cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT,
            Self::WalletW06W10S06R2Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.root
            }
            Self::WalletW06W10S06R2Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.root
            }
            Self::WalletW06W10S06R3 => cec_core::pndr_wallet_w06_s06_r2_binding::R3.root,
            Self::WalletW06W10S06R5Final => cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.root,
            Self::WalletW06W10S06R4Final => cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.root,
            Self::WalletW06W10S06R5Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.root
            }
            Self::WalletW06W10S06R4Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.root
            }
            Self::WalletW06W10S06R5Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.root
            }
            Self::WalletW06W10S06R4Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.root
            }
            Self::WalletW04W05S10 => cec_core::pndr_wallet_s10_binding::RUN_ROOT,
            Self::WalletW04W05S09 => cec_core::pndr_wallet_s09_binding::RUN_ROOT,
            Self::WalletW04W05S01b => cec_core::pndr_wallet_s01b_binding::RUN_ROOT,
            Self::ReserveP10 => cec_core::pndr_p10_binding::RUN_ROOT,
            Self::ShareP11 => cec_core::pndr_p11_binding::RUN_ROOT,
            Self::NamS12 => cec_core::pndr_nam_s12_binding::RUN_ROOT,
            Self::NamS12Preflight => cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
            Self::WalletW03S07P | Self::WalletW03S07Q => {
                cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS[0]
            }
            Self::WalletW03S07R2P | Self::WalletW03S07R2Q => {
                cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS[1]
            }
            Self::DposS06 => cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            Self::DposS06Preflight => cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
            Self::SwapsS05 => cec_core::pndr_swaps_s05_binding::RUN_ROOT,
            Self::SwapsS08 => cec_core::pndr_swaps_s08_binding::RUN_ROOT,
            Self::SwapsS18 => cec_core::pndr_swaps_s18_binding::RUN_ROOT,
            Self::SwapsS18R3 => cec_core::pndr_swaps_s18_binding::FRESH_R3.root,
            Self::SwapsS07 => cec_core::pndr_swaps_s07_binding::RUN_ROOT,
            Self::SwapsS06 => cec_core::pndr_swaps_s06_binding::RUN_ROOT,
            Self::SwapsS04 => cec_core::pndr_swaps_s04_binding::RUN_ROOT,
            Self::SwapsS04R2 => cec_core::pndr_swaps_s04_binding::RUN_R2_ROOT,
            Self::SwapsS04R3 => cec_core::pndr_swaps_s04_binding::RUN_R3_ROOT,
            Self::SwapsS04R4 => cec_core::pndr_swaps_s04_binding::RUN_R4_ROOT,
            Self::SwapsS04R5 => cec_core::pndr_swaps_s04_binding::RUN_R5_ROOT,
            Self::SwapsS04R6 => cec_core::pndr_swaps_s04_binding::RUN_R6_ROOT,
            Self::SwapsS04R7 => cec_core::pndr_swaps_s04_binding::RUN_R7_ROOT,
            Self::SwapsS04R8 => cec_core::pndr_swaps_s04_binding::RUN_R8_ROOT,
            Self::SwapsS04R9 => cec_core::pndr_swaps_s04_binding::RUN_R9_ROOT,
            Self::SwapsS04R10 => cec_core::pndr_swaps_s04_binding::RUN_R10_ROOT,
            Self::SwapsS04R11 => cec_core::pndr_swaps_s04_binding::RUN_R11_ROOT,
            Self::SwapsS04R12 => cec_core::pndr_swaps_s04_binding::RUN_R12_ROOT,
            Self::SwapsS04R13 => cec_core::pndr_swaps_s04_binding::RUN_R13_ROOT,
            Self::SwapsS04R14 => cec_core::pndr_swaps_s04_binding::RUN_R14_ROOT,
            Self::SwapsS04R15 => cec_core::pndr_swaps_s04_binding::RUN_R15_ROOT,
            Self::SwapsS04R16 => cec_core::pndr_swaps_s04_binding::RUN_R16_ROOT,
            Self::SwapsS04R17 => cec_core::pndr_swaps_s04_binding::RUN_R17_ROOT,
            Self::SwapsS04Preflight => cec_core::pndr_swaps_s04_binding::PREFLIGHT_ROOT,
        })
    }
    pub(crate) fn restored_root(self) -> &'a Path {
        Path::new(match self {
            Self::WalletW06W10S09Primary => cec_core::pndr_wallet_w06_s09_binding::PRIMARY.restored,
            Self::WalletW06W10S09Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT.restored
            }
            Self::WalletW06W10S09Final => cec_core::pndr_wallet_w06_s09_binding::FINAL.restored,
            Self::WalletW06W10S09R2Primary => {
                cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY.restored
            }
            Self::WalletW06W10S09R2Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT.restored
            }
            Self::DposB04 => cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT,
            Self::DposB06 => cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT,
            Self::DposS02(destination) => return destination,
            Self::WalletW03S07P => {
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s07/r1/restored/p"
            }
            Self::WalletW03S07Q => {
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s07/r1/restored/q"
            }
            Self::WalletW03S07R2P => {
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s07/r2/restored/p"
            }
            Self::WalletW03S07R2Q => {
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s07/r2/restored/q"
            }
            Self::WalletW06W10S05b => cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
            Self::WalletGuiS11 => cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT,
            Self::WalletGuiS25 => cec_core::pndr_wallet_gui_s25_binding::RESTORED_OWNER_ROOT,
            Self::WalletW06W10S06 => cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
            Self::WalletW06W10S06R2Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.restored
            }
            Self::WalletW06W10S06R2Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.restored
            }
            Self::WalletW06W10S06R3 => cec_core::pndr_wallet_w06_s06_r2_binding::R3.restored,
            Self::WalletW06W10S06R5Final => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.restored
            }
            Self::WalletW06W10S06R4Final => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.restored
            }
            Self::WalletW06W10S06R5Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.restored
            }
            Self::WalletW06W10S06R4Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.restored
            }
            Self::WalletW06W10S06R5Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.restored
            }
            Self::WalletW06W10S06R4Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.restored
            }
            Self::WalletW04W05S10 => cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT,
            Self::WalletW04W05S09 => cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT,
            Self::WalletW04W05S01b => cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT,
            Self::ReserveP10 => cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT,
            Self::ShareP11 => cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT,
            Self::NamS12 => cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT,
            Self::NamS12Preflight => cec_core::pndr_nam_s12_binding::PREFLIGHT_RESTORED_OWNER_ROOT,
            Self::SwapsS05 => cec_core::pndr_swaps_s05_binding::RESTORED_OWNER_ROOT,
            Self::SwapsS08 => cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT,
            Self::SwapsS18 => cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT,
            Self::SwapsS18R3 => cec_core::pndr_swaps_s18_binding::FRESH_R3.restored,
            Self::SwapsS07 => cec_core::pndr_swaps_s07_binding::RESTORED_OWNER_ROOT,
            Self::SwapsS06 => cec_core::pndr_swaps_s06_binding::RESTORED_OWNER_ROOT,
            Self::SwapsS04 => cec_core::pndr_swaps_s04_binding::RESTORED_OWNER_ROOT,
            Self::SwapsS04R2 => cec_core::pndr_swaps_s04_binding::RUN_R2_RESTORED_OWNER_ROOT,
            Self::SwapsS04R3 => cec_core::pndr_swaps_s04_binding::RUN_R3_RESTORED_OWNER_ROOT,
            Self::SwapsS04R4 => cec_core::pndr_swaps_s04_binding::RUN_R4_RESTORED_OWNER_ROOT,
            Self::SwapsS04R5 => cec_core::pndr_swaps_s04_binding::RUN_R5_RESTORED_OWNER_ROOT,
            Self::SwapsS04R6 => cec_core::pndr_swaps_s04_binding::RUN_R6_RESTORED_OWNER_ROOT,
            Self::SwapsS04R7 => cec_core::pndr_swaps_s04_binding::RUN_R7_RESTORED_OWNER_ROOT,
            Self::SwapsS04R8 => cec_core::pndr_swaps_s04_binding::RUN_R8_RESTORED_OWNER_ROOT,
            Self::SwapsS04R9 => cec_core::pndr_swaps_s04_binding::RUN_R9_RESTORED_OWNER_ROOT,
            Self::SwapsS04R10 => cec_core::pndr_swaps_s04_binding::RUN_R10_RESTORED_OWNER_ROOT,
            Self::SwapsS04R11 => cec_core::pndr_swaps_s04_binding::RUN_R11_RESTORED_OWNER_ROOT,
            Self::SwapsS04R12 => cec_core::pndr_swaps_s04_binding::RUN_R12_RESTORED_OWNER_ROOT,
            Self::SwapsS04R13 => cec_core::pndr_swaps_s04_binding::RUN_R13_RESTORED_OWNER_ROOT,
            Self::SwapsS04R14 => cec_core::pndr_swaps_s04_binding::RUN_R14_RESTORED_OWNER_ROOT,
            Self::SwapsS04R15 => cec_core::pndr_swaps_s04_binding::RUN_R15_RESTORED_OWNER_ROOT,
            Self::SwapsS04R16 => cec_core::pndr_swaps_s04_binding::RUN_R16_RESTORED_OWNER_ROOT,
            Self::SwapsS04R17 => cec_core::pndr_swaps_s04_binding::RUN_R17_RESTORED_OWNER_ROOT,
            Self::SwapsS04Preflight => {
                cec_core::pndr_swaps_s04_binding::PREFLIGHT_RESTORED_OWNER_ROOT
            }
            Self::DposS06 => cec_core::pndr_dpos_s06_binding::RESTORED_OWNER_ROOT,
            Self::DposS06Preflight => {
                cec_core::pndr_dpos_s06_binding::PREFLIGHT_RESTORED_OWNER_ROOT
            }
        })
    }
    pub(crate) fn binding(
        self,
        value: &serde_json::Value,
    ) -> Result<cec_core::pndr_p6_binding::Binding> {
        let binding = match self {
            Self::WalletW06W10S09Primary
            | Self::WalletW06W10S09Replacement
            | Self::WalletW06W10S09Final
            | Self::WalletW06W10S09R2Primary
            | Self::WalletW06W10S09R2Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::verify(value)
            }
            Self::DposB04 => cec_core::pndr_dpos_b04_binding::verify(value),
            Self::DposB06 => cec_core::pndr_dpos_b06_binding::verify(value),
            Self::DposS02(_) => {
                cec_core::pndr_dpos_s02_binding::verify_for_run(value, self.run_root())
            }
            Self::SwapsS05 => cec_core::pndr_swaps_s05_binding::verify(value),
            Self::SwapsS08 => cec_core::pndr_swaps_s08_binding::verify(value),
            Self::SwapsS18 | Self::SwapsS18R3 => cec_core::pndr_swaps_s18_binding::verify(value),
            Self::SwapsS07 => cec_core::pndr_swaps_s07_binding::verify(value),
            Self::SwapsS06 => cec_core::pndr_swaps_s06_binding::verify(value),
            Self::SwapsS04
            | Self::SwapsS04Preflight
            | Self::SwapsS04R2
            | Self::SwapsS04R3
            | Self::SwapsS04R4
            | Self::SwapsS04R5
            | Self::SwapsS04R6
            | Self::SwapsS04R7
            | Self::SwapsS04R8
            | Self::SwapsS04R9
            | Self::SwapsS04R10
            | Self::SwapsS04R11
            | Self::SwapsS04R12
            | Self::SwapsS04R13
            | Self::SwapsS04R14
            | Self::SwapsS04R15
            | Self::SwapsS04R16
            | Self::SwapsS04R17 => cec_core::pndr_swaps_s04_binding::verify(value),
            // These two separately authenticated purposes deliberately share
            // the exact isolated layout. Unknown purposes still fail the strict
            // S01B decoder; no input is converted or treated as legacy DATA.
            Self::WalletW04W05S01b
                if value["schema_version"] == cec_core::pndr_wallet_s02_binding::SCHEMA =>
            {
                cec_core::pndr_wallet_s02_binding::verify(value)
            }
            Self::WalletW06W10S05b => cec_core::pndr_wallet_s05b_binding::verify(value),
            Self::WalletGuiS11 => cec_core::pndr_wallet_gui_s11_binding::verify(value),
            Self::WalletGuiS25 => cec_core::pndr_wallet_gui_s25_binding::verify(value),
            Self::WalletW06W10S06 => cec_core::pndr_wallet_w06_s06_binding::verify(value),
            Self::WalletW06W10S06R2Primary
            | Self::WalletW06W10S06R2Replacement
            | Self::WalletW06W10S06R3
            | Self::WalletW06W10S06R5Primary
            | Self::WalletW06W10S06R4Primary
            | Self::WalletW06W10S06R5Replacement
            | Self::WalletW06W10S06R4Replacement
            | Self::WalletW06W10S06R5Final
            | Self::WalletW06W10S06R4Final => {
                cec_core::pndr_wallet_w06_s06_r2_binding::verify(value)
            }
            Self::WalletW04W05S10 => cec_core::pndr_wallet_s10_binding::verify(value),
            Self::WalletW04W05S09 => cec_core::pndr_wallet_s09_binding::verify(value),
            Self::WalletW04W05S01b => cec_core::pndr_wallet_s01b_binding::verify(value),
            Self::ReserveP10 => cec_core::pndr_p10_binding::verify(value),
            Self::ShareP11 => cec_core::pndr_p11_binding::verify(value),
            Self::NamS12 | Self::NamS12Preflight => cec_core::pndr_nam_s12_binding::verify(value),
            Self::DposS06
            | Self::DposS06Preflight
            | Self::WalletW03S07P
            | Self::WalletW03S07Q
            | Self::WalletW03S07R2P
            | Self::WalletW03S07R2Q => cec_core::pndr_dpos_s06_binding::verify(value),
        }
        .map_err(|_| WalletError::Network)?;
        if binding
            .owners
            .first()
            .and_then(|owner| owner.endpoint_root.parent())
            != Some(self.run_root())
        {
            return Err(WalletError::Network);
        }
        if self.is_wallet_w03_s07()
            && value["restored_owner_roots"][self.selected_owner()].as_str()
                != self.restored_root().to_str()
        {
            return Err(WalletError::Network);
        }
        Ok(binding)
    }
    fn stale_schema(self) -> &'static str {
        match self {
            Self::WalletW06W10S09Primary => {
                cec_core::pndr_wallet_w06_s09_binding::PRIMARY.stale_schema
            }
            Self::WalletW06W10S09Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT.stale_schema
            }
            Self::WalletW06W10S09Final => cec_core::pndr_wallet_w06_s09_binding::FINAL.stale_schema,
            Self::WalletW06W10S09R2Primary => {
                cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY.stale_schema
            }
            Self::WalletW06W10S09R2Replacement => {
                cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT.stale_schema
            }
            Self::DposB04 => "cec-pndr-dpos-b04-stale-writer-request-v1",
            Self::DposB06 => "cec-pndr-dpos-b06-f1-stale-writer-request-v1",
            Self::DposS02(_) => "cec-pndr-dpos-s02-stale-writer-request-v1",
            Self::SwapsS05 => SWAPS_S05_STALE_WRITER_SCHEMA,
            Self::SwapsS08 => SWAPS_S08_STALE_WRITER_SCHEMA,
            Self::SwapsS18 | Self::SwapsS18R3 => "cec-pndr-swaps-s18-stale-writer-request-v1",
            Self::SwapsS07 => SWAPS_S07_STALE_WRITER_SCHEMA,
            Self::SwapsS06 => SWAPS_S06_STALE_WRITER_SCHEMA,
            Self::SwapsS04
            | Self::SwapsS04Preflight
            | Self::SwapsS04R2
            | Self::SwapsS04R3
            | Self::SwapsS04R4
            | Self::SwapsS04R5
            | Self::SwapsS04R6
            | Self::SwapsS04R7
            | Self::SwapsS04R8
            | Self::SwapsS04R9
            | Self::SwapsS04R10
            | Self::SwapsS04R11
            | Self::SwapsS04R12
            | Self::SwapsS04R13
            | Self::SwapsS04R14
            | Self::SwapsS04R15
            | Self::SwapsS04R16
            | Self::SwapsS04R17 => SWAPS_S04_STALE_WRITER_SCHEMA,
            Self::WalletW06W10S05b => "cec-pndr-wallet-s05b-stale-writer-request-v1",
            Self::WalletGuiS11 => "cec-pndr-wallet-gui-s11-stale-writer-request-v1",
            Self::WalletGuiS25 => "cec-pndr-wallet-gui-s25-stale-writer-request-v1",
            Self::WalletW06W10S06 => "cec-pndr-wallet-w06-s06-stale-writer-request-v1",
            Self::WalletW06W10S06R2Primary => {
                "cec-pndr-wallet-w06-s06-r2-primary-stale-writer-request-v1"
            }
            Self::WalletW06W10S06R2Replacement => {
                "cec-pndr-wallet-w06-s06-r2-replacement-stale-writer-request-v1"
            }
            Self::WalletW06W10S06R3 => "cec-pndr-wallet-w06-s06-r3-stale-writer-request-v1",
            Self::WalletW06W10S06R5Final => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.stale_schema
            }
            Self::WalletW06W10S06R4Final => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.stale_schema
            }
            Self::WalletW06W10S06R5Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.stale_schema
            }
            Self::WalletW06W10S06R4Replacement => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.stale_schema
            }
            Self::WalletW06W10S06R5Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.stale_schema
            }
            Self::WalletW06W10S06R4Primary => {
                cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.stale_schema
            }
            Self::WalletW04W05S10 => "cec-pndr-wallet-s10-stale-writer-request-v1",
            Self::WalletW04W05S09 => "cec-pndr-wallet-s09-stale-writer-request-v1",
            Self::WalletW04W05S01b => "cec-pndr-wallet-s01b-stale-writer-request-v1",
            Self::ReserveP10 => P10_STALE_WRITER_SCHEMA,
            Self::ShareP11 => "cec-pndr-p11-stale-writer-request-v1",
            Self::NamS12 | Self::NamS12Preflight => NAM_STALE_WRITER_SCHEMA,
            Self::DposS06
            | Self::DposS06Preflight
            | Self::WalletW03S07P
            | Self::WalletW03S07Q
            | Self::WalletW03S07R2P
            | Self::WalletW03S07R2Q => DPOS_S06_STALE_WRITER_SCHEMA,
        }
    }
    pub(crate) fn history(self, raw: &[u8], original: &[u8; 160]) -> Result<P10HistorySourceV1> {
        match self {
            Self::DposB04
            | Self::DposB06
            | Self::DposS02(_)
            | Self::WalletW04W05S01b
            | Self::WalletW04W05S09
            | Self::WalletW04W05S10
            | Self::WalletW06W10S05b
            | Self::WalletGuiS11
            | Self::WalletGuiS25
            | Self::WalletW06W10S06R2Primary
            | Self::WalletW06W10S06R2Replacement
            | Self::WalletW06W10S06R3
            | Self::WalletW06W10S06R5Primary
            | Self::WalletW06W10S06R4Primary
            | Self::WalletW06W10S06R5Replacement
            | Self::WalletW06W10S06R4Replacement
            | Self::WalletW06W10S06R5Final
            | Self::WalletW06W10S06R4Final
            | Self::WalletW06W10S09Primary
            | Self::WalletW06W10S09Replacement
            | Self::WalletW06W10S09Final
            | Self::WalletW06W10S09R2Primary
            | Self::WalletW06W10S09R2Replacement
            | Self::WalletW06W10S06 => {
                let value = decode_protected_wallet_history(raw, original)?;
                // The source's authenticated route must also belong to this
                // selected destination, including retained attempts.
                self.binding(&value.binding)?;
                Ok(P10HistorySourceV1 {
                    schema: value.schema,
                    history: value.history,
                    history_helper_path: value.history_helper_path,
                    history_helper_sha256_hex: value.history_helper_sha256_hex,
                })
            }
            Self::ReserveP10 => P10HistorySourceV1::decode(raw, original),
            Self::NamS12
            | Self::NamS12Preflight
            | Self::DposS06
            | Self::DposS06Preflight
            | Self::WalletW03S07P
            | Self::WalletW03S07Q
            | Self::WalletW03S07R2P
            | Self::WalletW03S07R2Q
            | Self::SwapsS05
            | Self::SwapsS08
            | Self::SwapsS18
            | Self::SwapsS18R3
            | Self::SwapsS07
            | Self::SwapsS06
            | Self::SwapsS04
            | Self::SwapsS04Preflight
            | Self::SwapsS04R2
            | Self::SwapsS04R3
            | Self::SwapsS04R4
            | Self::SwapsS04R5
            | Self::SwapsS04R6
            | Self::SwapsS04R7
            | Self::SwapsS04R8
            | Self::SwapsS04R9
            | Self::SwapsS04R10
            | Self::SwapsS04R11
            | Self::SwapsS04R12
            | Self::SwapsS04R13
            | Self::SwapsS04R14
            | Self::SwapsS04R15
            | Self::SwapsS04R16
            | Self::SwapsS04R17 => {
                let value = if self.is_swaps_s18() {
                    SwapsS18HistorySourceV1::decode(raw, original)?.into()
                } else if self.is_swaps_s08() {
                    SwapsS08HistorySourceV1::decode(raw, original)?.into()
                } else if self.is_swaps_s07() {
                    SwapsS07HistorySourceV1::decode(raw, original)?.into()
                } else if self.is_swaps_s06() {
                    SwapsS06HistorySourceV1::decode(raw, original)?.into()
                } else if self.is_swaps_s05() {
                    SwapsS05HistorySourceV1::decode(raw, original)?.into()
                } else if self.is_swaps_s04() {
                    SwapsS04HistorySourceV1::decode(raw, original)?.into()
                } else if self.is_dpos_s06() {
                    DposS06HistorySourceV3::decode(raw, original)?.into()
                } else {
                    NamS12HistorySourceV1::decode(raw, original)?
                };
                let permit =
                    cec_core::cj::parse(&value.history.authorization()?, MAX_HISTORY_SOURCE_BYTES)
                        .map_err(|_| WalletError::Artifact)?;
                let binding = self.binding(&permit["pndr_binding"])?;
                if binding
                    .owners
                    .first()
                    .and_then(|o| o.endpoint_root.parent())
                    != Some(self.run_root())
                {
                    return Err(WalletError::Network);
                }
                Ok(P10HistorySourceV1 {
                    schema: value.schema,
                    history: value.history,
                    history_helper_path: value.history_helper_path,
                    history_helper_sha256_hex: value.history_helper_sha256_hex,
                })
            }
            Self::ShareP11 => {
                let value = P11HistorySourceV1::decode(raw, original)?;
                Ok(P10HistorySourceV1 {
                    schema: value.schema,
                    history: value.history,
                    history_helper_path: value.history_helper_path,
                    history_helper_sha256_hex: value.history_helper_sha256_hex,
                })
            }
        }
    }
}

/// P10's observed imported phase is routing DATA only. The exact kit, provider
/// publication and archive are independently authenticated again before reopen.
pub(crate) fn p10_imported_guarded_resume(destination: &Path) -> Result<bool> {
    if destination.as_os_str()
        != Path::new(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT).as_os_str()
    {
        return Err(WalletError::Network);
    }
    p10_imported_guarded_shape(destination)
}
pub(crate) fn p11_imported_guarded_resume(destination: &Path) -> Result<bool> {
    if RecoveryProfile::from_destination(destination)? != RecoveryProfile::ShareP11 {
        return Err(WalletError::Network);
    }
    p10_imported_guarded_shape(destination)
}
pub(crate) fn recovery_imported_guarded_resume(destination: &Path) -> Result<bool> {
    RecoveryProfile::from_destination(destination)?;
    p10_imported_guarded_shape(destination)
}
fn p10_imported_guarded_shape(destination: &Path) -> Result<bool> {
    imported_guarded_shape(destination, &[])
}

/// Exact S06 imported DATA only. Optional files are interrupted outputs, never
/// evidence that takeover happened or permission to construct another epoch.
pub(crate) fn s06_imported_fence_resume(destination: &Path) -> Result<bool> {
    if !RecoveryProfile::from_destination(destination)?.is_dpos_recovery() {
        return Err(WalletError::Network);
    }
    s06_imported_fence_shape(destination)
}
fn s06_imported_fence_shape(destination: &Path) -> Result<bool> {
    let mut optional = vec![
        ("same-pair-fence".to_owned(), false),
        ("writer-verifier".to_owned(), true),
        ("owner".to_owned(), true),
    ];
    for n in 1..=64 {
        optional.push((format!("public-pages-resume-{n:02}"), true));
        optional.push((format!("public-pages-resume-{n:02}.original-sources"), true));
    }
    let optional = optional
        .iter()
        .map(|(name, directory)| (name.as_str(), *directory))
        .collect::<Vec<_>>();
    imported_guarded_shape(destination, &optional)
}

/// Bounded public DATA workspaces, never a restored head or an authority hint.
/// Failed caches are preserved; replay requires a new absent path. Once a writer
/// context exists, the ordinary opener checks the latest selected cache against
/// the authenticated private head and refuses rather than trying an older one.
fn s06_replay_pages(destination: &Path, writer: bool) -> Result<PathBuf> {
    let mut latest = None;
    for n in 1..=64 {
        let pages = destination.join(format!("public-pages-resume-{n:02}"));
        let sources = destination.join(format!("public-pages-resume-{n:02}.original-sources"));
        let exists = match fs::symlink_metadata(&pages) {
            Ok(_) => {
                crate::pndr_owner_setup::private_directory(&pages)?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(WalletError::Permissions),
        };
        let source_exists = match fs::symlink_metadata(&sources) {
            Ok(_) => {
                crate::pndr_owner_setup::private_directory(&sources)?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(WalletError::Permissions),
        };
        if writer {
            if exists {
                latest = Some(pages);
            }
        } else if !exists && !source_exists {
            return Ok(pages);
        }
    }
    if writer {
        Ok(latest.unwrap_or_else(|| destination.join("public-pages")))
    } else {
        Err(WalletError::Limit)
    }
}

fn imported_guarded_shape(destination: &Path, optional: &[(&str, bool)]) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|e| e.file_name()).map_err(|_| WalletError::Io))
        .collect::<Result<BTreeSet<_>>>()?;
    let required = BTreeSet::from(
        [
            "original-inputs",
            "engine-genesis.json",
            "archive-work",
            "observer-verifier",
            "history-cache",
            "public-pages",
            "public-pages.original-sources",
            "restored",
        ]
        .map(std::ffi::OsString::from),
    );
    let allowed = required
        .iter()
        .cloned()
        .chain(optional.iter().map(|(name, _)| (*name).into()))
        .collect::<BTreeSet<std::ffi::OsString>>();
    if !required.is_subset(&names) || !names.is_subset(&allowed) {
        return Ok(false);
    }
    for (name, is_directory) in optional {
        if names.contains(&std::ffi::OsString::from(*name)) {
            if *is_directory {
                crate::pndr_owner_setup::private_directory(&destination.join(name))?;
            } else {
                resume_private_file(&destination.join(name))?;
            }
        }
    }
    for name in [
        "original-inputs",
        "archive-work",
        "observer-verifier",
        "history-cache",
        "public-pages",
        "public-pages.original-sources",
        "restored",
        "restored/data",
        "restored/data/objects",
        "restored/keyring",
    ] {
        crate::pndr_owner_setup::private_directory(&destination.join(name))?;
    }
    for name in [
        "engine-genesis.json",
        "restored/keyring/current-head",
        "restored/keyring/identity.txt",
        "restored/keyring/pndr-publication-v1",
        "restored/keyring/pndr-restore-incomplete",
        "restored/keyring/writer.lock",
    ] {
        resume_private_file(&destination.join(name))?;
    }
    if read(
        &destination.join("restored/keyring/pndr-restore-incomplete"),
        29,
    )?
    .as_slice()
        != b"CEC-OWNER-RESTORE-INCOMPLETE\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    // No random archive-worker filename is authority. The maintained resume
    // decoder freshly decrypts the original provider archive and compares its
    // complete selected DATA with this exact retained quarantine.
    Ok(true)
}

pub(crate) fn nam_imported_guarded_resume(destination: &Path) -> Result<bool> {
    if destination.as_os_str()
        != Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT).as_os_str()
    {
        return Err(WalletError::Network);
    }
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|e| e.map(|e| e.file_name()).map_err(|_| WalletError::Io))
        .collect::<Result<BTreeSet<_>>>()?;
    let expected = [
        "original-inputs",
        "engine-genesis.json",
        "archive-work",
        "history-cache",
        "public-pages",
        "restored",
    ]
    .map(std::ffi::OsString::from)
    .into_iter()
    .collect::<BTreeSet<_>>();
    let mut with_sources = expected.clone();
    with_sources.insert("public-pages.original-sources".into());
    if names != expected && names != with_sources {
        return Ok(false);
    }
    for name in [
        "original-inputs",
        "archive-work",
        "history-cache",
        "public-pages",
        "restored",
        "restored/data",
        "restored/data/objects",
        "restored/keyring",
    ] {
        crate::pndr_owner_setup::private_directory(&destination.join(name))?;
    }
    for name in [
        "engine-genesis.json",
        "restored/keyring/current-head",
        "restored/keyring/identity.txt",
        "restored/keyring/pndr-publication-v1",
        "restored/keyring/pndr-restore-incomplete",
        "restored/keyring/writer.lock",
    ] {
        resume_private_file(&destination.join(name))?;
    }
    if read(
        &destination.join("restored/keyring/pndr-restore-incomplete"),
        29,
    )?
    .as_slice()
        != b"CEC-OWNER-RESTORE-INCOMPLETE\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(true)
}

fn imported_guarded_current(before: &Statement, current: &Statement) -> Result<()> {
    if before.capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
        || before.kind != cec_core::pndr_publication::PUBLISH
        || current != before
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}

fn imported_guarded_replay_pages(destination: &Path) -> Result<PathBuf> {
    let pages = destination.join("public-pages-resume-01");
    safe(&pages)?;
    match fs::symlink_metadata(&pages) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(pages),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

fn original_receive_enrollment(
    original: &[u8; 160],
    imported: &[u8],
    own_receive: &[u8],
    outgoing: &[u8],
) -> Result<Pair> {
    original_receive_enrollment_for_capacity(
        original,
        imported,
        own_receive,
        outgoing,
        cec_core::pndr_publication::Capacity::DposI5LocalV1,
    )
}
fn original_receive_enrollment_for_capacity(
    original: &[u8; 160],
    imported: &[u8],
    own_receive: &[u8],
    outgoing: &[u8],
    capacity: cec_core::pndr_publication::Capacity,
) -> Result<Pair> {
    if imported != own_receive {
        return Err(WalletError::Network);
    }
    let (pair, _, sender) = guarded(protection::enrollment_context(imported))?;
    let (base_pair, _, base_sender) = guarded(protection::enrollment_context(outgoing))?;
    if pair.capacity != capacity
        || pair.original != *original
        || pair != base_pair
        || sender != base_sender
    {
        return Err(WalletError::Network);
    }
    Ok(pair)
}
fn restore_stage<T>(stage: &'static str, outcome: Result<T>) -> Result<T> {
    outcome.inspect_err(|error| {
        // WalletError contains closed public classes, never private paths or
        // factor, note, history or provider response bytes.
        eprintln!("PNDR_OWNER_RESTORE stage={stage} class={error}");
    })
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(WalletError::Limit)?;
        let b = self.raw.get(self.at..end).ok_or(WalletError::Artifact)?;
        self.at = end;
        Ok(b)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ) as usize;
        if n > max {
            return Err(WalletError::Limit);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(WalletError::Artifact)
        }
    }
}
pub(crate) fn committed(raw: &[u8], pair: &Pair) -> Result<Committed> {
    let p = guarded(cec_abci::pndr_transport::publication(raw, pair.capacity))?;
    let s = guarded(Statement::parse_for_capacity(&p.statement, pair.capacity))?;
    guarded(Committed::verify(
        pair,
        s,
        [
            &p.records[0],
            &p.records[1],
            &p.records[2],
            &p.records[3],
            &p.records[4],
        ],
    ))
}
fn floors(c: &Committed) -> Result<[Floor; 2]> {
    let mut out = [Floor::default(); 2];
    for record in c.records() {
        let f = record.fields();
        let i = usize::from(f.domain);
        if i >= 2 {
            return Err(WalletError::Artifact);
        }
        if f.revision > out[i].revision {
            out[i] = Floor {
                revision: f.revision,
                cut: record.identity(),
            };
        }
    }
    if out.iter().any(|f| f.revision == 0 || f.cut == [0; 32]) {
        return Err(WalletError::Artifact);
    }
    Ok(out)
}
pub(crate) fn epoch(c: &Committed) -> Result<(u64, [u8; 32])> {
    let s = c.statement();
    if s.kind == FENCE {
        Ok((
            s.generation.checked_add(1).ok_or(WalletError::Limit)?,
            s.next_session,
        ))
    } else {
        Ok((s.generation, s.session))
    }
}
type Objects = Vec<([u8; 140], Vec<u8>)>;
struct Discovery {
    current: Committed,
    // Exact transport bytes, authenticated by current and both record chains.
    current_raw: Option<Vec<u8>>,
    history: Vec<Committed>,
    providers: [Objects; 2],
}
fn verify_device_fence(
    pair: &Pair,
    decision: &DeviceRestoreDecision<'_>,
    discovered: &Discovery,
    attached: bool,
) -> Result<Committed> {
    let fence = committed(decision.certificate, pair)?;
    if !discovered
        .history
        .iter()
        .any(|item| same_committed(item, &fence))
        || (!attached && discovered.current_raw.as_deref() != Some(decision.certificate))
    {
        return Err(WalletError::JournalRollback);
    }
    // A prior FENCE may itself be the predecessor when the account changed
    // writers again without publishing. Both provider edges remain exact.
    let mut predecessors = discovered.history.iter().filter(|candidate| {
        [(4, 0), (3, 1)].iter().all(|(terminal, initial)| {
            let previous = &candidate.records()[*terminal];
            let next = fence.records()[*initial].fields();
            next.previous == previous.identity()
                && previous.fields().revision.checked_add(1) == Some(next.revision)
        })
    });
    let predecessor = predecessors.next().ok_or(WalletError::JournalRollback)?;
    if predecessors.any(|candidate| !same_committed(candidate, predecessor)) {
        return Err(WalletError::JournalRollback);
    }
    guarded(decision.request.check_transition(predecessor, &fence))?;
    let (generation, session) = epoch(&fence)?;
    check_nam_fenced_resume(
        pair,
        &discovered.current,
        &fence,
        &discovered.history,
        generation,
        session,
    )?;
    Ok(fence)
}

fn require_unfenced_archive_discovery(discovery: &Discovery) -> Result<()> {
    // Only called after complete signed two-provider discovery. A local empty
    // workspace cannot establish whether an earlier takeover happened.
    if discovery.current.statement().kind != PUBLISH
        || discovery
            .history
            .iter()
            .any(|c| c.statement().kind == FENCE)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn discover(endpoint: &Path, pair: &Pair) -> Result<Discovery> {
    discover_with_receiver_evidence(endpoint, pair, None)
}
fn discover_with_receiver_evidence(
    endpoint: &Path,
    pair: &Pair,
    receiver_evidence: Option<&crate::receiver_endpoint::Evidence>,
) -> Result<Discovery> {
    restore_stage(
        "DISCOVER_CURRENT_ARCHIVE",
        (|| {
            let raw = Zeroizing::new(guarded(
                protection::coordinator_request_with_receiver_evidence(
                    endpoint,
                    32,
                    &[],
                    pair.capacity,
                    receiver_evidence,
                ),
            )?);
            decode_discovery(&raw, pair)
        })(),
    )
}
fn decode_discovery(raw: &[u8], pair: &Pair) -> Result<Discovery> {
    let mut r = Reader { raw, at: 0 };
    if r.take(10)? != b"PNDRS19RD\x03" || r.take(32)? != pair.capacity.identity() {
        return Err(WalletError::Artifact);
    }
    let current_raw = r.blob(pair.capacity.max_body())?.to_vec();
    let current = committed(&current_raw, pair)?;
    let n = {
        usize::from(u16::from_be_bytes(
            r.take(2)?.try_into().map_err(|_| WalletError::Artifact)?,
        ))
    };
    if n == 0 || n > pair.capacity.max_transactions() {
        return Err(WalletError::Limit);
    }
    let mut history = Vec::new();
    for _ in 0..n {
        history.push(committed(r.blob(pair.capacity.max_body())?, pair)?);
    }
    let mut providers: [Objects; 2] = [Vec::new(), Vec::new()];
    for objects in &mut providers {
        let n = {
            usize::from(u16::from_be_bytes(
                r.take(2)?.try_into().map_err(|_| WalletError::Artifact)?,
            ))
        };
        if n == 0 || n > pair.capacity.max_members() {
            return Err(WalletError::Limit);
        }
        for _ in 0..n {
            objects.push((
                r.take(140)?.try_into().map_err(|_| WalletError::Artifact)?,
                r.blob(pair.capacity.max_object())?.to_vec(),
            ));
        }
    }
    r.end()?;
    // Verify the complete signed record chain from the original pair. Neither a
    // lone historical certificate nor a missing suffix supplies currentness.
    let mut chains: [BTreeMap<u64, ([u8; 32], [u8; 32])>; 2] = [BTreeMap::new(), BTreeMap::new()];
    for c in history.iter().chain(std::iter::once(&current)) {
        for record in c.records() {
            let f = record.fields();
            let i = usize::from(f.domain);
            if i >= 2 {
                return Err(WalletError::Artifact);
            }
            let value = (f.previous, record.identity());
            if chains[i]
                .insert(f.revision, value)
                .is_some_and(|old| old != value)
            {
                return Err(WalletError::JournalRollback);
            }
        }
    }
    let selected = floors(&current)?;
    for i in 0..2 {
        let mut cut = guarded(pair.identity())?;
        let mut revision = 0u64;
        for (next, (previous, id)) in &chains[i] {
            if *next != revision.checked_add(1).ok_or(WalletError::Limit)? || *previous != cut {
                return Err(WalletError::JournalRollback);
            }
            revision = *next;
            cut = *id;
        }
        if revision != selected[i].revision || cut != selected[i].cut {
            return Err(WalletError::JournalRollback);
        }
    }
    Ok(Discovery {
        current,
        current_raw: Some(current_raw),
        history,
        providers,
    })
}
fn authority(
    request: &OwnerRestoreRequest,
    pair: Pair,
    c: &Committed,
    root: &Path,
    anchor: Option<cec_core::pndr_arrangement::NativeAnchor>,
    engine_path: &Path,
    engine_hash: [u8; 32],
    genesis: &ApplicationGenesis,
    receiver_evidence: Option<&crate::receiver_endpoint::Evidence>,
) -> Result<Arc<Authority>> {
    publication_authority_with_dependencies_inner(
        &request.coordinator,
        request.archive_codec.into(),
        &worker(&request.archive_verifier),
        pair,
        c,
        root,
        anchor,
        &[
            (&request.history_helper.path, request.history_helper.sha256),
            (&request.engine_genesis, engine_hash),
            (engine_path, engine_hash),
        ],
        Some(genesis),
        receiver_evidence,
    )
}
pub(crate) fn publication_authority(
    endpoint: &Path,
    codec: cec_abci::pndr_transport::ArchiveCodec,
    verifier: &WorkerPin,
    pair: Pair,
    c: &Committed,
    root: &Path,
    anchor: Option<cec_core::pndr_arrangement::NativeAnchor>,
) -> Result<Arc<Authority>> {
    publication_authority_with_dependencies(endpoint, codec, verifier, pair, c, root, anchor, &[])
}
pub(crate) fn publication_authority_with_dependencies(
    endpoint: &Path,
    codec: cec_abci::pndr_transport::ArchiveCodec,
    verifier: &WorkerPin,
    pair: Pair,
    c: &Committed,
    root: &Path,
    anchor: Option<cec_core::pndr_arrangement::NativeAnchor>,
    dependencies: &[(&Path, [u8; 32])],
) -> Result<Arc<Authority>> {
    publication_authority_with_dependencies_inner(
        endpoint,
        codec,
        verifier,
        pair,
        c,
        root,
        anchor,
        dependencies,
        None,
        None,
    )
}
fn publication_authority_with_dependencies_inner(
    endpoint: &Path,
    codec: cec_abci::pndr_transport::ArchiveCodec,
    verifier: &WorkerPin,
    pair: Pair,
    c: &Committed,
    root: &Path,
    anchor: Option<cec_core::pndr_arrangement::NativeAnchor>,
    dependencies: &[(&Path, [u8; 32])],
    genesis: Option<&ApplicationGenesis>,
    receiver_evidence: Option<&crate::receiver_endpoint::Evidence>,
) -> Result<Arc<Authority>> {
    restore_stage("PUBLICATION_VERIFIER_CREATE", directory(root))?;
    let mut verifier = restore_stage(
        "PUBLICATION_VERIFIER_PIN",
        guarded(cec_abci::pndr_archive::Verifier::pin(
            &verifier.path,
            verifier.sha256,
            root,
            60,
        )),
    )?;
    if let Some(descriptor) = genesis.map(|g| g.ledger().descriptor()) {
        verifier = if descriptor.dpos_s02_candidate() {
            guarded(verifier.with_s02_contribution_scratch(descriptor))?
        } else {
            verifier.with_wallet_financial_scratch(descriptor)
        };
    }
    for (path, expected) in dependencies {
        verifier = restore_stage(
            "PUBLICATION_PUBLIC_DEPENDENCY",
            guarded(verifier.with_public_dependency(path, *expected)),
        )?;
    }
    let v = Arc::new(verifier);
    let (generation, session) = restore_stage("PUBLICATION_EPOCH", epoch(c))?;
    let selected_floors = restore_stage("PUBLICATION_FLOORS", floors(c))?;
    let receiver_transport = || {
        receiver_evidence
            .map(|evidence| evidence.owner_transport(endpoint, pair.capacity, codec, genesis))
    };
    // The actual restored wallet retains this Authority for history publication.
    // Select the existing bounded B06 transport from checked native genesis;
    // archive trust and FENCE/writer admission remain independent below/above.
    #[cfg(feature = "pndr-local-network-candidate")]
    let transport = match genesis {
        Some(genesis) if genesis.ledger().descriptor().dpos_s02_candidate() => {
            UnixTransport::new_s02_for_capacity_with_archive_codec(
                endpoint,
                pair.capacity,
                codec,
                genesis,
            )
        }
        Some(genesis) if genesis.ledger().descriptor().dpos_b04_local() => {
            UnixTransport::new_b04_for_capacity_with_archive_codec(
                endpoint,
                pair.capacity,
                codec,
                genesis,
            )
        }
        Some(genesis) if genesis.ledger().descriptor().dpos_b06_local() => {
            UnixTransport::new_b06_for_capacity_with_archive_codec(
                endpoint,
                pair.capacity,
                codec,
                genesis,
            )
        }
        _ => receiver_transport().unwrap_or_else(|| {
            UnixTransport::new_for_capacity_with_archive_codec(endpoint, pair.capacity, codec)
        }),
    };
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let transport = {
        let _ = genesis;
        receiver_transport().unwrap_or_else(|| {
            UnixTransport::new_for_capacity_with_archive_codec(endpoint, pair.capacity, codec)
        })
    };
    let transport = Arc::new(restore_stage("PUBLICATION_TRANSPORT", guarded(transport))?);
    Ok(Arc::new(restore_stage(
        "PUBLICATION_AUTHORITY_CONNECT",
        guarded(match anchor {
            Some(anchor) => Authority::connect_successor(
                anchor,
                generation,
                session,
                selected_floors,
                transport,
                v,
            ),
            None => Authority::connect(pair, generation, session, selected_floors, transport, v),
        }),
    )?))
}
/// Observation only: no archive import, FENCE, native/financial store or writer.
#[cfg(test)]
pub(crate) fn diagnose_w03_observer(
    endpoint: &Path,
    verifier: ArchiveWorkerPin,
    workspace: &Path,
) -> Result<()> {
    use cec_abci::pndr_publication::Transport;
    use cec_core::pndr_publication::{Record, Snapshot};
    let root = Path::new(cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS[1]);
    if endpoint != root.join("p/c.sock")
        || workspace != root.join("recovery-checks/observer-check-01")
        || RecoveryProfile::from_destination(&root.join("restored/p"))?
            != RecoveryProfile::WalletW03S07R2P
        || !cec_abci::pndr_transport::current_request_deadline()
            .is_some_and(|end| Instant::now() < end)
    {
        return Err(WalletError::Network);
    }
    safe(workspace)?;
    if !matches!(fs::symlink_metadata(workspace), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(WalletError::Permissions);
    }
    guarded(cec_core::pndr_s28_grant::verify_local_endpoint_files(
        endpoint,
        cec_core::pndr_publication::Capacity::DposI5LocalV1.identity(),
    ))?;
    let enrollment = read(&root.join("p/enrollment"), 16384)?;
    let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
    let discovered = discover(endpoint, &pair)?;
    let certificate = &discovered.current;
    let observer = publication_authority(
        endpoint,
        cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
        &worker(&verifier),
        pair.clone(),
        certificate,
        workspace,
        None,
    )?;
    let initial = observer.verify_existing(certificate.statement().native.head);
    if let Err(error) = initial {
        eprintln!("W03_OBSERVER_DIAG stage=VERIFY_EXISTING class={error:?}");
        let transport = guarded(UnixTransport::new_for_capacity_with_archive_codec(
            endpoint,
            pair.capacity,
            cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
        ))?;
        let mut challenge = [0; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut challenge))
            .map_err(|_| WalletError::Io)?;
        if challenge == [0; 32] {
            return Err(WalletError::Crypto);
        }
        let selected_floors = floors(certificate)?;
        let (generation, session) = epoch(certificate)?;
        for (domain, observation) in transport
            .observe(challenge, selected_floors)
            .into_iter()
            .enumerate()
        {
            let observation = match observation {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("W03_OBSERVER_DIAG stage=OBSERVE domain={domain} class={error:?}");
                    continue;
                }
            };
            let snapshot =
                match Snapshot::verify(&observation.snapshot, &pair, challenge, domain as u8) {
                    Ok(value) => value,
                    Err(_) => {
                        eprintln!(
                            "W03_OBSERVER_DIAG stage=SNAPSHOT domain={domain} authenticated=false"
                        );
                        continue;
                    }
                };
            let f = snapshot.fields();
            let mut floor = selected_floors[domain];
            let mut valid = observation.suffix.len() <= pair.capacity.max_transactions() * 3;
            for raw in &observation.suffix {
                let record = match Record::parse(raw, &pair) {
                    Ok(value) => value,
                    Err(_) => {
                        valid = false;
                        break;
                    }
                };
                let r = record.fields();
                if r.domain as usize != domain
                    || r.previous != floor.cut
                    || floor.revision.checked_add(1) != Some(r.revision)
                {
                    valid = false;
                    break;
                }
                floor = Floor {
                    revision: r.revision,
                    cut: record.identity(),
                };
            }
            valid &= floor.revision == f.revision && floor.cut == f.cut;
            eprintln!(
                "W03_OBSERVER_DIAG stage=SNAPSHOT domain={domain} authenticated=true suffix_valid={valid} ready={} pending_zero={} epoch_matches={} head_matches={} publication_matches={}",
                f.ready,
                f.pending == [0; 32],
                f.generation == generation && f.session == session,
                f.head == certificate.statement().native.head,
                f.publication == guarded(certificate.statement().identity())?
            );
        }
    } else {
        eprintln!("W03_OBSERVER_DIAG stage=VERIFY_EXISTING status=PASS");
    }
    guarded(initial)
}

fn worker(pin: &ArchiveWorkerPin) -> WorkerPin {
    WorkerPin {
        path: pin.path.clone(),
        sha256: pin.sha256,
    }
}

/// Retrieve only fresh public suffix DATA for an already restored P10 owner.
/// The caller supplies its actual reopened replay height, never a controller
/// cache or current root. Original kit trust selects the endpoint and verifier;
/// the ordinary maintained replay/protection path still authenticates every
/// downloaded block before it can change wallet state or authorize a command.
pub(crate) fn p10_refresh_restored_history(
    destination: &Path,
    after_height: u64,
    deadline: Instant,
) -> Result<u64> {
    if RecoveryProfile::from_destination(destination)? != RecoveryProfile::ReserveP10 {
        return Err(WalletError::Network);
    }
    recovery_refresh_restored_history(destination, after_height, deadline)
}
pub(crate) fn p11_refresh_restored_history(
    destination: &Path,
    after_height: u64,
    deadline: Instant,
) -> Result<u64> {
    if RecoveryProfile::from_destination(destination)? != RecoveryProfile::ShareP11 {
        return Err(WalletError::Network);
    }
    recovery_refresh_restored_history(destination, after_height, deadline)
}
pub(crate) fn recovery_refresh_restored_history(
    destination: &Path,
    after_height: u64,
    deadline: Instant,
) -> Result<u64> {
    let profile = RecoveryProfile::from_destination(destination)?;
    if Instant::now() >= deadline {
        return Err(WalletError::Network);
    }
    crate::pndr_owner_setup::private_directory(destination)?;
    let keyring = destination.join("restored/keyring");
    match fs::symlink_metadata(keyring.join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err(WalletError::RecoveryGuarded),
    }
    if read(&destination.join("restore-complete"), 64)?.as_slice() != b"CEC-S26-RESTORED-REOPENED\n"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let inputs = destination.join("original-inputs");
    let original: [u8; 160] = read(&inputs.join("original"), 160)?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let trust = profile.history(
        &read(&inputs.join("history-trust"), MAX_HISTORY_SOURCE_BYTES)?,
        &original,
    )?;
    let authorization = trust.history.authorization()?;
    let permit = cec_core::cj::parse(&authorization, MAX_HISTORY_SOURCE_BYTES)
        .map_err(|_| WalletError::Artifact)?;
    profile.binding(&permit["pndr_binding"])?;
    if profile.restored_root() != destination {
        return Err(WalletError::Network);
    }
    let engine = read(&destination.join("engine-genesis.json"), 32 * 1024 * 1024)?;
    if <[u8; 32]>::from(Sha256::digest(engine.as_slice()))
        != original_pin(&trust.history.source.engine_genesis_sha256_hex)?
    {
        return Err(WalletError::Network);
    }
    let _helper = PinnedArchiveWorker::pin(
        &trust.history_helper_path,
        original_pin(&trust.history_helper_sha256_hex)?,
    )?;
    let cache = destination.join("history-cache");
    crate::pndr_owner_setup::private_directory(&cache)?;
    // Reuse complete retained pairs only as DATA after comparing fresh block
    // bytes. A later commit certificate never replaces the exact retained
    // transcript. The caller's native replay remains the advancement boundary.
    let config = HistoryConfig {
        address: trust.history.source.address,
        private_network: None,
        cache,
        request_timeout: Duration::from_secs(30),
    };
    runtime_history::download_p10_snapshot(
        &config,
        after_height,
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .map_err(|_| WalletError::NotSynchronized)
}

fn retain_recovered_history(
    pages: &Path,
    cache: &Path,
    protected: Option<&ProtectedRestoreContext<'_>>,
) -> Result<()> {
    if let Some(selected) = protected {
        let destination = selected.destination_records.root();
        let pages_name = pages
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(WalletError::Permissions)?;
        let public_pages = pages_name == "public-pages"
            || (1..=64).any(|index| pages_name == format!("public-pages-resume-{index:02}"));
        if cache != destination.join("history-cache")
            || pages.parent() != Some(destination)
            || !public_pages
            || guarded(cec_abci::local_custody::read_marker(destination))?
                != Some(selected.vault_id)
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    let name = pages
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(WalletError::Permissions)?;
    let sources = pages.with_file_name(format!("{name}.original-sources"));
    crate::pndr_owner_setup::private_directory(&sources)?;
    for entry in fs::read_dir(&sources).map_err(|_| WalletError::Io)? {
        let entry = entry.map_err(|_| WalletError::Io)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(WalletError::Artifact)?;
        if !["block-", "commit-", "validators-"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            || !name.ends_with(".json")
            || name.contains('/')
        {
            return Err(WalletError::Artifact);
        }
        let source = entry.path();
        let target = cache.join(name);
        match protected {
            None => {
                let bytes = read(&source, 16 * 1024 * 1024)?;
                retain_exact(&target, &bytes)?;
            }
            Some(selected) => {
                // Only the exact completed native replay's public transcripts
                // enter this cache. The selected destination capability admits
                // these paths; it never authorizes a private legacy opener.
                selected
                    .destination_records
                    .validate_path(&source, 16 * 1024 * 1024)
                    .and_then(|_| {
                        selected
                            .destination_records
                            .validate_path(&target, 16 * 1024 * 1024)
                    })
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                let bytes = read_physical(&source, 16 * 1024 * 1024)?;
                match fs::symlink_metadata(&target) {
                    Ok(_)
                        if read_physical(&target, 16 * 1024 * 1024)?.as_slice()
                            == bytes.as_slice() =>
                    {
                        ()
                    }
                    Ok(_) => return Err(WalletError::JournalRollback),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        write_physical(&target, &bytes)?
                    }
                    Err(_) => return Err(WalletError::Io),
                }
            }
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct P10StaleWriterRequest {
    schema: String,
    publication_b64: String,
    requests_b64: [String; 2],
}
const P10_STALE_WRITER_SCHEMA: &str = "cec-pndr-p10-stale-writer-request-v1";
fn recovery_stale_artifact(path: &Path) -> Result<RecoveryProfile<'_>> {
    let profile = [RecoveryProfile::ReserveP10, RecoveryProfile::ShareP11]
        .into_iter()
        .find(|profile| {
            path.as_os_str()
                == profile
                    .run_root()
                    .join("saved-stale-writer-request")
                    .as_os_str()
        })
        .ok_or(WalletError::Network)?;
    safe(path)?;
    Ok(profile)
}
fn p10_writer_header(cap: &[u8], pair: &Pair, domain: usize, statement: &Statement) -> Result<()> {
    if cap.len() != 370
        || &cap[..9] != b"PNDRJ12C\x01"
        || cap[9..41] != pair.original[..32]
        || cap[41..73] != pair.domains[domain].service
        || cap[265..297] != statement.session
        || cap[297..305] != statement.generation.to_be_bytes()
        || cap[305] != 2
    {
        return Err(WalletError::Network);
    }
    let mut message = b"CEC-PNDR-S12E-AUTH\x01".to_vec();
    message.push(1);
    message.extend(306u32.to_be_bytes());
    message.extend(&cap[..306]);
    let signature: [u8; 64] = cap[306..].try_into().map_err(|_| WalletError::Artifact)?;
    ed25519_dalek::VerifyingKey::from_bytes(&pair.domains[domain].key)
        .map_err(|_| WalletError::Crypto)?
        .verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&signature))
        .map_err(|_| WalletError::Crypto)
}
fn p10_prepare_request(cap: &[u8], publication: &Committed, domain: usize) -> Result<Vec<u8>> {
    let statement = guarded(publication.statement().encode())?;
    let peer = if domain == 0 {
        &[][..]
    } else {
        publication.records()[0].bytes()
    };
    let mut body = (statement.len() as u32).to_be_bytes().to_vec();
    body.extend(&statement);
    body.extend((peer.len() as u32).to_be_bytes());
    body.extend(peer);
    let mut query = b"CEC-P10-STALE-PUBLISH-QUERY-v1".to_vec();
    query.push(domain as u8);
    query.extend(guarded(publication.statement().identity())?);
    let query: [u8; 32] = Sha256::digest(query).into();
    let mut request = u32::try_from(416 + body.len())
        .map_err(|_| WalletError::Limit)?
        .to_be_bytes()
        .to_vec();
    request.extend(b"PNDRPUBQ\x01");
    request.push(1); // Maintained publication PREPARE, not a coordinator status query.
    request.extend(cap);
    request.extend(query);
    request.extend((body.len() as u32).to_be_bytes());
    request.extend(body);
    Ok(request)
}
/// Save only genuine signed old-writer publication credentials and exact public
/// statement DATA. No wallet database, factor, opening or archive is retained in
/// this detached refusal artifact; it is never accepted as a restore input.
pub(crate) fn p10_save_stale_writer_request(path: &Path) -> Result<[u8; 32]> {
    recovery_save_stale_writer_request(path, RecoveryProfile::ReserveP10)
}
pub(crate) fn p11_save_stale_writer_request(path: &Path) -> Result<[u8; 32]> {
    recovery_save_stale_writer_request(path, RecoveryProfile::ShareP11)
}
fn recovery_save_stale_writer_request(path: &Path, profile: RecoveryProfile) -> Result<[u8; 32]> {
    if recovery_stale_artifact(path)? != profile {
        return Err(WalletError::Network);
    }
    save_stale_writer_request_at(path, &profile.run_root().join("p"), profile.stale_schema())
}
fn save_stale_writer_request_at(path: &Path, endpoint: &Path, schema: &str) -> Result<[u8; 32]> {
    let enrollment = read(&endpoint.join("enrollment"), 16384)?;
    let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
    let raw = guarded(protection::coordinator_request_for_capacity(
        &endpoint.join("c.sock"),
        2,
        &[],
        pair.capacity,
    ))?;
    let publication = committed(&raw, &pair)?;
    if publication.statement().kind != cec_core::pndr_publication::PUBLISH {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut selected = None;
    for entry in fs::read_dir(endpoint.join("send")).map_err(|_| WalletError::Io)? {
        let entry = entry.map_err(|_| WalletError::Io)?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(|name| {
            name.strip_prefix("native-")
                .is_some_and(|suffix| suffix.parse::<u64>().is_ok())
        }) {
            continue;
        }
        let candidate = entry.path().join("committed");
        let Ok(saved) = read(&candidate, pair.capacity.max_body()) else {
            continue;
        };
        let saved = committed(&saved, &pair)?;
        if same_committed(&saved, &publication) {
            if selected.replace(entry.path()).is_some() {
                return Err(WalletError::JournalRollback);
            }
        }
    }
    let selected = selected.ok_or(WalletError::RecoveryGuarded)?;
    let mut requests = Vec::new();
    for domain in 0..2 {
        let cap = read(&selected.join(format!("writer-{domain}")), 370)?;
        p10_writer_header(&cap, &pair, domain, publication.statement())?;
        let request = p10_prepare_request(&cap, &publication, domain)?;
        if schema == DPOS_S06_STALE_WRITER_SCHEMA && domain == 0 {
            // Match the exact saved capability and service later challenged
            // after FENCE. Unsupported-op parser denial is not a positive.
            restore_stage(
                "S06_CURRENT_WRITER_POSITIVE_CONTROL",
                s06_current_writer_positive_control(endpoint, &request, &publication),
            )?;
        }
        requests.push(cec_api::encode(&request));
    }
    let artifact = P10StaleWriterRequest {
        schema: schema.into(),
        publication_b64: cec_api::encode(&raw),
        requests_b64: requests.try_into().map_err(|_| WalletError::Artifact)?,
    };
    let bytes = serde_json::to_vec(&artifact).map_err(|_| WalletError::Artifact)?;
    write(path, &bytes)?;
    Ok(Sha256::digest(bytes).into())
}
const NAM_STALE_WRITER_SCHEMA: &str = "cec-pndr-nam-stale-writer-request-v1";
const SWAPS_S05_STALE_WRITER_SCHEMA: &str = "cec-pndr-swaps-s05-stale-writer-request-v1";
const SWAPS_S08_STALE_WRITER_SCHEMA: &str = "cec-pndr-swaps-s08-stale-writer-request-v1";
const SWAPS_S07_STALE_WRITER_SCHEMA: &str = "cec-pndr-swaps-s07-stale-writer-request-v1";
const SWAPS_S06_STALE_WRITER_SCHEMA: &str = "cec-pndr-swaps-s06-stale-writer-request-v1";
const SWAPS_S04_STALE_WRITER_SCHEMA: &str = "cec-pndr-swaps-s04-stale-writer-request-v1";
const DPOS_S06_STALE_WRITER_SCHEMA: &str = "cec-pndr-dpos-s06-stale-writer-request-v1";
fn nam_stale_writer_path(path: &Path) -> Result<&'static Path> {
    let root = [
        cec_core::pndr_nam_binding::RUN_ROOT,
        cec_core::pndr_nam_s12_binding::RUN_ROOT,
        cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
        cec_core::pndr_dpos_s06_binding::RUN_ROOT,
        cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
    ]
    .into_iter()
    .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
    .map(Path::new)
    .find(|root| {
        path.as_os_str()
            == root
                .join("saved-recovery/bob-original-writer-header")
                .as_os_str()
    })
    .ok_or(WalletError::Network)?;
    safe(path)?;
    Ok(root)
}
/// Save a detached genuine old authorization header before device/provider loss.
/// This artifact is only a refusal probe; restoration never accepts it as input.
pub(crate) fn nam_save_stale_writer_request(path: &Path, history_trust: &Path) -> Result<[u8; 32]> {
    let root = nam_stale_writer_path(path)?;
    let original: [u8; 160] = read(&root.join("w/q/original"), 160)?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    if history_trust.parent() != Some(root.join("w/q").as_path())
        || !history_trust
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name == "history-trust"
                    || name
                        .strip_prefix("history-trust-s09-")
                        .is_some_and(|suffix| !suffix.is_empty())
            })
    {
        return Err(WalletError::Network);
    }
    let raw = read(history_trust, MAX_HISTORY_SOURCE_BYTES)?;
    let s06 = cec_core::pndr_dpos_s06_binding::is_fixture_root(root);
    let swaps_s04 = cec_core::pndr_swaps_s04_binding::is_fixture_root(root);
    let swaps_s05 = cec_core::pndr_swaps_s05_binding::is_fixture_root(root);
    let swaps_s08 = cec_core::pndr_swaps_s08_binding::is_fixture_root(root);
    let swaps_s07 = cec_core::pndr_swaps_s07_binding::is_fixture_root(root);
    let swaps_s06 = cec_core::pndr_swaps_s06_binding::is_fixture_root(root);
    if swaps_s08 {
        SwapsS08HistorySourceV1::decode(&raw, &original)?;
    } else if swaps_s07 {
        SwapsS07HistorySourceV1::decode(&raw, &original)?;
    } else if swaps_s06 {
        SwapsS06HistorySourceV1::decode(&raw, &original)?;
    } else if swaps_s05 {
        SwapsS05HistorySourceV1::decode(&raw, &original)?;
    } else if swaps_s04 {
        SwapsS04HistorySourceV1::decode(&raw, &original)?;
    } else if s06 {
        DposS06HistorySourceV3::decode(&raw, &original)?;
    } else if cec_core::pndr_nam_s12_binding::is_fixture_root(root) {
        NamS12HistorySourceV1::decode(&raw, &original)?;
    } else {
        NamHistorySourceV1::decode(&raw, &original)?;
    }
    save_stale_writer_request_at(
        path,
        &root.join("q"),
        if swaps_s08 {
            SWAPS_S08_STALE_WRITER_SCHEMA
        } else if swaps_s07 {
            SWAPS_S07_STALE_WRITER_SCHEMA
        } else if swaps_s06 {
            SWAPS_S06_STALE_WRITER_SCHEMA
        } else if swaps_s05 {
            SWAPS_S05_STALE_WRITER_SCHEMA
        } else if swaps_s04 {
            SWAPS_S04_STALE_WRITER_SCHEMA
        } else if s06 {
            DPOS_S06_STALE_WRITER_SCHEMA
        } else {
            NAM_STALE_WRITER_SCHEMA
        },
    )
}
/// Challenge only the original service that survives the authenticated provider
/// selection. Dispatch ends after the fixed header, before any publication body.
pub(crate) fn nam_check_stale_writer_request(path: &Path) -> Result<[u8; 32]> {
    let root = restore_stage("STALE_WRITER_PATH", nam_stale_writer_path(path))?;
    let s12 = cec_core::pndr_nam_s12_binding::is_fixture_root(root);
    let s06 = cec_core::pndr_dpos_s06_binding::is_fixture_root(root);
    let swaps_s04 = cec_core::pndr_swaps_s04_binding::is_fixture_root(root);
    let swaps_s05 = cec_core::pndr_swaps_s05_binding::is_fixture_root(root);
    let swaps_s08 = cec_core::pndr_swaps_s08_binding::is_fixture_root(root);
    let swaps_s07 = cec_core::pndr_swaps_s07_binding::is_fixture_root(root);
    let swaps_s06 = cec_core::pndr_swaps_s06_binding::is_fixture_root(root);
    let original_pair = s12 || s06 || swaps_s04 || swaps_s05 || swaps_s06 || swaps_s08 || swaps_s07;
    let restored = restore_stage(
        "STALE_WRITER_PROFILE",
        (|| {
            Ok(if swaps_s08 {
                cec_core::pndr_swaps_s08_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else if swaps_s07 {
                cec_core::pndr_swaps_s07_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else if swaps_s06 {
                cec_core::pndr_swaps_s06_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else if swaps_s05 {
                cec_core::pndr_swaps_s05_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else if swaps_s04 {
                cec_core::pndr_swaps_s04_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else if s06 {
                cec_core::pndr_dpos_s06_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else if s12 {
                cec_core::pndr_nam_s12_binding::restored_owner_root(root)
                    .ok_or(WalletError::Network)?
            } else {
                PathBuf::from(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT)
            })
        })(),
    )?;
    restore_stage(
        "STALE_WRITER_RESTORE_GUARD",
        (|| {
            if read(&restored.join("restore-complete"), 64)?.as_slice()
                != b"CEC-S26-RESTORED-REOPENED\n"
            {
                return Err(WalletError::RecoveryGuarded);
            }
            match fs::symlink_metadata(
                restored
                    .join("restored/keyring")
                    .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER),
            ) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(WalletError::RecoveryGuarded),
            }
            Ok(())
        })(),
    )?;
    let inputs = restored.join("original-inputs");
    let original: [u8; 160] = restore_stage(
        "STALE_WRITER_ORIGINAL",
        (|| {
            read(&inputs.join("original"), 160)?
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)
        })(),
    )?;
    let raw_history = restore_stage(
        "STALE_WRITER_HISTORY_READ",
        read(&inputs.join("history-trust"), MAX_HISTORY_SOURCE_BYTES),
    )?;
    let source_binding = restore_stage(
        "STALE_WRITER_HISTORY_BINDING",
        (|| {
            Ok(if swaps_s08 {
                SwapsS08HistorySourceV1::decode(&raw_history, &original)?.binding
            } else if swaps_s07 {
                SwapsS07HistorySourceV1::decode(&raw_history, &original)?.binding
            } else if swaps_s06 {
                SwapsS06HistorySourceV1::decode(&raw_history, &original)?.binding
            } else if swaps_s05 {
                SwapsS05HistorySourceV1::decode(&raw_history, &original)?.binding
            } else if swaps_s04 {
                SwapsS04HistorySourceV1::decode(&raw_history, &original)?.binding
            } else if s06 {
                DposS06HistorySourceV3::decode(&raw_history, &original)?.binding
            } else if s12 {
                NamS12HistorySourceV1::decode(&raw_history, &original)?.binding
            } else {
                NamHistorySourceV1::decode(&raw_history, &original)?.binding
            })
        })(),
    )?;
    let enrollment = restore_stage(
        "STALE_WRITER_ENROLLMENT_READ",
        read(&inputs.join("enrollment"), 16384),
    )?;
    let (pair, _, _) = restore_stage(
        "STALE_WRITER_ENROLLMENT",
        guarded(protection::enrollment_context(&enrollment)),
    )?;
    let expected_capacity = if original_pair {
        cec_core::pndr_publication::Capacity::DposI5LocalV1
    } else {
        cec_core::pndr_publication::Capacity::S28LocalV1
    };
    restore_stage(
        "STALE_WRITER_ORIGINAL_PAIR",
        if pair.capacity != expected_capacity || pair.original != original {
            Err(WalletError::Network)
        } else {
            Ok(())
        },
    )?;
    let coordinator = if original_pair {
        root.join("q/c.sock")
    } else {
        root.join("recovery/q/c.sock")
    };
    let selected = restore_stage(
        "STALE_WRITER_ARRANGEMENT",
        (|| {
            Ok(if original_pair {
                None
            } else {
                let bootstrap = inputs.join("replacement-bootstrap");
                crate::pndr_owner_replacement::check_original(
                    &read(&bootstrap, crate::pndr_owner_replacement::MAX_BOOTSTRAP)?,
                    &pair,
                    0,
                )?;
                let selected = crate::pndr_owner_replacement::selection(
                    &bootstrap,
                    &coordinator,
                    &root.join("clock"),
                )?;
                if selected.anchor.arrangement_generation() != 1
                    || selected.anchor.original() != &original
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                Some(selected)
            })
        })(),
    )?;
    let current_pair = selected
        .as_ref()
        .map(|s| s.anchor.pair().clone())
        .unwrap_or_else(|| pair.clone());
    let discovered = restore_stage(
        "STALE_WRITER_DISCOVERY",
        (|| {
            Ok(if original_pair {
                discover(&coordinator, &current_pair)?
            } else {
                decode_discovery(
                    &guarded(protection::coordinator_request_for_capacity(
                        &coordinator,
                        44,
                        &[],
                        pair.capacity,
                    ))?,
                    &current_pair,
                )?
            })
        })(),
    )?;
    let fence = restore_stage(
        "STALE_WRITER_FENCE",
        (|| {
            committed(
                &read(&restored.join("same-pair-fence"), pair.capacity.max_body())?,
                &current_pair,
            )
        })(),
    )?;
    let (generation, session) = restore_stage(
        "STALE_WRITER_WRITER_CONTEXT",
        (|| {
            let writer = read(&restored.join("writer-context"), 40)?;
            let generation = u64::from_be_bytes(
                writer
                    .get(..8)
                    .ok_or(WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            );
            let session: [u8; 32] = writer
                .get(8..)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            Ok((generation, session))
        })(),
    )?;
    restore_stage(
        "STALE_WRITER_FENCED_CURRENT",
        check_nam_fenced_resume(
            &current_pair,
            &discovered.current,
            &fence,
            &discovered.history,
            generation,
            session,
        ),
    )?;
    // Current journal certificates do not replace a fresh independently
    // authenticated two-provider challenge at this observation boundary.
    let binding = restore_stage(
        "STALE_WRITER_ROLE_BINDING",
        (if swaps_s08 {
            cec_core::pndr_swaps_s08_binding::verify(&source_binding)
        } else if swaps_s07 {
            cec_core::pndr_swaps_s07_binding::verify(&source_binding)
        } else if swaps_s06 {
            cec_core::pndr_swaps_s06_binding::verify(&source_binding)
        } else if swaps_s05 {
            cec_core::pndr_swaps_s05_binding::verify(&source_binding)
        } else if swaps_s04 {
            cec_core::pndr_swaps_s04_binding::verify(&source_binding)
        } else if s06 {
            cec_core::pndr_dpos_s06_binding::verify(&source_binding)
        } else if s12 {
            cec_core::pndr_nam_s12_binding::verify(&source_binding)
        } else {
            cec_core::pndr_nam_binding::verify(&source_binding)
        })
        .map_err(|_| WalletError::Network),
    )?;
    let verifier = &binding.workers["verifier"];
    let mut entropy = [0u8; 32];
    restore_stage("STALE_WRITER_CHALLENGE", {
        use rand_core::RngCore;
        rand_core::OsRng
            .try_fill_bytes(&mut entropy)
            .map_err(|_| WalletError::Crypto)
    })?;
    let authority = restore_stage(
        "STALE_WRITER_AUTHORITY_SETUP",
        publication_authority(
            &coordinator,
            if original_pair {
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
            } else {
                cec_abci::pndr_transport::ArchiveCodec::S28LocalV1
            },
            &WorkerPin {
                path: verifier.path.clone(),
                sha256: verifier.sha256,
            },
            current_pair.clone(),
            &discovered.current,
            &restored.join(format!("stale-writer-observer-{}", hex::encode(entropy))),
            selected.map(|s| s.anchor),
        ),
    )?;
    restore_stage(
        "STALE_WRITER_CURRENT_BEFORE",
        guarded(authority.verify_existing(discovered.current.statement().native.head)),
    )?;
    let (bytes, artifact) = restore_stage(
        "STALE_WRITER_SAVED_ARTIFACT",
        (|| {
            let bytes = read(path, 2 * 1024 * 1024)?;
            let artifact: P10StaleWriterRequest =
                serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
            if artifact.schema
                != if swaps_s08 {
                    SWAPS_S08_STALE_WRITER_SCHEMA
                } else if swaps_s07 {
                    SWAPS_S07_STALE_WRITER_SCHEMA
                } else if swaps_s06 {
                    SWAPS_S06_STALE_WRITER_SCHEMA
                } else if swaps_s05 {
                    SWAPS_S05_STALE_WRITER_SCHEMA
                } else if swaps_s04 {
                    SWAPS_S04_STALE_WRITER_SCHEMA
                } else if s06 {
                    DPOS_S06_STALE_WRITER_SCHEMA
                } else {
                    NAM_STALE_WRITER_SCHEMA
                }
            {
                return Err(WalletError::Artifact);
            }
            Ok((bytes, artifact))
        })(),
    )?;
    let publication = restore_stage(
        "STALE_WRITER_SAVED_PUBLICATION",
        (|| {
            committed(
                &cec_api::decode(&artifact.publication_b64, pair.capacity.max_body())
                    .map_err(|_| WalletError::Artifact)?,
                &pair,
            )
        })(),
    )?;
    let old = publication.statement();
    check_nam_stale_writer_fence(
        root,
        &pair,
        &publication,
        &fence,
        &discovered.history,
        session,
    )?;
    let survivors = restore_stage(
        "STALE_WRITER_SURVIVING_SERVICES",
        (|| {
            let survivors = pair
                .domains
                .iter()
                .enumerate()
                .filter(|(_, old)| {
                    current_pair
                        .domains
                        .iter()
                        .any(|new| new.service == old.service && new.key == old.key)
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            if survivors.len() != if original_pair { 2 } else { 1 } {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(survivors)
        })(),
    )?;
    let domain = survivors[0];
    let request = restore_stage(
        "STALE_WRITER_SAVED_REQUEST",
        (|| {
            let request = cec_api::decode(
                &artifact.requests_b64[domain],
                pair.capacity.max_body() + 420,
            )
            .map_err(|_| WalletError::Artifact)?;
            if request.len() < 420 {
                return Err(WalletError::Artifact);
            }
            Ok(request)
        })(),
    )?;
    let cap = &request[14..384];
    restore_stage(
        "STALE_WRITER_SAVED_WRITER",
        p10_writer_header(cap, &pair, domain, old),
    )?;
    restore_stage(
        "STALE_WRITER_SAVED_PREPARE",
        (|| {
            if request != p10_prepare_request(cap, &publication, domain)? {
                return Err(WalletError::Artifact);
            }
            Ok(())
        })(),
    )?;
    let socket = root.join("q").join(if domain == 0 {
        "sa/m.sock"
    } else {
        "sb/m.sock"
    });
    let mut stream = restore_stage(
        "STALE_WRITER_PROVIDER_SOCKET",
        (|| {
            safe(&socket)?;
            if s06 {
                // Address the exact private endpoint through its pinned parent;
                // S06's canonical logical pathname exceeds sockaddr_un.
                cec_abci::pndr_transport::connect_owner_nonblocking(&socket)
                    .map_err(|_| WalletError::Io)
            } else {
                std::os::unix::net::UnixStream::connect(&socket).map_err(|_| WalletError::Io)
            }
        })(),
    )?;
    restore_stage(
        "STALE_WRITER_SOCKET_TIMEOUTS",
        (|| {
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .map_err(|_| WalletError::Io)?;
            stream
                .set_write_timeout(Some(Duration::from_secs(30)))
                .map_err(|_| WalletError::Io)?;
            Ok(())
        })(),
    )?;
    let mut query = b"CEC-NAM-CURRENT-WRITER-AUTH-PROBE-v1\0".to_vec();
    query.extend(entropy);
    query.extend(restore_stage(
        "STALE_WRITER_PROBE_CONTEXT",
        guarded(fence.statement().identity()),
    )?);
    query.extend(discovered.current.statement().native.head);
    query.extend(generation.to_be_bytes());
    query.extend(session);
    query.extend(Sha256::digest(cap));
    query.push(domain as u8);
    let probe = restore_stage(
        "STALE_WRITER_AUTH_HEADER",
        nam_current_writer_auth_header(&request, Sha256::digest(query).into()),
    )?;
    restore_stage(
        "STALE_WRITER_AUTH_HEADER_WRITE",
        stream.write_all(&probe).map_err(|_| WalletError::Io),
    )?;
    restore_stage(
        "STALE_WRITER_AUTH_HEADER_HALF_CLOSE",
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| WalletError::Io),
    )?;
    let mut response = [0u8; 47];
    restore_stage(
        "STALE_WRITER_AUTH_REPLY_READ",
        stream
            .read_exact(&mut response)
            .map_err(|_| WalletError::RecoveryGuarded),
    )?;
    restore_stage(
        "STALE_WRITER_AUTHORIZATION_DENIAL",
        p10_stale_writer_denial(&response),
    )?;
    restore_stage(
        "STALE_WRITER_AUTH_REPLY_END",
        (|| {
            let mut trailing = [0u8; 1];
            if stream
                .read(&mut trailing)
                .map_err(|_| WalletError::RecoveryGuarded)?
                != 0
            {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        })(),
    )?;
    restore_stage(
        "STALE_WRITER_CURRENT_AFTER",
        guarded(authority.verify_existing(discovered.current.statement().native.head)),
    )?;
    Ok(Sha256::digest(bytes.as_slice()).into())
}

fn check_nam_stale_writer_fence(
    root: &Path,
    pair: &Pair,
    saved: &Committed,
    fence: &Committed,
    history: &[Committed],
    session: [u8; 32],
) -> Result<()> {
    if cec_core::pndr_dpos_s06_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s04_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s05_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s06_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s07_binding::is_fixture_root(root)
    {
        restore_stage(
            "STALE_WRITER_ORIGINAL_ANCESTRY",
            check_s06_stale_writer_ancestry(pair, saved, fence, history),
        )
    } else {
        restore_stage(
            "STALE_WRITER_LEGACY_FENCE",
            (|| {
                let old = saved.statement();
                let f = fence.statement();
                let mut fenced_native = old.native.clone();
                fenced_native.parent = fenced_native.head;
                if old.kind != cec_core::pndr_publication::PUBLISH
                    || f.generation != old.generation
                    || f.session != old.session
                    || f.next_session != session
                    || f.native != fenced_native
                    || old.session == session
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                Ok(())
            })(),
        )
    }
}

/// A saved S04/S06 WRITER may predate later original-device publications. Prove
/// its complete authenticated same-epoch ancestry up to the exact FENCE
/// predecessor; only that predecessor must have the FENCE's same native head.
/// The caller already verified each Committed certificate and both complete
/// provider record chains through fresh discovery. This grants no writer.
fn check_s06_stale_writer_ancestry(
    pair: &Pair,
    saved: &Committed,
    fence: &Committed,
    history: &[Committed],
) -> Result<()> {
    let old = saved.statement();
    let f = fence.statement();
    let pair_id = guarded(pair.identity())?;
    if pair.capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
        || old.capacity != pair.capacity
        || f.capacity != pair.capacity
        || old.pair != pair_id
        || f.pair != pair_id
        || old.kind != cec_core::pndr_publication::PUBLISH
        || f.kind != FENCE
        || old.generation != f.generation
        || old.session != f.session
        || old.session == f.next_session
        || f.native.parent != f.native.head
    {
        return Err(WalletError::JournalRollback);
    }
    let first = saved.records()[0].fields().revision;
    let last = fence.records()[0].fields().revision;
    if first >= last {
        return Err(WalletError::JournalRollback);
    }
    let mut chain: Vec<_> = history
        .iter()
        .filter(|item| {
            let revision = item.records()[0].fields().revision;
            (first..=last).contains(&revision)
        })
        .collect();
    chain.sort_by_key(|item| item.records()[0].fields().revision);
    // Fresh discovery may carry the current publication twice; equal exact
    // certificates do not create an additional step or hide a conflicting one.
    chain.dedup_by(|a, b| same_committed(a, b));
    if chain
        .first()
        .is_none_or(|item| !same_committed(item, saved))
        || chain.last().is_none_or(|item| !same_committed(item, fence))
    {
        return Err(WalletError::JournalRollback);
    }
    for step in chain.windows(2) {
        let before = step[0];
        let after = step[1];
        let a = before.statement();
        let b = after.statement();
        if a.kind != cec_core::pndr_publication::PUBLISH
            || a.capacity != pair.capacity
            || b.capacity != pair.capacity
            || a.pair != pair_id
            || b.pair != pair_id
            || a.generation != old.generation
            || b.generation != old.generation
            || a.session != old.session
            || b.session != old.session
        {
            return Err(WalletError::JournalRollback);
        }
        for (terminal, initial) in [(4, 0), (3, 1)] {
            let previous = &before.records()[terminal];
            let next = after.records()[initial].fields();
            if next.previous != previous.identity()
                || previous.fields().revision.checked_add(1) != Some(next.revision)
            {
                return Err(WalletError::JournalRollback);
            }
        }
        if b.kind == FENCE {
            let mut expected = a.native.clone();
            expected.parent = expected.head;
            if !same_committed(after, fence) || b.native != expected {
                return Err(WalletError::JournalRollback);
            }
        } else if b.kind != cec_core::pndr_publication::PUBLISH || b.native.parent != a.native.head
        {
            return Err(WalletError::JournalRollback);
        }
    }
    Ok(())
}

/// Select only the authentic direct PUBLISH predecessor of this FENCE. The
/// caller owns fresh complete discovery; this predicate alone grants no writer.
pub(crate) fn s06_fence_predecessor<'a>(
    pair: &Pair,
    fence: &Committed,
    history: &'a [Committed],
) -> Result<&'a Committed> {
    let mut predecessor: Option<&Committed> = None;
    for candidate in history {
        if candidate.statement().kind != cec_core::pndr_publication::PUBLISH {
            continue;
        }
        if [(4, 0), (3, 1)].iter().all(|(terminal, initial)| {
            let previous = &candidate.records()[*terminal];
            let next = fence.records()[*initial].fields();
            next.previous == previous.identity()
                && previous.fields().revision.checked_add(1) == Some(next.revision)
        }) {
            if predecessor.is_some_and(|old| !same_committed(old, candidate)) {
                return Err(WalletError::JournalRollback);
            }
            predecessor = Some(candidate);
        }
    }
    let predecessor = predecessor.ok_or(WalletError::JournalRollback)?;
    check_s06_stale_writer_ancestry(pair, predecessor, fence, history)?;
    let before = predecessor.statement();
    let after = fence.statement();
    let mut expected = before.native.clone();
    expected.parent = expected.head;
    if after.native != expected
        || after.next_session == before.session
        || !(0..2).all(|i| {
            before.closure[i]
                .members
                .iter()
                .all(|m| after.closure[i].members.contains(m))
                && before.closure[i]
                    .sets
                    .iter()
                    .all(|set| after.closure[i].sets.contains(set))
        })
    {
        return Err(WalletError::JournalRollback);
    }
    // Also owns checked successor generation arithmetic and exact membership
    // of this FENCE in the same complete authenticated history.
    let (generation, session) = epoch(fence)?;
    check_nam_fenced_resume(pair, fence, fence, history, generation, session)?;
    Ok(predecessor)
}

/// Derive a read-only current-authority probe from the genuine saved request.
/// The signed WRITER is unchanged. No old publication body is sent, and the
/// existing historical publication/retrieval operations retain their behavior.
fn nam_current_writer_auth_header(saved: &[u8], query: [u8; 32]) -> Result<Vec<u8>> {
    const CURRENT_WRITER_AUTHORITY: u8 = 14;
    if saved.len() < 420
        || saved[4..13] != *b"PNDRPUBQ\x01"
        || saved[13] != 1
        || query == [0; 32]
        || u32::from_be_bytes(saved[..4].try_into().map_err(|_| WalletError::Artifact)?) as usize
            != saved.len() - 4
        || u32::from_be_bytes(
            saved[416..420]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ) as usize
            != saved.len() - 420
    {
        return Err(WalletError::Artifact);
    }
    let mut probe = saved[..420].to_vec();
    probe[..4].copy_from_slice(&416u32.to_be_bytes());
    probe[13] = CURRENT_WRITER_AUTHORITY;
    probe[384..416].copy_from_slice(&query);
    probe[416..420].copy_from_slice(&0u32.to_be_bytes());
    Ok(probe)
}

/// Before S06 saves its old-WRITER artifact, require the same provider to
/// recognize that exact current WRITER. This is zero-body authorization only:
/// no publication request is dispatched and no signature or financial state is
/// created. A later anonymous denial is meaningful only after this control.
fn s06_current_writer_positive_control(
    endpoint: &Path,
    saved: &[u8],
    publication: &Committed,
) -> Result<()> {
    let mut entropy = [0u8; 32];
    {
        use rand_core::RngCore;
        rand_core::OsRng
            .try_fill_bytes(&mut entropy)
            .map_err(|_| WalletError::Crypto)?;
    }
    let mut binding = b"CEC-DPOS-S06-CURRENT-WRITER-POSITIVE-v1\0".to_vec();
    binding.extend(entropy);
    binding.extend(guarded(publication.statement().identity())?);
    binding.extend(Sha256::digest(saved));
    let query: [u8; 32] = Sha256::digest(binding).into();
    let probe = nam_current_writer_auth_header(saved, query)?;
    let socket = endpoint.join("sa/m.sock");
    safe(&socket)?;
    let mut stream = cec_abci::pndr_transport::connect_owner_nonblocking(&socket)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| WalletError::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| WalletError::Io)?;
    stream.write_all(&probe).map_err(|_| WalletError::Io)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| WalletError::Io)?;
    let mut response = [0u8; 47];
    stream
        .read_exact(&mut response)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    current_writer_positive_response(&response, query)?;
    let mut trailing = [0u8; 1];
    if stream
        .read(&mut trailing)
        .map_err(|_| WalletError::RecoveryGuarded)?
        != 0
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn current_writer_positive_response(response: &[u8], query: [u8; 32]) -> Result<()> {
    if query == [0; 32]
        || response.len() != 47
        || response[..4] != 43u32.to_be_bytes()
        || &response[4..13] != b"PNDRPUBR\x01"
        || response[13] != 14
        || response[14] != 0
        || response[15..] != query
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn p10_stale_writer_denial(response: &[u8]) -> Result<()> {
    // Before authorization the maintained provider intentionally discloses no
    // operation, query or internal refusal class. Accept only that exact frame.
    if response.len() != 47
        || response[..4] != 43u32.to_be_bytes()
        || &response[4..13] != b"PNDRS09R\x01"
        || response[13] != 0
        || response[14] != 1
        || response[15..] != [0; 32]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
/// Exercise real provider publication authorization with the saved old signed
/// WRITER. Both providers must return the exact preauthorization DENIED frame.
/// Send only the complete fixed header: actual providers authenticate it before
/// reading the declared body, so this check cannot create a new publication.
pub(crate) fn p10_check_stale_writer_request(path: &Path) -> Result<[u8; 32]> {
    recovery_check_stale_writer_request(path, RecoveryProfile::ReserveP10)
}
pub(crate) fn p11_check_stale_writer_request(path: &Path) -> Result<[u8; 32]> {
    recovery_check_stale_writer_request(path, RecoveryProfile::ShareP11)
}
fn recovery_check_stale_writer_request(path: &Path, profile: RecoveryProfile) -> Result<[u8; 32]> {
    if recovery_stale_artifact(path)? != profile {
        return Err(WalletError::Network);
    }
    let bytes = read(path, 2 * 1024 * 1024)?;
    let artifact: P10StaleWriterRequest =
        serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
    if artifact.schema != profile.stale_schema() {
        return Err(WalletError::Artifact);
    }
    let endpoint = profile.run_root().join("p");
    let enrollment = read(&endpoint.join("enrollment"), 16384)?;
    let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
    let publication = committed(
        &cec_api::decode(&artifact.publication_b64, pair.capacity.max_body())
            .map_err(|_| WalletError::Artifact)?,
        &pair,
    )?;
    let current = committed(
        &guarded(protection::coordinator_request_for_capacity(
            &endpoint.join("c.sock"),
            2,
            &[],
            pair.capacity,
        ))?,
        &pair,
    )?;
    let (generation, session) = epoch(&current)?;
    let restored = profile.restored_root();
    let fence = committed(
        &read(&restored.join("same-pair-fence"), pair.capacity.max_body())?,
        &pair,
    )?;
    let old = publication.statement();
    let mut fenced_native = old.native.clone();
    fenced_native.parent = fenced_native.head;
    let saved = fence.statement();
    let writer = read(&restored.join("writer-context"), 40)?;
    let mut expected_writer = generation.to_be_bytes().to_vec();
    expected_writer.extend(session);
    if generation != old.generation.checked_add(1).ok_or(WalletError::Limit)?
        || session == old.session
        || old.kind != cec_core::pndr_publication::PUBLISH
        || saved.kind != FENCE
        || saved.generation != old.generation
        || saved.session != old.session
        || saved.next_session != session
        || saved.native != fenced_native
        || writer.as_slice() != expected_writer.as_slice()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    for domain in 0..2 {
        let request = cec_api::decode(
            &artifact.requests_b64[domain],
            pair.capacity.max_body() + 420,
        )
        .map_err(|_| WalletError::Artifact)?;
        if request.len() < 420 {
            return Err(WalletError::Artifact);
        }
        let cap = &request[14..384];
        p10_writer_header(cap, &pair, domain, publication.statement())?;
        if request != p10_prepare_request(cap, &publication, domain)? {
            return Err(WalletError::Artifact);
        }
        let socket = endpoint.join(if domain == 0 {
            "sa/m.sock"
        } else {
            "sb/m.sock"
        });
        safe(&socket)?;
        let mut stream =
            std::os::unix::net::UnixStream::connect(&socket).map_err(|_| WalletError::Io)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|_| WalletError::Io)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .map_err(|_| WalletError::Io)?;
        stream
            .write_all(&request[..420])
            .map_err(|_| WalletError::Io)?;
        let mut response = [0u8; 47];
        stream
            .read_exact(&mut response)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        p10_stale_writer_denial(&response)?;
    }
    Ok(Sha256::digest(bytes.as_slice()).into())
}

fn same_committed(first: &Committed, second: &Committed) -> bool {
    first.statement() == second.statement()
        && first
            .records()
            .iter()
            .zip(second.records())
            .all(|(a, b)| a.bytes() == b.bytes())
}

// Phase validation over independently authenticated certificates only. The
// maintained opener below still establishes exact local/WAL/private/replay
// binding and fresh provider currentness before any restoration can complete.
fn check_i5_published_resume(
    pair: &Pair,
    current: &Committed,
    saved_fence: &Committed,
    history: &[Committed],
    generation: u64,
    session: [u8; 32],
) -> Result<()> {
    let current_statement = current.statement();
    let fence = saved_fence.statement();
    if pair.capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
        || fence.capacity != pair.capacity
        || current_statement.capacity != pair.capacity
        || fence.pair != guarded(pair.identity())?
        || current_statement.pair != fence.pair
        || fence.kind != FENCE
        || fence.native.parent != fence.native.head
        || fence.generation.checked_add(1) != Some(generation)
        || fence.next_session != session
        || current_statement.kind != cec_core::pndr_publication::PUBLISH
        || current_statement.generation != generation
        || current_statement.session != session
        || !matches!(current_statement.native.command_kind, 1 | 2)
        || current_statement.native.head == current_statement.native.parent
        || !history.iter().any(|item| same_committed(item, saved_fence))
        || !history.iter().any(|item| same_committed(item, current))
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}

fn check_nam_fenced_resume(
    pair: &Pair,
    current: &Committed,
    saved: &Committed,
    history: &[Committed],
    generation: u64,
    session: [u8; 32],
) -> Result<()> {
    let f = saved.statement();
    let c = current.statement();
    if !matches!(
        pair.capacity,
        cec_core::pndr_publication::Capacity::S28LocalV1
            | cec_core::pndr_publication::Capacity::DposI5LocalV1
    ) || f.capacity != pair.capacity
        || c.capacity != pair.capacity
        || f.kind != FENCE
        || f.native.parent != f.native.head
        || f.pair != guarded(pair.identity())?
        || c.pair != f.pair
        || epoch(saved)? != (generation, session)
        || epoch(current)? != (generation, session)
        || !history.iter().any(|item| same_committed(item, saved))
        || !history.iter().any(|item| same_committed(item, current))
        || (c.kind == FENCE && !same_committed(current, saved))
        || (c.kind != FENCE
            && (c.kind != cec_core::pndr_publication::PUBLISH
                || !matches!(c.native.command_kind, 1 | 2)))
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}

/// The saved artifacts and original financial identity are opened from the
/// already authenticated selected vault. This is same-account operational
/// recovery, and explicitly depends on retaining that vault.
struct ProtectedRestoreContext<'a> {
    inputs: &'a crate::pndr_recovery_kit::ProtectedKitInputs,
    destination_records: &'a crate::protected_records::SelectedRecordKey,
    vault_id: [u8; 32],
    identity: &'a age::x25519::Identity,
    credential: &'a crate::protected_worker::OriginalBackendCredential,
    authority_root: &'a Path,
    original_owner: Option<cec_core::Id>,
    device: Option<DeviceRestoreDecision<'a>>,
    receiver_evidence: Option<&'a crate::receiver_endpoint::Evidence>,
    receiver_archive_opener: Option<&'a ArchiveWorkerPin>,
    before_new_fence: Option<&'a dyn Fn() -> Result<()>>,
}

pub(crate) struct DeviceRestoreDecision<'a> {
    pub(crate) request: &'a DeviceFenceRequest,
    pub(crate) certificate: &'a [u8],
}

const SHARED_ARCHIVE_OPENING: &str = "shared-archive-opening";
const MAX_SHARED_ARCHIVE_OPENING: usize = 1024;

fn decode_shared_archive_opening(
    bytes: &[u8],
    wrapping: &age::x25519::Identity,
) -> Result<age::x25519::Identity> {
    let plain = Zeroizing::new(age::decrypt(wrapping, bytes).map_err(|_| WalletError::Encryption)?);
    std::str::from_utf8(&plain)
        .map_err(|_| WalletError::Encryption)?
        .parse()
        .map_err(|_| WalletError::Encryption)
}

pub(crate) fn read_shared_archive_opening(
    records: &crate::protected_records::SelectedRecordKey,
    wrapping: &age::x25519::Identity,
) -> Result<age::x25519::Identity> {
    let path = records.root().join(SHARED_ARCHIVE_OPENING);
    let raw = crate::private_authority_store::read_selected_protected(
        &path,
        MAX_SHARED_ARCHIVE_OPENING,
        records,
    )
    .map_err(|_| WalletError::RecoveryGuarded)?
    .map(Zeroizing::new)
    .ok_or(WalletError::RecoveryGuarded)?;
    decode_shared_archive_opening(&raw, wrapping)
}

fn retain_shared_archive_opening(
    selected: &ProtectedRestoreContext<'_>,
    inner: &age::x25519::Identity,
) -> Result<()> {
    use age::secrecy::ExposeSecret;
    let path = selected
        .destination_records
        .root()
        .join(SHARED_ARCHIVE_OPENING);
    let retained = crate::private_authority_store::read_selected_protected(
        &path,
        MAX_SHARED_ARCHIVE_OPENING,
        selected.destination_records,
    )
    .map_err(|_| WalletError::RecoveryGuarded)?
    .map(Zeroizing::new);
    let original = inner.to_string();
    if let Some(retained) = retained {
        let prior = decode_shared_archive_opening(&retained, selected.identity)?;
        if prior.to_string().expose_secret() != original.expose_secret() {
            return Err(WalletError::JournalRollback);
        }
        return Ok(());
    }
    let cipher = age::encrypt(
        &selected.identity.to_public(),
        original.expose_secret().as_bytes(),
    )
    .map_err(|_| WalletError::Encryption)?;
    retained_restore_record(&path, &cipher, MAX_SHARED_ARCHIVE_OPENING, Some(selected))
}

pub(crate) fn restore_shared_destination(
    mut request: OwnerRestoreRequest,
    inputs: &crate::pndr_recovery_kit::ProtectedKitInputs,
    destination_records: &crate::protected_records::SelectedRecordKey,
    identity: &age::x25519::Identity,
    credential: &crate::protected_worker::OriginalBackendCredential,
    decision: DeviceRestoreDecision<'_>,
    check_store: &mut dyn FnMut(&mut WalletStore) -> Result<()>,
    retain_selection: &mut dyn FnMut(&OwnerRestoreReport) -> Result<()>,
) -> Result<OwnerRestoreReport> {
    use cec_core::pndr_wallet_s08_binding as s08;
    let shared_root = cec_core::pndr_wallet_w06_s09_binding::shared_run_root(&request.destination)
        .or_else(|| s08::is_destination(&request.destination).then(|| PathBuf::from(s08::RUN_ROOT)))
        .ok_or(WalletError::RecoveryGuarded)?;
    if request.destination != destination_records.root()
        || request.coordinator != shared_root.join("p/c.sock")
        || !matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
        || decision.certificate.is_empty()
        || guarded(cec_abci::local_custody::read_marker(&request.destination))?
            != Some(destination_records.vault_id())
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let enrollment = read_physical(&inputs.path().join("enrollment"), 16384)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    if pair.original != request.kit.trust.original {
        return Err(WalletError::RecoveryGuarded);
    }
    let certificate = committed(decision.certificate, &pair)?;
    guarded(decision.request.check_statement(certificate.statement()))?;
    let workspace = crate::protected_worker::MemoryWorkspace::new()?;
    request.kit.workspace = workspace.path().to_owned();
    let selected = ProtectedRestoreContext {
        inputs,
        destination_records,
        vault_id: destination_records.vault_id(),
        identity,
        credential,
        authority_root: destination_records.root(),
        original_owner: None,
        device: Some(decision),
        receiver_evidence: None,
        receiver_archive_opener: None,
        before_new_fence: None,
    };
    // A retained reconstruction may only be reopened by the exact guarded
    // destination mode. Never clear a partial directory to start a new import.
    let (resume, _) = shared_restore_phase(&request.destination)?;
    let resume = resume || shared_prearchive_resume(&request.destination, &request.engine_genesis)?;
    restore_mode_with_shared_completion(
        request,
        resume,
        false,
        Some(check_store),
        Some(&selected),
        Some(retain_selection),
    )
}

/// Independent original-factor recovery under destination-owned protected
/// custody. Unlike device transfer this route asks the original recovery engine
/// for its genuine FENCE; no holder-driven DeviceRestoreDecision is accepted.
fn is_recovered_master_destination(destination: &Path) -> bool {
    if cec_core::pndr_swaps_s18_binding::for_restored(destination).is_some() {
        return true;
    }
    // B06 original-vault SavedKit restoration is a separate protected route.
    // Its destination does not select independent master custody.
    if cec_core::pndr_wallet_w06_s09_binding::for_destination(destination).is_some() {
        return true;
    }
    if destination.as_os_str()
        == Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT).as_os_str()
    {
        return true;
    }
    [
        cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_gui_s25_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R3.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.restored,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.restored,
    ]
    .into_iter()
    .any(|root| destination == Path::new(root))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_recovered_destination(
    mut request: OwnerRestoreRequest,
    inputs: &crate::pndr_recovery_kit::ProtectedKitInputs,
    records: &crate::protected_records::SelectedRecordKey,
    identity: &age::x25519::Identity,
    credential: &crate::protected_worker::OriginalBackendCredential,
    check_store: &mut dyn FnMut(&mut WalletStore) -> Result<()>,
    retain_selection: &mut dyn FnMut(&OwnerRestoreReport) -> Result<()>,
    receiver_evidence: Option<&crate::receiver_endpoint::Evidence>,
    receiver_archive_opener: Option<&ArchiveWorkerPin>,
    before_new_fence: Option<&dyn Fn() -> Result<()>>,
) -> Result<OwnerRestoreReport> {
    let profile = RecoveryProfile::from_destination(&request.destination)?;
    if !matches!(
        profile,
        RecoveryProfile::DposB04
            | RecoveryProfile::SwapsS18
            | RecoveryProfile::SwapsS18R3
            | RecoveryProfile::WalletW04W05S09
            | RecoveryProfile::WalletW04W05S10
            | RecoveryProfile::WalletW06W10S05b
            | RecoveryProfile::WalletGuiS11
            | RecoveryProfile::WalletGuiS25
            | RecoveryProfile::WalletW06W10S06R2Primary
            | RecoveryProfile::WalletW06W10S06R2Replacement
            | RecoveryProfile::WalletW06W10S06R3
            | RecoveryProfile::WalletW06W10S06R5Primary
            | RecoveryProfile::WalletW06W10S06R4Primary
            | RecoveryProfile::WalletW06W10S06R5Replacement
            | RecoveryProfile::WalletW06W10S06R4Replacement
            | RecoveryProfile::WalletW06W10S06R5Final
            | RecoveryProfile::WalletW06W10S06R4Final
            | RecoveryProfile::WalletW06W10S09Primary
            | RecoveryProfile::WalletW06W10S09Replacement
            | RecoveryProfile::WalletW06W10S09Final
            | RecoveryProfile::WalletW06W10S09R2Primary
            | RecoveryProfile::WalletW06W10S09R2Replacement
            | RecoveryProfile::WalletW06W10S06
    ) || request.destination != records.root()
        || request.coordinator
            != profile
                .run_root()
                .join(profile.coordinator_role())
                .join("c.sock")
        || !matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
        || profile.requires_installed_receiver() != receiver_evidence.is_some()
        || receiver_evidence.is_some() != receiver_archive_opener.is_some()
        || guarded(cec_abci::local_custody::read_marker(&request.destination))?
            != Some(records.vault_id())
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let workspace = crate::protected_worker::MemoryWorkspace::new()?;
    request.kit.workspace = workspace.path().to_owned();
    let selected = ProtectedRestoreContext {
        inputs,
        destination_records: records,
        vault_id: records.vault_id(),
        identity,
        credential,
        authority_root: records.root(),
        original_owner: None,
        device: None,
        receiver_evidence,
        receiver_archive_opener,
        before_new_fence,
    };
    let (resume, _) = restore_stage(
        "RECOVERED_PHASE",
        shared_restore_phase(&request.destination),
    )?;
    let resume = resume || shared_prearchive_resume(&request.destination, &request.engine_genesis)?;
    restore_mode_with_shared_completion(
        request,
        resume,
        false,
        Some(check_store),
        Some(&selected),
        Some(retain_selection),
    )
}

pub(crate) fn restore_protected(
    request: OwnerRestoreRequest,
    custody: &crate::pndr_recovery_kit::ProtectedKitCustody<'_>,
    saved_card: &Path,
    destination_records: &crate::protected_records::SelectedRecordKey,
    resume_existing: bool,
) -> Result<OwnerRestoreReport> {
    restore_protected_mode(
        request,
        custody,
        saved_card,
        destination_records,
        resume_existing,
        false,
    )
}

/// Retain the genuine original FENCE and stop guarded. The exact destination
/// resumes through the normal protected route; no second takeover is issued.
pub(crate) fn restore_protected_to_fence(
    request: OwnerRestoreRequest,
    custody: &crate::pndr_recovery_kit::ProtectedKitCustody<'_>,
    saved_card: &Path,
    destination_records: &crate::protected_records::SelectedRecordKey,
) -> Result<OwnerRestoreReport> {
    restore_protected_mode(
        request,
        custody,
        saved_card,
        destination_records,
        false,
        true,
    )
}

/// Continue an existing authenticated guarded import to its exact original
/// FENCE. The shared engine reopens the same archive and signed history; an
/// existing takeover is adopted after verification instead of repeated.
pub(crate) fn restore_protected_existing_to_fence(
    request: OwnerRestoreRequest,
    custody: &crate::pndr_recovery_kit::ProtectedKitCustody<'_>,
    saved_card: &Path,
    destination_records: &crate::protected_records::SelectedRecordKey,
) -> Result<OwnerRestoreReport> {
    if !restore_stage(
        "PROTECTED_EXISTING_PHASE",
        protected_imported_guarded_resume(&request.destination),
    )? {
        return restore_stage(
            "PROTECTED_EXISTING_PHASE_REQUIRED",
            Err(WalletError::RecoveryGuarded),
        );
    }
    restore_protected_mode(
        request,
        custody,
        saved_card,
        destination_records,
        true,
        true,
    )
}

/// The authenticated source custody chooses its already selected protected
/// destination/coordinator pair. A path alone never admits another account.
fn check_protected_restore_pair(
    source: &Path,
    destination: &Path,
    coordinator: &Path,
) -> Result<()> {
    use cec_core::{pndr_dpos_b06_binding as b06, pndr_wallet_s01b_binding as s01b};
    if let Some(run) = cec_core::pndr_dpos_s02_binding::run_for_restored(destination) {
        return if source.as_os_str() == cec_core::pndr_dpos_s02_binding::owner_root(run).as_os_str()
            && coordinator.as_os_str() == run.join("p/c.sock").as_os_str()
        {
            Ok(())
        } else {
            Err(WalletError::RecoveryGuarded)
        };
    }
    let expected = if source.as_os_str() == Path::new(s01b::OWNER_ROOT).as_os_str() {
        (s01b::RESTORED_OWNER_ROOT, s01b::RUN_ROOT)
    } else if source.as_os_str() == Path::new(b06::OWNER_ROOT).as_os_str() {
        (b06::RESTORED_OWNER_ROOT, b06::RUN_ROOT)
    } else {
        return Err(WalletError::RecoveryGuarded);
    };
    if destination.as_os_str() != Path::new(expected.0).as_os_str()
        || coordinator.as_os_str() != Path::new(expected.1).join("p/c.sock").as_os_str()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

/// Phase DATA only, called after the exact vault marker and destination record
/// scope were authenticated. This is the existing selected setup root before
/// the recovery engine created any inputs/journal/keyring; it is not an import.
fn protected_setup_scaffold(destination: &Path) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<BTreeSet<_>>>()
        .map_err(|_| WalletError::Io)?;
    Ok(names == BTreeSet::from([std::ffi::OsString::from(cec_abci::local_custody::MARKER)]))
}

/// Exact interrupted B06 SavedKit phase before coordinator rebind and history
/// creation. The caller has authenticated the original custody/account pair;
/// this DATA classifier cannot authorize an import or a writer reopen.
fn protected_b06_prearchive_resume(destination: &Path, engine_genesis: &Path) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<BTreeSet<_>>>()
        .map_err(|_| WalletError::Io)?;
    if names
        != BTreeSet::from([
            std::ffi::OsString::from(cec_abci::local_custody::MARKER),
            std::ffi::OsString::from("engine-genesis.json"),
        ])
    {
        return Ok(false);
    }
    if guarded(cec_abci::local_custody::read_marker(destination))?.is_none() {
        return Err(WalletError::RecoveryGuarded);
    }
    let retained = read_physical(&destination.join("engine-genesis.json"), 32 * 1024 * 1024)?;
    let selected = read(engine_genesis, 32 * 1024 * 1024)?;
    if retained.as_slice() != selected.as_slice() {
        return Err(WalletError::Network);
    }
    Ok(true)
}

fn protected_restore_pages(pages: &Path) -> Result<()> {
    match fs::symlink_metadata(pages) {
        Ok(_) => crate::pndr_owner_setup::private_directory(pages),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => directory_physical(pages),
        Err(_) => Err(WalletError::Permissions),
    }
}

/// Phase DATA only. Actual original custody, fresh signed services, exact writer
/// and a clean authenticated financial/view reopen are independently required.
fn protected_completed_restore(destination: &Path) -> Result<bool> {
    if !retained_restore_complete(destination)? {
        return Ok(false);
    }
    let keyring = destination.join("reconstruction/restored/keyring");
    for marker in [
        crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER,
        crate::pndr_owner_handoff::INCOMPLETE_MARKER,
    ] {
        match fs::symlink_metadata(keyring.join(marker)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(WalletError::RecoveryGuarded),
        }
    }
    Ok(true)
}

fn coordinator_rebind_body(
    inputs: &Path,
    inline_factors: bool,
    read: impl Fn(&Path, usize) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(if inline_factors {
        b"PNDRW09REBIND\x01".to_vec()
    } else {
        Vec::new()
    });
    for (path, max) in [
        (inputs.join("original"), 160),
        (inputs.join("software-backend"), 234),
        (inputs.join("service-recovery"), 16384),
    ] {
        if inline_factors {
            let bytes = read(&path, max)?;
            let length = u32::try_from(bytes.len()).map_err(|_| WalletError::Limit)?;
            body.extend(length.to_be_bytes());
            body.extend_from_slice(&bytes);
        } else {
            let bytes = path.as_os_str().as_encoded_bytes();
            let length = u32::try_from(bytes.len()).map_err(|_| WalletError::Limit)?;
            body.extend(length.to_be_bytes());
            body.extend(bytes);
        }
    }
    Ok(body)
}

fn restore_protected_mode(
    mut request: OwnerRestoreRequest,
    custody: &crate::pndr_recovery_kit::ProtectedKitCustody<'_>,
    saved_card: &Path,
    destination_records: &crate::protected_records::SelectedRecordKey,
    resume_existing: bool,
    stop_after_fence: bool,
) -> Result<OwnerRestoreReport> {
    if check_protected_restore_pair(
        custody.authority_root,
        &request.destination,
        &request.coordinator,
    )
    .is_err()
        || request.kit.trust != *custody.trust
        || !matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
    {
        return restore_stage(
            "PROTECTED_REQUEST_SELECTION",
            Err(WalletError::RecoveryGuarded),
        );
    }
    if custody.vault_id == [0; 32]
        || restore_stage(
            "PROTECTED_DESTINATION_MARKER",
            guarded(cec_abci::local_custody::read_marker(&request.destination)),
        )? != Some(custody.vault_id)
        || !custody.records.same_account_scope(destination_records)
    {
        return restore_stage("PROTECTED_ACCOUNT_SCOPE", Err(WalletError::RecoveryGuarded));
    }
    restore_stage(
        "PROTECTED_RECORD_PATH",
        crate::private_authority_store::AuthorityProtection::validate_path(
            destination_records,
            &request.destination.join("custody-admission"),
            1,
        )
        .map_err(|_| WalletError::RecoveryGuarded),
    )?;
    let resume_engine = if resume_existing
        && (custody.authority_root.as_os_str()
            == Path::new(cec_core::pndr_dpos_b06_binding::OWNER_ROOT).as_os_str()
            || cec_core::pndr_dpos_s02_binding::run_for_restored(&request.destination).is_some())
        && restore_stage(
            "PROTECTED_SETUP_SCAFFOLD",
            protected_setup_scaffold(&request.destination),
        )? {
        // Existing authenticated setup root, same operation and marker. The
        // lower engine has never started, so enter its first phase without
        // deleting/recreating the root or pretending an imported journal exists.
        false
    } else {
        resume_existing
    };
    // Authenticate actual saved artifacts before touching the destination.
    let inputs = restore_stage(
        "PROTECTED_SAVED_MATERIALIZE",
        SoftwareRecoveryKitV1::materialize_protected(
            custody,
            &request.kit.worker,
            &request.kit.kit,
            saved_card,
        ),
    )?;
    let workspace = restore_stage(
        "PROTECTED_MEMORY_WORKSPACE",
        crate::protected_worker::MemoryWorkspace::new(),
    )?;
    request.kit.workspace = workspace.path().to_owned();
    let selected = ProtectedRestoreContext {
        inputs: &inputs,
        destination_records,
        vault_id: custody.vault_id,
        identity: custody.identity,
        credential: custody.credential,
        authority_root: custody.authority_root,
        original_owner: Some(custody.expected.owner),
        device: None,
        receiver_evidence: None,
        receiver_archive_opener: None,
        before_new_fence: None,
    };
    restore_stage(
        "PROTECTED_SHARED_ENGINE",
        restore_mode(
            request,
            resume_engine,
            stop_after_fence,
            None,
            Some(&selected),
        ),
    )
}

/// Phase routing DATA only: exact original kit, current signed publication,
/// archive grammar, audits and supplied identity remain independently required.
pub(crate) fn protected_imported_guarded_resume(destination: &Path) -> Result<bool> {
    if ![
        cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT,
        cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT,
    ]
    .into_iter()
    .any(|root| destination.as_os_str() == Path::new(root).as_os_str())
    {
        return Err(WalletError::RecoveryGuarded);
    }
    shared_restore_has_guard(destination)
}

fn shared_restore_has_guard(destination: &Path) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(destination)?;
    if destination
        .join("restore-complete")
        .try_exists()
        .map_err(|_| WalletError::Io)?
        || destination
            .join("writer-context")
            .try_exists()
            .map_err(|_| WalletError::Io)?
    {
        return Ok(false);
    }
    if !retained_restore_guard(destination)? {
        return Ok(false);
    }
    let keyring = destination.join("reconstruction/restored/keyring");
    // A historical route enters only with its original guarded marker.
    guarded(OpenedJointHead::validate_recovery_guard(&keyring))?;
    Ok(true)
}

const RESTORE_COMPLETE: &[u8] = b"CEC-S26-RESTORED-REOPENED\n";

fn retained_restore_complete(destination: &Path) -> Result<bool> {
    let path = destination.join("restore-complete");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(WalletError::Permissions),
        Ok(_) if read_physical(&path, RESTORE_COMPLETE.len())?.as_slice() == RESTORE_COMPLETE => {
            Ok(true)
        }
        Ok(_) => Err(WalletError::RecoveryGuarded),
    }
}

pub(crate) fn shared_restore_finished(destination: &Path) -> Result<bool> {
    Ok(retained_restore_complete(destination)? && !retained_restore_guard(destination)?)
}

/// The local marker only selects an exact replay route. The original signed
/// operation, archive or attached writer state must be authenticated below.
fn shared_restore_phase(destination: &Path) -> Result<(bool, bool)> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let guard = retained_restore_guard(destination)?;
    let complete = retained_restore_complete(destination)?;
    if !guard && !complete {
        return Ok((false, false));
    }
    let keyring = destination.join("reconstruction/restored/keyring");
    if OpenedJointHead::validate_enrolled_publication_marker(&keyring).is_ok() {
        return Ok((true, true));
    }
    if complete {
        return Err(WalletError::RecoveryGuarded);
    }
    guarded(OpenedJointHead::validate_recovery_guard(&keyring))?;
    Ok((true, false))
}

/// Exact interrupted preparation before an archive or native keyring exists.
/// This classifies local DATA only. The checked original engine and exact
/// signed device decision are independently required by the restore route.
fn shared_prearchive_resume(destination: &Path, engine_genesis: &Path) -> Result<bool> {
    Ok(shared_prearchive_phase(
        destination,
        engine_genesis,
        is_recovered_master_destination(destination),
    )?
    .is_some())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SharedPrearchivePhase {
    BeforeHistory,
    EmptyHistory,
}

// Scope is selected only by the exact recovered-master destination predicate.
// The owning caller has already authenticated the original protected pending
// operation; these filesystem facts only choose its interrupted phase.
fn shared_prearchive_phase(
    destination: &Path,
    engine_genesis: &Path,
    recovered_master: bool,
) -> Result<Option<SharedPrearchivePhase>> {
    crate::pndr_owner_setup::private_directory(destination)?;
    let names = fs::read_dir(destination)
        .map_err(|_| WalletError::Io)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<BTreeSet<_>>>()
        .map_err(|_| WalletError::Io)?;
    let mut expected = [
        cec_abci::local_custody::MARKER,
        "engine-genesis.json",
        "history-cache",
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect::<BTreeSet<_>>();
    let before_history =
        recovered_master && !names.contains(&std::ffi::OsString::from("history-cache"));
    if before_history {
        expected.remove(&std::ffi::OsString::from("history-cache"));
    }
    if recovered_master {
        expected.insert("recovered-owner-pending".into());
        expected.insert("recovered-owner-pending.authority-lock".into());
        if !before_history && names.contains(&std::ffi::OsString::from("reconstruction")) {
            expected.insert("reconstruction".into());
        }
    }
    if crate::receiver_endpoint::installed_recovery_endpoint(destination).is_some() {
        expected.insert(crate::receiver_endpoint::NAME.into());
        expected.insert(format!("{}.authority-lock", crate::receiver_endpoint::NAME).into());
    }
    // A later attached owner is not a prearchive candidate. Classify the exact
    // top-level shape before checking the marker-only reconstruction contents.
    if names != expected {
        return Ok(None);
    }
    if recovered_master && names.contains(&std::ffi::OsString::from("reconstruction")) {
        let reconstruction = destination.join("reconstruction");
        crate::pndr_owner_setup::private_directory(&reconstruction)?;
        let entries = fs::read_dir(&reconstruction)
            .map_err(|_| WalletError::Io)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()
            .map_err(|_| WalletError::Io)?;
        if entries != BTreeSet::from([std::ffi::OsString::from(cec_abci::local_custody::MARKER)])
            || guarded(cec_abci::local_custody::read_marker(&reconstruction))?
                != guarded(cec_abci::local_custody::read_marker(destination))?
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    if guarded(cec_abci::local_custody::read_marker(destination))?.is_none() {
        return Err(WalletError::RecoveryGuarded);
    }
    if !before_history {
        let history = destination.join("history-cache");
        crate::pndr_owner_setup::private_directory(&history)?;
        if fs::read_dir(&history)
            .map_err(|_| WalletError::Io)?
            .next()
            .transpose()
            .map_err(|_| WalletError::Io)?
            .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    let retained = read_physical(&destination.join("engine-genesis.json"), 32 * 1024 * 1024)?;
    let selected = read(engine_genesis, 32 * 1024 * 1024)?;
    if retained.as_slice() != selected.as_slice() {
        return Err(WalletError::Network);
    }
    Ok(Some(if before_history {
        SharedPrearchivePhase::BeforeHistory
    } else {
        SharedPrearchivePhase::EmptyHistory
    }))
}

fn retained_restore_guard(destination: &Path) -> Result<bool> {
    let keyring = destination.join("reconstruction/restored/keyring");
    if !keyring.try_exists().map_err(|_| WalletError::Io)? {
        return Ok(false);
    }
    crate::pndr_owner_setup::private_directory(&keyring)?;
    let guard = keyring.join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER);
    match fs::symlink_metadata(&guard) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(WalletError::Permissions),
        Ok(_) => (),
    }
    // This is read-only phase DATA. Check the actual no-follow file rather
    // than entering a legacy reader beneath the selected custody marker.
    safe_physical(&guard)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&guard)
        .map_err(|_| WalletError::Permissions)?;
    let metadata = file.metadata().map_err(|_| WalletError::Permissions)?;
    let expected = b"CEC-OWNER-RESTORE-INCOMPLETE\n";
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() != expected.len() as u64
    {
        return Err(WalletError::Permissions);
    }
    let mut bytes = [0; 29];
    file.read_exact(&mut bytes)
        .map_err(|_| WalletError::Permissions)?;
    let mut extra = [0];
    if bytes != *expected || file.read(&mut extra).map_err(|_| WalletError::Io)? != 0 {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(true)
}

fn retained_restore_record(
    path: &Path,
    raw: &[u8],
    max: usize,
    protected: Option<&ProtectedRestoreContext<'_>>,
) -> Result<()> {
    match protected {
        None => retain_exact(path, raw),
        Some(selected) => crate::private_authority_store::accept_protected(
            path,
            raw,
            max,
            selected.destination_records,
            |prior| {
                if prior.is_some_and(|old| old != raw) {
                    return Err(std::io::Error::other("PROTECTED_RESTORE_RECORD_REFUSED"));
                }
                Ok(())
            },
        )
        .map_err(|_| WalletError::RecoveryGuarded),
    }
}
fn retain_selected_original_inputs(
    selected: &ProtectedRestoreContext<'_>,
    owner_root: &Path,
) -> Result<BTreeSet<PathBuf>> {
    let mut encrypted_paths = BTreeSet::new();
    for entry in fs::read_dir(selected.inputs.path()).map_err(|_| WalletError::Io)? {
        let entry = entry.map_err(|_| WalletError::Io)?;
        if entry.file_name() == "kit-materialized" {
            continue;
        }
        let path = owner_root.join(entry.file_name());
        let max = protected_restore_input_bound(&entry.file_name())?;
        retained_restore_record(
            &path,
            &read_physical(&entry.path(), max)?,
            max,
            Some(selected),
        )?;
        encrypted_paths.insert(path);
    }
    Ok(encrypted_paths)
}

fn protected_restore_input_bound(name: &std::ffi::OsStr) -> Result<usize> {
    Ok(match name.to_str().ok_or(WalletError::Permissions)? {
        "original" => 160,
        "software-backend" => 234,
        "enrollment" | "service-recovery" => 16384,
        "receive-discovery" | "change-discovery" => 4096,
        "history-trust" => MAX_HISTORY_SOURCE_BYTES,
        "receive-key-cipher"
        | "change-key-cipher"
        | "owner-bootstrap"
        | "request-bootstrap"
        | "replacement-bootstrap" => 65536,
        _ => return Err(WalletError::Artifact),
    })
}

fn check_selected_original_inputs(
    selected: &ProtectedRestoreContext<'_>,
    owner_root: &Path,
) -> Result<()> {
    for entry in fs::read_dir(selected.inputs.path()).map_err(|_| WalletError::Io)? {
        let entry = entry.map_err(|_| WalletError::Io)?;
        if entry.file_name() == "kit-materialized" {
            continue;
        }
        let max = protected_restore_input_bound(&entry.file_name())?;
        if read_restore_record(&owner_root.join(entry.file_name()), max, Some(selected))?.as_slice()
            != read_physical(&entry.path(), max)?.as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}

fn read_restore_record(
    path: &Path,
    max: usize,
    protected: Option<&ProtectedRestoreContext<'_>>,
) -> Result<Zeroizing<Vec<u8>>> {
    match protected {
        None => read(path, max),
        Some(selected) => crate::private_authority_store::read_selected_protected(
            path,
            max,
            selected.destination_records,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?
        .map(Zeroizing::new)
        .ok_or(WalletError::RecoveryGuarded),
    }
}

/// Restore and close/reopen using only original retained kit and declared real
/// services. Errors preserve private captures and partial guarded destinations.
pub fn restore(request: OwnerRestoreRequest) -> Result<OwnerRestoreReport> {
    restore_mode(request, false, false, None, None)
}

/// Reconcile the same destination after its first post-takeover history
/// publication was interrupted, before public-history setup started, or at the
/// exact original I5 imported-but-guarded phase before a verified takeover.
/// The exact retained I5 owner may also finish an already-published same-epoch
/// restoration after authenticating its saved FENCE and complete current history.
/// It never repeats an existing FENCE, initializes another archive/wallet over
/// retained state, or accepts a lost-device path or latest target.
/// `kit.workspace` must name a new absent owner-private checking workspace.
pub fn resume(request: OwnerRestoreRequest) -> Result<OwnerRestoreReport> {
    restore_mode(request, true, false, None, None)
}

/// A bounded P10 interruption seam: authenticate/import the original archive,
/// execute and retain the genuine same-pair FENCE, and stop with the recovery
/// guard still present. Only `resume` can complete the same destination. This
/// function never reports a disk-reopened or financially ready owner.
pub fn restore_to_fence(request: OwnerRestoreRequest) -> Result<OwnerRestoreReport> {
    restore_mode(request, false, true, None, None)
}

/// Resume the same current NAM destination and stop at its retained genuine
/// FENCE with the ordinary-runtime guard intact. Never creates a second takeover.
pub fn resume_to_fence(request: OwnerRestoreRequest) -> Result<OwnerRestoreReport> {
    if request.destination.as_os_str()
        != Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT).as_os_str()
        && !RecoveryProfile::from_destination(&request.destination)
            .is_ok_and(|p| p.full_discovery())
    {
        return Err(WalletError::Network);
    }
    restore_mode(request, true, true, None, None)
}

/// Resume only the exact P10 guarded import, then stop after its single genuine
/// FENCE. A local marker never grants a writer; all ordinary authentication and
/// full native/private replay run before takeover, and the guard remains set.
pub(crate) fn resume_p10_imported_to_fence(
    request: OwnerRestoreRequest,
) -> Result<OwnerRestoreReport> {
    resume_recovery_imported_to_fence(request, RecoveryProfile::ReserveP10)
}
pub(crate) fn resume_p11_imported_to_fence(
    request: OwnerRestoreRequest,
) -> Result<OwnerRestoreReport> {
    resume_recovery_imported_to_fence(request, RecoveryProfile::ShareP11)
}
fn resume_recovery_imported_to_fence(
    request: OwnerRestoreRequest,
    profile: RecoveryProfile<'_>,
) -> Result<OwnerRestoreReport> {
    if request.coordinator.as_os_str()
        != profile
            .run_root()
            .join(profile.coordinator_role())
            .join("c.sock")
            .as_os_str()
        || request.destination.as_os_str() != profile.restored_root().as_os_str()
        || !matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
        || !recovery_imported_guarded_resume(&request.destination)?
    {
        return Err(WalletError::RecoveryGuarded);
    }
    restore_mode(request, true, true, None, None)
}

/// Trusted package adapter only. The selected leaf is checked while the
/// recovered store is held, before readiness and again after real disk reopen.
pub(crate) fn restore_w03_selected(
    request: OwnerRestoreRequest,
    resume_existing: bool,
    check: &mut dyn FnMut(&mut WalletStore) -> Result<()>,
) -> Result<OwnerRestoreReport> {
    if !RecoveryProfile::from_destination(&request.destination)?.is_wallet_w03_s07() {
        return Err(WalletError::RecoveryGuarded);
    }
    restore_mode(request, resume_existing, false, Some(check), None)
}

/// S08 authenticated package adapter. Native FENCE, audits and disk reopen
/// remain the original engine's responsibility; the package supplies no authority.
pub(crate) fn restore_swaps_s08_selected(
    request: OwnerRestoreRequest,
    resume_existing: bool,
    check: &mut dyn FnMut(&mut WalletStore) -> Result<()>,
) -> Result<OwnerRestoreReport> {
    if RecoveryProfile::from_destination(&request.destination)? != RecoveryProfile::SwapsS08 {
        return Err(WalletError::RecoveryGuarded);
    }
    restore_mode(request, resume_existing, false, Some(check), None)
}

fn restore_mode(
    request: OwnerRestoreRequest,
    resume_existing: bool,
    stop_after_fence: bool,
    selected_check: Option<&mut dyn FnMut(&mut WalletStore) -> Result<()>>,
    protected: Option<&ProtectedRestoreContext<'_>>,
) -> Result<OwnerRestoreReport> {
    restore_mode_with_shared_completion(
        request,
        resume_existing,
        stop_after_fence,
        selected_check,
        protected,
        None,
    )
}

fn restore_mode_with_shared_completion(
    request: OwnerRestoreRequest,
    resume_existing: bool,
    stop_after_fence: bool,
    mut selected_check: Option<&mut dyn FnMut(&mut WalletStore) -> Result<()>>,
    protected: Option<&ProtectedRestoreContext<'_>>,
    retain_shared_selection: Option<&mut dyn FnMut(&OwnerRestoreReport) -> Result<()>>,
) -> Result<OwnerRestoreReport> {
    if protected.is_none() {
        crate::secret_store::refuse_managed(&request.destination)?;
        crate::secret_store::refuse_managed(&request.kit.workspace)?;
    } else {
        restore_stage(
            "PROTECTED_SHARED_MEMORY_WORKSPACE",
            crate::protected_worker::require_tmpfs(&request.kit.workspace),
        )?;
    }
    // Only the typed selected route admits these exact destination/scratch
    // paths. Old file APIs still refuse new-format state before any effects.
    if protected.is_none()
        && ([
            cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT,
        ]
        .into_iter()
        .any(|root| request.destination.as_os_str() == Path::new(root).as_os_str())
            || cec_core::pndr_dpos_s02_binding::run_for_restored(&request.destination).is_some())
    {
        return restore_stage("RESTORE_EARLY_GUARD", Err(WalletError::RecoveryGuarded));
    }
    let selected_path = |path: &Path| {
        protected.is_some_and(|selected| {
            path.starts_with(&request.destination)
                || path.starts_with(&request.kit.workspace)
                || path.starts_with(selected.inputs.path())
        })
    };
    let read = |path: &Path, max: usize| {
        if selected_path(path) {
            read_physical(path, max)
        } else {
            read(path, max)
        }
    };
    let directory = |path: &Path| {
        if selected_path(path) {
            directory_physical(path)
        } else {
            directory(path)
        }
    };
    let write = |path: &Path, bytes: &[u8]| {
        if selected_path(path) {
            write_physical(path, bytes)
        } else {
            write(path, bytes)
        }
    };
    let retain_exact = |path: &Path, bytes: &[u8]| -> Result<()> {
        if !selected_path(path) {
            return retain_exact(path, bytes);
        }
        match fs::symlink_metadata(path) {
            Ok(_) if read_physical(path, bytes.len())?.as_slice() == bytes => Ok(()),
            Ok(_) => Err(WalletError::JournalRollback),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                write_physical(path, bytes)
            }
            Err(_) => Err(WalletError::Io),
        }
    };
    // Finite invocation watchdog only; signed service horizons and original
    // financial clocks remain independently checked throughout restoration.
    let device = protected.and_then(|selected| selected.device.as_ref());
    let shared = device.is_some();
    let recovered_master = is_recovered_master_destination(&request.destination);
    if recovered_master && (protected.is_none() || device.is_some()) {
        return Err(WalletError::RecoveryGuarded);
    }
    if (cec_core::pndr_wallet_s08_binding::is_destination(&request.destination)
        || cec_core::pndr_wallet_w06_s09_binding::is_shared_destination(&request.destination))
        != shared
    {
        return restore_stage("RESTORE_EARLY_GUARD", Err(WalletError::RecoveryGuarded));
    }
    let recovery_destination = RecoveryProfile::from_destination(&request.destination)
        .ok()
        .filter(|profile| {
            request.coordinator.as_os_str()
                == profile
                    .run_root()
                    .join(profile.coordinator_role())
                    .join("c.sock")
                    .as_os_str()
        });
    let selected_w03 = recovery_destination.is_some_and(|profile| profile.is_wallet_w03_s07());
    let selected_s08 = recovery_destination == Some(RecoveryProfile::SwapsS08);
    // Original-vault SavedKit custody is independent of the master route.
    // Its source-denied provider uses the same existing byte wire.
    let protected_original = recovery_destination
        .is_some_and(|profile| profile == RecoveryProfile::DposB06 || profile.is_dpos_s02())
        && protected.is_some_and(|selected| {
            selected.device.is_none()
                && check_protected_restore_pair(
                    selected.authority_root,
                    &request.destination,
                    &request.coordinator,
                )
                .is_ok()
        });
    let selected_required = shared || recovered_master || selected_w03;
    if (selected_required && selected_check.is_none())
        || (selected_check.is_some() && !selected_required && !selected_s08)
    {
        return restore_stage("RESTORE_EARLY_GUARD", Err(WalletError::RecoveryGuarded));
    }
    let nam_destination = request.destination.as_os_str()
        == Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT).as_os_str()
        && request.coordinator.as_os_str()
            == Path::new(cec_core::pndr_nam_binding::RUN_ROOT)
                .join("recovery/q/c.sock")
                .as_os_str();
    if matches!(request.archive_codec, ArchiveCodecSettings::S28LocalV1) && !nam_destination {
        return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
    }
    if matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
        && recovery_destination.is_none()
        && !shared
    {
        let root = Path::new(I5_RESTORE_ROOT);
        if !request.destination.starts_with(root)
            || request.destination == root
            || !["p", "q", "r"]
                .iter()
                .any(|role| request.coordinator == root.join(role).join("c.sock"))
        {
            return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
        }
    }
    if request.timeout_seconds == 0 || request.timeout_seconds > 7200 {
        return restore_stage("RESTORE_EARLY_LIMIT", Err(WalletError::Limit));
    }
    // The optional Tor carrier cannot silently fall back to this local adapter.
    if request.kit.trust.transport != TransportMode::Off {
        return restore_stage("RESTORE_EARLY_GUARD", Err(WalletError::RecoveryGuarded));
    }
    let deadline = Instant::now() + Duration::from_secs(request.timeout_seconds);
    let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let original = Original(request.kit.trust.original);
    if resume_existing {
        restore_stage(
            "PROTECTED_RESUME_DESTINATION",
            crate::pndr_owner_setup::private_directory(&request.destination),
        )?;
    } else if protected.is_some() {
        crate::pndr_owner_setup::private_directory(&request.destination)?;
        let entries = fs::read_dir(&request.destination)
            .map_err(|_| WalletError::Io)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()
            .map_err(|_| WalletError::Io)?;
        let mut expected =
            BTreeSet::from([std::ffi::OsString::from(cec_abci::local_custody::MARKER)]);
        if recovered_master {
            expected.insert("recovered-owner-pending".into());
            expected.insert("recovered-owner-pending.authority-lock".into());
        }
        if crate::receiver_endpoint::selected(&request.destination) {
            // Native recovery/handoff retained the independently authenticated
            // cold prerequisite before entering the restore engine. A pending
            // evidence candidate is not a selected floor and remains refused.
            expected.insert(crate::receiver_endpoint::NAME.into());
            expected.insert(format!("{}.authority-lock", crate::receiver_endpoint::NAME).into());
        }
        if entries != expected {
            return restore_stage("RESTORE_EARLY_GUARD", Err(WalletError::RecoveryGuarded));
        }
    } else {
        directory(&request.destination)?;
    }
    // The observed early failure left exactly these two entries, before any
    // cache, quarantine, writer context or FENCE could be created by this path.
    // The separately recognized imported phase is still untrusted DATA. Other
    // partial states keep the existing exact-writer resume contract.
    let protected_prearchive = protected_original
        && resume_existing
        && protected_b06_prearchive_resume(&request.destination, &request.engine_genesis)?;
    let shared_prearchive_phase =
        if (shared || recovered_master || protected_original) && resume_existing {
            shared_prearchive_phase(
                &request.destination,
                &request.engine_genesis,
                recovered_master,
            )?
        } else {
            None
        };
    let shared_prearchive = shared_prearchive_phase.is_some();
    let resume_pre_history =
        resume_existing && protected.is_none() && pre_history_resume(&request.destination)?;
    let resume_empty_archive = resume_existing
        && protected.is_none()
        && !resume_pre_history
        && recovery_destination.is_some_and(|profile| profile.is_dpos_recovery())
        && empty_archive_resume(&request.destination)?;
    let resume_pre_archive_observer = resume_existing
        && !resume_pre_history
        && !resume_empty_archive
        && recovery_destination.is_some_and(|profile| profile.is_wallet_w03_s07())
        && w03_pre_archive_observer_resume(&request.destination)?;
    let resume_before_import = protected_prearchive
        || shared_prearchive
        || resume_pre_history
        || resume_empty_archive
        || resume_pre_archive_observer;
    let s06_guarded_resume = if protected.is_some() && resume_existing {
        // This is only phase routing. Fresh signed discovery below authenticates
        // either the original publication or its exact existing FENCE, including
        // a lost reply before the certificate could be retained locally.
        restore_stage(
            "PROTECTED_SHARED_GUARDED_PHASE",
            if shared {
                shared_restore_phase(&request.destination)
                    .map(|(resume, attached)| resume && !attached)
            } else {
                if recovered_master {
                    shared_restore_phase(&request.destination)
                        .map(|(resume, attached)| resume && !attached)
                } else {
                    protected_imported_guarded_resume(&request.destination)
                }
            },
        )?
    } else {
        resume_existing
            && !resume_before_import
            && recovery_destination.is_some_and(|profile| profile.is_dpos_recovery())
            && s06_imported_fence_resume(&request.destination)?
    };
    let resume_imported_guarded = if protected.is_some() && resume_existing {
        restore_stage(
            "PROTECTED_SHARED_IMPORTED_PHASE",
            if shared {
                shared_restore_phase(&request.destination)
                    .map(|(resume, attached)| resume && !attached)
            } else if recovered_master {
                shared_restore_phase(&request.destination)
                    .map(|(resume, attached)| resume && !attached)
            } else {
                protected_imported_guarded_resume(&request.destination)
            },
        )?
    } else {
        s06_guarded_resume
            || resume_existing
                && !resume_before_import
                && if nam_destination {
                    nam_imported_guarded_resume(&request.destination)?
                } else if matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
                    && recovery_destination.is_some()
                {
                    recovery_imported_guarded_resume(&request.destination)?
                } else if matches!(request.archive_codec, ArchiveCodecSettings::DposI5LocalV1) {
                    imported_guarded_resume(&request.destination)?
                } else {
                    false
                }
    };
    let resume_writer = resume_existing && !resume_before_import && !resume_imported_guarded;
    if resume_imported_guarded && recovery_destination.is_none() && !nam_destination && !shared {
        let root = Path::new(I5_RESTORE_ROOT);
        if request.destination != root.join("recovery/r")
            || request.coordinator != root.join("r/c.sock")
        {
            return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
        }
    }
    let imported_replay_pages = if s06_guarded_resume {
        Some(restore_stage(
            "PROTECTED_RESUME_REPLAY_PAGES",
            s06_replay_pages(&request.destination, false),
        )?)
    } else if resume_imported_guarded && protected.is_none() {
        Some(imported_guarded_replay_pages(&request.destination)?)
    } else {
        None
    };
    let inputs = protected.map_or_else(
        || request.destination.join("original-inputs"),
        |selected| selected.inputs.path().to_owned(),
    );
    let card = request.kit.trust.clone();
    // Construct the import request without exposing raw factor material.
    let imported = if protected.is_some() {
        crate::pndr_recovery_kit::KitArtifact {
            path: inputs.clone(),
        }
    } else {
        let imported = SoftwareRecoveryKitV1::materialize(&KitImportRequest {
            check: KitCheckRequest {
                trust: request.kit.trust.clone(),
                factor: match &request.kit.factor {
                    RecoveryFactor::SoftwareRecoveryKitV1 => RecoveryFactor::SoftwareRecoveryKitV1,
                    RecoveryFactor::LoginOnly => RecoveryFactor::LoginOnly,
                    RecoveryFactor::Unsupported => RecoveryFactor::Unsupported,
                },
                kit: request.kit.kit.clone(),
                worker: ArchiveWorkerPin {
                    path: request.kit.worker.path.clone(),
                    sha256: request.kit.worker.sha256,
                },
                workspace: request.kit.workspace.clone(),
            },
            destination: if resume_existing {
                request.kit.workspace.join("original-inputs-readback")
            } else {
                inputs.clone()
            },
        })?;
        if resume_existing {
            // The actual exported/reselected original kit is checked afresh above.
            // Existing imported factors must be the exact same original inputs;
            // a caller cannot substitute a current keyring or a replacement factor.
            same_original_inputs(&imported.path, &inputs)?;
        }
        imported
    };
    let original_history_bytes = restore_stage(
        "PROTECTED_ORIGINAL_HISTORY_READ",
        read(
            &imported.path.join("history-trust"),
            MAX_HISTORY_SOURCE_BYTES,
        ),
    )?;
    let current_history = restore_stage(
        "PROTECTED_ORIGINAL_HISTORY",
        CurrentHistorySourceV2::decode(&original_history_bytes, &original.0),
    )?;
    let nam = current_history.profile == "nam-local-v1";
    let s12 = current_history.profile == "nam-s12-local-v1";
    let s08 = current_history.profile == cec_core::pndr_wallet_s08_binding::PROFILE;
    let w06_s09 = cec_core::pndr_wallet_w06_s09_binding::for_profile(&current_history.profile);
    if s08 != (shared && w06_s09.is_none()) {
        return restore_stage("RESTORE_SHARED_PROFILE", Err(WalletError::Network));
    }
    let wallet_gui_s25 = current_history.profile == cec_core::pndr_wallet_gui_s25_binding::PROFILE;
    let b04 = current_history.profile == cec_core::pndr_dpos_b04_binding::PROFILE;
    let b06 = current_history.profile == cec_core::pndr_dpos_b06_binding::PROFILE;
    let dpos_s02 = current_history.profile == cec_core::pndr_dpos_s02_binding::PROFILE;
    let protected_wallet = current_history.profile == "swaps-s18-local-v1"
        || b04
        || b06
        || dpos_s02
        || w06_s09.is_some()
        || s08
        || current_history.profile == cec_core::pndr_wallet_s09_binding::PROFILE
        || current_history.profile == cec_core::pndr_wallet_s10_binding::PROFILE
        || current_history.profile == cec_core::pndr_wallet_s05b_binding::PROFILE
        || current_history.profile == cec_core::pndr_wallet_gui_s11_binding::PROFILE
        || wallet_gui_s25
        || current_history.profile == cec_core::pndr_wallet_w06_s06_binding::PROFILE
        || cec_core::pndr_wallet_w06_s06_r2_binding::for_profile(&current_history.profile)
            .is_some()
        || matches!(
            current_history.profile.as_str(),
            "wallet-w04-w05-s01b-local-v1" | "wallet-w04-w05-s02-local-v1"
        );
    if protected_wallet != protected.is_some() {
        return restore_stage("RESTORE_EARLY_GUARD", Err(WalletError::RecoveryGuarded));
    }
    let s06 = current_history.profile == "dpos-s06-local-v3" || protected_wallet;
    let swaps_s04 = current_history.profile == "swaps-s04-local-v1";
    let swaps_s05 = current_history.profile == "swaps-s05-local-v1";
    let swaps_s18 = current_history.profile == "swaps-s18-local-v1";
    let swaps_s08 = current_history.profile == "swaps-s08-local-v1";
    let swaps_s07 = current_history.profile == "swaps-s07-local-v1";
    let swaps_s06 = current_history.profile == "swaps-s06-local-v1";
    if swaps_s18 != recovery_destination.is_some_and(|p| p.is_swaps_s18())
        || swaps_s08 != recovery_destination.is_some_and(|p| p.is_swaps_s08())
        || swaps_s07 != recovery_destination.is_some_and(|p| p.is_swaps_s07())
        || swaps_s06 != recovery_destination.is_some_and(|p| p.is_swaps_s06())
        || swaps_s05 != recovery_destination.is_some_and(|p| p.is_swaps_s05())
        || swaps_s04 != recovery_destination.is_some_and(|p| p.is_swaps_s04())
        || s12 != recovery_destination.is_some_and(|p| p.is_nam_s12())
        || (!shared && s06 != recovery_destination.is_some_and(|p| p.is_dpos_recovery()))
        || wallet_gui_s25 != (recovery_destination == Some(RecoveryProfile::WalletGuiS25))
        || b04 != recovery_destination.is_some_and(|p| p == RecoveryProfile::DposB04)
        || b06 != recovery_destination.is_some_and(|p| p == RecoveryProfile::DposB06)
        || dpos_s02 != recovery_destination.is_some_and(RecoveryProfile::is_dpos_s02)
        || dpos_s02 && !protected_original
        || nam != nam_destination
        || !matches!(
            (nam, request.archive_codec),
            (true, ArchiveCodecSettings::S28LocalV1) | (false, ArchiveCodecSettings::DposI5LocalV1)
        )
    {
        return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
    }
    if nam {
        if !cfg!(feature = "pndr-local-network-candidate") {
            return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
        }
        let saved = NamHistorySourceV1::decode(
            &read(
                &imported.path.join("history-trust"),
                MAX_HISTORY_SOURCE_BYTES,
            )?,
            &original.0,
        )?;
        let binding =
            cec_core::pndr_nam_binding::verify(&saved.binding).map_err(|_| WalletError::Network)?;
        if saved.history_helper_path != request.history_helper.path
            || saved.history_helper_sha256_hex != hex::encode(request.history_helper.sha256)
        {
            return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
        }
        for (role, selected) in [
            ("archive", &request.kit.worker),
            ("verifier", &request.archive_verifier),
            ("envelope", &request.envelope_worker),
            ("provider", &request.provider_worker),
        ] {
            let expected = &binding.workers[role];
            if selected.path != expected.path || selected.sha256 != expected.sha256 {
                return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
            }
        }
    }
    let recovery_profile =
        if shared || s12 || s06 || swaps_s04 || swaps_s05 || swaps_s06 || swaps_s08 || swaps_s07 {
            recovery_destination
        } else {
            RecoveryProfile::from_history(&current_history.profile)
        };
    let recovery = shared || recovery_profile.is_some();
    let staking_recovery = recovery
        && !s12
        && !s06
        && !swaps_s04
        && !swaps_s05
        && !swaps_s06
        && !swaps_s08
        && !swaps_s07;
    let p11 = recovery_profile == Some(RecoveryProfile::ShareP11);
    if (stop_after_fence && !recovery && !nam) || recovery_profile != recovery_destination {
        return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
    }
    if shared {
        let saved = decode_protected_wallet_history(&original_history_bytes, &original.0)?;
        if saved.history_helper_path != request.history_helper.path
            || saved.history_helper_sha256_hex != hex::encode(request.history_helper.sha256)
        {
            return restore_stage("SHARED_HISTORY_HELPER", Err(WalletError::Network));
        }
        let binding = if let Some(route) = w06_s09 {
            if cec_core::pndr_wallet_w06_s09_binding::for_shared_destination(&request.destination)
                != Some(route)
            {
                return Err(WalletError::Network);
            }
            cec_core::pndr_wallet_w06_s09_binding::verify(&saved.binding)
        } else {
            cec_core::pndr_wallet_s08_binding::verify(&saved.binding)
        }
        .map_err(|_| WalletError::Network)?;
        for (role, selected) in [
            ("archive", &request.kit.worker),
            ("verifier", &request.archive_verifier),
            ("envelope", &request.envelope_worker),
            ("provider", &request.provider_worker),
        ] {
            let expected = binding.workers.get(role).ok_or(WalletError::Network)?;
            if selected.path != expected.path || selected.sha256 != expected.sha256 {
                return restore_stage("SHARED_HISTORY_WORKER", Err(WalletError::Network));
            }
        }
    } else if recovery {
        let profile = recovery_profile.ok_or(WalletError::Network)?;
        let saved = restore_stage(
            "PROTECTED_PROFILE_HISTORY",
            profile.history(&original_history_bytes, &original.0),
        )?;
        if saved.history_helper_path != request.history_helper.path
            || saved.history_helper_sha256_hex != hex::encode(request.history_helper.sha256)
        {
            return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
        }
        let permit =
            cec_core::cj::parse(&current_history.authorization()?, MAX_HISTORY_SOURCE_BYTES)
                .map_err(|_| WalletError::Artifact)?;
        let binding = profile.binding(&permit["pndr_binding"])?;
        if profile == RecoveryProfile::WalletGuiS25 {
            let opener = protected.and_then(|custody| custody.receiver_archive_opener)
                .ok_or(WalletError::RecoveryGuarded)?;
            let expected = &binding.workers["receiver_archive_opener"];
            if opener.path != expected.path || opener.sha256 != expected.sha256 {
                return restore_stage("RESTORE_RECEIVER_OPENER", Err(WalletError::RecoveryGuarded));
            }
        }
        if profile.restored_root() != request.destination {
            return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
        }
        for (role, selected) in [
            ("archive", &request.kit.worker),
            ("verifier", &request.archive_verifier),
            ("envelope", &request.envelope_worker),
            ("provider", &request.provider_worker),
        ] {
            let expected = &binding.workers[role];
            if selected.path != expected.path || selected.sha256 != expected.sha256 {
                return restore_stage("RESTORE_EARLY_NETWORK", Err(WalletError::Network));
            }
        }
    }
    let history_source = &current_history.source;
    let engine_hash: [u8; 32] = hex::decode(&history_source.engine_genesis_sha256_hex)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let engine = restore_stage(
        "ORIGINAL_ENGINE_READ",
        read(&request.engine_genesis, 32 * 1024 * 1024),
    )?;
    if <[u8; 32]>::from(Sha256::digest(engine.as_slice())) != engine_hash {
        return Err(WalletError::Network);
    }
    let engine_path = request.destination.join("engine-genesis.json");
    if resume_existing {
        if restore_stage("ENGINE_RETAINED_READ", read(&engine_path, 32 * 1024 * 1024))?.as_slice()
            != engine.as_slice()
        {
            return restore_stage("ENGINE_RETAINED_BINDING", Err(WalletError::Network));
        }
    } else {
        restore_stage("ENGINE_INITIAL_WRITE", write(&engine_path, &engine))?;
    }
    let _helper_pin = restore_stage(
        "HISTORY_HELPER_PIN",
        PinnedArchiveWorker::pin(&request.history_helper.path, request.history_helper.sha256),
    )?;
    // Original protected pins alone appoint initialization trust. Freshly
    // deriving compiled material does not authorize a changed proof profile.
    let artifacts = Arc::new(restore_stage(
        "PROOF_ARTIFACTS_DERIVE",
        cec_nam::proof::Artifacts::derive().map_err(|_| WalletError::Artifact),
    )?);
    let trust = restore_stage(
        "INITIALIZATION_TRUST",
        current_history.initialization_trust(),
    )?;
    if artifacts.identity() != trust.genesis.proof {
        return restore_stage("ORIGINAL_PROOF_IDENTITY", Err(WalletError::Network));
    }
    let authorization = restore_stage("ORIGINAL_AUTHORIZATION", current_history.authorization())?;
    let load = if swaps_s18 {
        ApplicationGenesis::load_swaps_s18_local_with_cancel
    } else if swaps_s08 {
        ApplicationGenesis::load_swaps_s08_local_with_cancel
    } else if swaps_s07 {
        ApplicationGenesis::load_swaps_s07_local_with_cancel
    } else if swaps_s06 {
        ApplicationGenesis::load_swaps_s06_local_with_cancel
    } else if swaps_s05 {
        ApplicationGenesis::load_swaps_s05_local_with_cancel
    } else if swaps_s04 {
        ApplicationGenesis::load_swaps_s04_local_with_cancel
    } else if b04 {
        ApplicationGenesis::load_dpos_b04_local_with_cancel
    } else if b06 {
        ApplicationGenesis::load_dpos_b06_local_with_cancel
    } else if s06 {
        ApplicationGenesis::load_dpos_s06_local_with_cancel
    } else if s12 {
        ApplicationGenesis::load_nam_s12_local_with_cancel
    } else if nam {
        ApplicationGenesis::load_nam_local_with_cancel
    } else if p11 {
        ApplicationGenesis::load_dpos_p11_local_with_cancel
    } else if recovery {
        ApplicationGenesis::load_dpos_p10_local_with_cancel
    } else {
        ApplicationGenesis::load_dpos_i5_local_with_cancel
    };
    let expected_config = original.0[32..64]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let genesis = Arc::new(guarded(
        if dpos_s02 {
            let profile = recovery_destination.ok_or(WalletError::Network)?;
            let manifest = cec_core::cj::parse(&authorization, MAX_HISTORY_SOURCE_BYTES)
                .map_err(|_| WalletError::Artifact)?;
            let (engine, rpc) = crate::pndr_owner_runtime::s02_native_endpoint(
                &manifest,
                &current_history.source.address.to_string(),
            )
            .map_err(|_| WalletError::Network)?;
            if engine != request.engine_genesis {
                return Err(WalletError::Network);
            }
            ApplicationGenesis::load_dpos_s02_candidate_with_cancel(
                &request.history_helper.path,
                &engine,
                &format!("http://{rpc}"),
                engine_hash,
                expected_config,
                artifacts,
                &trust,
                &authorization,
                profile.run_root(),
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
        } else {
            load(
                &request.history_helper.path,
                &engine_path,
                engine_hash,
                expected_config,
                artifacts,
                &trust,
                &authorization,
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
        }
        .inspect_err(|error| {
            use cec_abci::genesis::BootstrapError;
            let class = match error {
                BootstrapError::Native(_) => "Native",
                BootstrapError::Wrapper(_) => "Wrapper",
                BootstrapError::Ledger(_) => "Ledger",
                BootstrapError::Crypto(_) => "Crypto",
                BootstrapError::Contract => "Contract",
            };
            eprintln!("PNDR_OWNER_RESTORE stage=GENESIS_LOAD bootstrap_class={class}");
        }),
    )?);
    let context = genesis.ledger().context();
    if original.0[..32] != context.network
        || original.0[32..64] != context.config
        || original.0[64..96] != context.profile
        || original.0[96..128] != genesis.ledger().genesis_hash()
    {
        return restore_stage("GENESIS_CONTEXT", Err(WalletError::Network));
    }
    if dpos_s02 {
        let (owner, root) = genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .and_then(|permit| permit.b10_owner())
            .ok_or(WalletError::RecoveryGuarded)?;
        if !protected.is_some_and(|custody| {
            custody.original_owner == Some(owner)
                && custody.authority_root.as_os_str() == Path::new(root).as_os_str()
        }) {
            return restore_stage(
                "PROTECTED_ORIGINAL_OWNER",
                Err(WalletError::RecoveryGuarded),
            );
        }
    }
    let enrollment = restore_stage(
        "ORIGINAL_ENROLLMENT",
        read(&inputs.join("enrollment"), 16384),
    )?;
    let endpoint_root = request
        .coordinator
        .parent()
        .ok_or(WalletError::Permissions)?
        .to_path_buf();
    let receiver_evidence = protected.and_then(|selected| selected.receiver_evidence);
    let receiver_enrollments = receiver_evidence
        .map(|evidence| {
            evidence.verify()?;
            if evidence.expected.original != original.0 {
                return Err(WalletError::RecoveryGuarded);
            }
            cec_core::pndr_s28_grant::parse_dpos_receiver_endpoint_evidence(&evidence.bytes)
                .map_err(|_| WalletError::RecoveryGuarded)
        })
        .transpose()?;
    let own_receive = restore_stage(
        "COORDINATOR_OWN_RECEIVE_ENROLLMENT",
        match &receiver_enrollments {
            Some(evidence) => Ok(Zeroizing::new(evidence.own_receive_enrollment.to_vec())),
            None if nam => read(&inputs.join("enrollment"), 16384),
            None => read(&endpoint_root.join("own-receive-enrollment"), 16384),
        },
    )?;
    let outgoing = restore_stage(
        "COORDINATOR_ENROLLMENT",
        match &receiver_enrollments {
            Some(evidence) => Ok(Zeroizing::new(evidence.enrollment.to_vec())),
            None => read(&endpoint_root.join("enrollment"), 16384),
        },
    )?;
    // The kit authenticates this owner's receiving enrollment. Its recipient
    // differs from the outgoing route; the original sender authority must be
    // identical in both, as in the ordinary current-local service contract.
    let pair = restore_stage(
        "COORDINATOR_ENROLLMENT_CONTEXT",
        original_receive_enrollment_for_capacity(
            &original.0,
            &enrollment,
            &own_receive,
            &outgoing,
            if nam {
                cec_core::pndr_publication::Capacity::S28LocalV1
            } else {
                cec_core::pndr_publication::Capacity::DposI5LocalV1
            },
        ),
    )?;
    // Legacy loss recovery rebinds the coordinator to imported factors. In
    // S08 the enrolled live coordinator retains its independent pinned
    // factors. Only the destination reconstruction worker uses this kit.
    if !resume_writer && !shared {
        // Source-denied providers have their own tmpfs mount, including the
        // original-vault B06 SavedKit route (which is not master custody).
        // Transfer only the three exact original factors over the private
        // coordinator socket; never expose or mount source/tmpfs path aliases.
        let rebind = coordinator_rebind_body(
            &inputs,
            recovered_master || protected_original,
            |path, max| read(path, max),
        )?;
        let rebound = restore_stage(
            "COORDINATOR_REBIND",
            guarded(protection::coordinator_request_with_receiver_evidence(
                &request.coordinator,
                36,
                &rebind,
                pair.capacity,
                receiver_evidence,
            )),
        )?;
        if rebound.as_slice() != b"PNDRS26REBIND\x01" {
            return restore_stage(
                "COORDINATOR_REBIND_RESPONSE",
                Err(WalletError::RecoveryGuarded),
            );
        }
    }
    let reconstruction = request.destination.join("reconstruction");
    let quarantine = if protected.is_some() {
        reconstruction.join("restored")
    } else {
        request.destination.join("restored")
    };
    let completed_protected = (protected_original || (recovered_master && b04))
        && resume_writer
        && !stop_after_fence
        && protected_completed_restore(&request.destination)?;
    let blocks = request.destination.join("history-cache");
    if shared_prearchive_phase == Some(SharedPrearchivePhase::BeforeHistory) {
        // The exact pending operation stopped before the original cache create.
        // Preserve its retained engine and create only the still-absent cache;
        // directory creation refuses an intervening or substituted entry.
        restore_stage("HISTORY_CACHE_CREATE", directory(&blocks))?;
    } else if resume_writer
        || resume_imported_guarded
        || resume_empty_archive
        || resume_pre_archive_observer
        || shared_prearchive
    {
        restore_stage(
            "HISTORY_CACHE_REOPEN",
            crate::pndr_owner_setup::private_directory(&blocks),
        )?;
    } else {
        restore_stage("HISTORY_CACHE_CREATE", directory(&blocks))?;
    }
    let history_config = HistoryConfig {
        address: history_source.address,
        private_network: None,
        cache: blocks.clone(),
        request_timeout: Duration::from_secs(30),
    };
    // A retained kind2 intent binds the exact raw history transcript already
    // downloaded here. Replay it before fetching anything: a later valid commit
    // signature set for its terminal block must not overwrite those bytes.
    let tip = if resume_writer || recovery || nam {
        None
    } else {
        Some(runtime_history::download_snapshot(
            &history_config,
            0,
            Arc::new(AtomicBool::new(false)),
            deadline,
        ).map_err(|failure| {
            use runtime_history::HistoryError;
            let class = match failure.error {
                HistoryError::Configuration => 1,
                HistoryError::Permissions => 2,
                HistoryError::Busy => 3,
                HistoryError::ApiBusy => 4,
                HistoryError::ApiRefused => 5,
                HistoryError::Unavailable => 6,
                HistoryError::Evidence => 7,
                HistoryError::Cancelled => 8,
                HistoryError::Deadline => 9,
                HistoryError::Io => 10,
                HistoryError::Counter => 11,
            };
            // Closed numeric attribution only: never log response/private bytes,
            // paths, factor material or a Debug representation of the error.
            let work = failure.work;
            eprintln!(
                "PNDR_OWNER_HISTORY stage=1 class={} requests={} responses={} files_written={} bytes_written={} api_code={} transport_code={}",
                class,
                work.requests_attempted,
                work.checkpoint_responses,
                work.files_written,
                work.bytes_written,
                work.last_api_error_code.map(i32::from).unwrap_or(-1),
                work.last_transport_error_code.map(i32::from).unwrap_or(-1),
            );
            WalletError::RecoveryGuarded
        })?)
    };
    // Guarded recovery derives one fresh public DATA cache. The retained failed
    // public-pages directory is never its output or a replacement target. This
    // path reaches the report/actor only after genuine verification completes.
    let pages = if let Some(pages) = imported_replay_pages {
        pages
    } else if s06 && (!protected_wallet || shared) && resume_writer {
        s06_replay_pages(&request.destination, true)?
    } else if (recovery || nam) && resume_writer {
        // Cache location DATA only. The provider FENCE/currentness, exact
        // retained head and full native/private reopen below remain mandatory.
        let resumed = request.destination.join("public-pages-resume-01");
        match fs::symlink_metadata(&resumed) {
            Ok(_) => {
                crate::pndr_owner_setup::private_directory(&resumed)?;
                resumed
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                request.destination.join("public-pages")
            }
            Err(_) => return Err(WalletError::Permissions),
        }
    } else {
        request.destination.join("public-pages")
    };
    if dpos_s02 && resume_writer {
        restore_stage(
            "PROTECTED_PUBLIC_PAGES",
            crate::pndr_owner_setup::private_directory(&pages),
        )?;
    } else if protected_original && !dpos_s02 {
        // Public native page stores otherwise inherit the process umask. Keep
        // the selected protected restore directory private before first use;
        // existing unsafe metadata is refused, never silently chmod/replaced.
        restore_stage("PROTECTED_PUBLIC_PAGES", protected_restore_pages(&pages))?;
    }
    let writer_context = request.destination.join("writer-context");
    let replacement_path = inputs.join("replacement-bootstrap");
    let replacement = match fs::symlink_metadata(&replacement_path) {
        Ok(_) => Some(read(
            &replacement_path,
            crate::pndr_owner_replacement::MAX_BOOTSTRAP,
        )?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(WalletError::Permissions),
    };
    if (recovery || resume_imported_guarded && !nam) && replacement.is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    if nam && replacement.is_none() {
        return Err(WalletError::RecoveryGuarded);
    }
    let (discovered, mut selected) = restore_stage(
        "DISCOVERY_SELECT_ORIGINAL",
        (|| {
            Ok(if let Some(bootstrap) = &replacement {
                crate::pndr_owner_replacement::check_original(
                    bootstrap,
                    &pair,
                    card.required_until,
                )?;
                if resume_writer {
                    let selected = crate::pndr_owner_replacement::selection(
                        &replacement_path,
                        &request.coordinator,
                        &request.clock,
                    )?;
                    if nam {
                        let raw = guarded(protection::coordinator_request_for_capacity(
                            &request.coordinator,
                            44,
                            &[],
                            pair.capacity,
                        ))?;
                        (
                            decode_discovery(&raw, selected.anchor.pair())?,
                            Some(selected),
                        )
                    } else {
                        let transport =
                            guarded(UnixTransport::new_for_capacity_with_archive_codec(
                                &request.coordinator,
                                pair.capacity,
                                request.archive_codec.into(),
                            ))?;
                        use cec_abci::pndr_publication::Transport;
                        let publication = guarded(transport.current_publication())?;
                        let statement = guarded(Statement::parse_for_capacity(
                            &publication.statement,
                            pair.capacity,
                        ))?;
                        let current = guarded(Committed::verify(
                            selected.anchor.pair(),
                            statement,
                            publication.records.each_ref().map(Vec::as_slice),
                        ))?;
                        (
                            Discovery {
                                current,
                                current_raw: None,
                                history: vec![],
                                providers: [vec![], vec![]],
                            },
                            Some(selected),
                        )
                    }
                } else {
                    let now = u64::from_be_bytes(
                        read(&request.clock, 8)?
                            .as_slice()
                            .try_into()
                            .map_err(|_| WalletError::Artifact)?,
                    );
                    let raw =
                        Zeroizing::new(guarded(protection::coordinator_request_for_capacity(
                            &request.coordinator,
                            40,
                            &[],
                            pair.capacity,
                        ))?);
                    let (selected, original_discovery) =
                        crate::pndr_owner_replacement::decode_selection(
                            bootstrap, &raw, now, true,
                        )?;
                    let discovered =
                        decode_discovery(&original_discovery.ok_or(WalletError::Artifact)?, &pair)?;
                    if selected.anchor.arrangement_generation() == 0
                        || selected.anchor.native_binding()
                            != &discovered.current.statement().native
                    {
                        return Err(WalletError::JournalRollback);
                    }
                    (discovered, Some(selected))
                }
            } else {
                (
                    discover_with_receiver_evidence(
                        &request.coordinator,
                        &pair,
                        receiver_evidence,
                    )?,
                    None,
                )
            })
        })(),
    )?;
    if resume_empty_archive || resume_pre_archive_observer {
        if selected.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        restore_stage(
            if resume_pre_archive_observer {
                "W03_PRE_ARCHIVE_UNFENCED_DISCOVERY"
            } else {
                "EMPTY_ARCHIVE_UNFENCED_DISCOVERY"
            },
            require_unfenced_archive_discovery(&discovered),
        )?;
    }
    let selected_pair = selected
        .as_ref()
        .map(|s| s.anchor.pair().clone())
        .unwrap_or_else(|| pair.clone());
    let device_fence = if let Some(decision) = device {
        if selected.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        Some(restore_stage(
            "SHARED_EXACT_FENCE",
            verify_device_fence(&pair, decision, &discovered, resume_writer),
        )?)
    } else {
        None
    };
    let adopt_s06_fence = s06_guarded_resume
        && !shared
        && s06
        && selected.is_none()
        && discovered.current.statement().kind == FENCE;
    if adopt_s06_fence {
        s06_fence_predecessor(&pair, &discovered.current, &discovered.history)?;
        let raw = discovered
            .current_raw
            .as_deref()
            .ok_or(WalletError::Artifact)?;
        // An interrupted earlier retention must be exactly this certificate.
        if request
            .destination
            .join("same-pair-fence")
            .try_exists()
            .map_err(|_| WalletError::Io)?
            && read(
                &request.destination.join("same-pair-fence"),
                pair.capacity.max_body(),
            )?
            .as_slice()
                != raw
        {
            return Err(WalletError::JournalRollback);
        }
    } else if s06_guarded_resume
        && request
            .destination
            .join("same-pair-fence")
            .try_exists()
            .map_err(|_| WalletError::Io)?
    {
        return Err(WalletError::JournalRollback);
    }
    let mut shared_opening = None;
    // Declared before the wallet/view: retain this permanent read restriction
    // until every opened handle is dropped, including all error returns.
    let mut _completed_read_scope = None;
    let (mut wallet, mut view, native) = if resume_writer {
        if !completed_protected {
            restore_stage(
                "ARCHIVE_OWNER_GUARD_RETAIN",
                retain_exact(
                    &quarantine
                        .join("keyring")
                        .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER),
                    b"CEC-OWNER-RESTORE-INCOMPLETE\n",
                ),
            )?;
        }
        let current = discovered.current.statement();
        if let Some(fence) = &device_fence {
            let selected = protected.ok_or(WalletError::RecoveryGuarded)?;
            let (generation, session) = epoch(fence)?;
            let mut exact = generation.to_be_bytes().to_vec();
            exact.extend(session);
            retained_restore_record(&writer_context, &exact, 40, protected)?;
            shared_opening = Some(read_shared_archive_opening(
                selected.destination_records,
                selected.identity,
            )?);
        }
        if recovered_master {
            let selected = protected.ok_or(WalletError::RecoveryGuarded)?;
            shared_opening = Some(read_shared_archive_opening(
                selected.destination_records,
                selected.identity,
            )?);
        }
        let retained = restore_stage(
            "WRITER_CONTEXT_READ",
            read_restore_record(&writer_context, 40, protected),
        )?;
        let (retained_generation, retained_session) = restore_stage(
            "WRITER_CONTEXT_BIND",
            (|| {
                let retained_generation = retained
                    .get(..8)
                    .and_then(|b| b.try_into().ok())
                    .map(u64::from_be_bytes)
                    .ok_or(WalletError::Artifact)?;
                let retained_session: [u8; 32] = retained
                    .get(8..)
                    .ok_or(WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                let (generation, session) = epoch(&discovered.current)?;
                if retained_generation != generation || retained_session != session {
                    return Err(WalletError::JournalRollback);
                }
                Ok((retained_generation, retained_session))
            })(),
        )?;
        if nam || s12 || s06 || swaps_s04 || swaps_s05 || swaps_s06 || swaps_s08 || swaps_s07 {
            let saved = restore_stage(
                "WRITER_SAVED_FENCE",
                (|| {
                    committed(
                        &read(
                            &request.destination.join("same-pair-fence"),
                            selected_pair.capacity.max_body(),
                        )?,
                        &selected_pair,
                    )
                })(),
            )?;
            restore_stage(
                "WRITER_FENCE_CURRENT_BIND",
                check_nam_fenced_resume(
                    &selected_pair,
                    &discovered.current,
                    &saved,
                    &discovered.history,
                    retained_generation,
                    retained_session,
                ),
            )?;
        } else if pair.capacity == cec_core::pndr_publication::Capacity::DposI5LocalV1
            && selected.is_none()
        {
            let saved = restore_stage(
                "WRITER_SAVED_FENCE",
                (|| {
                    committed(
                        &read(
                            &request.destination.join("same-pair-fence"),
                            pair.capacity.max_body(),
                        )?,
                        &pair,
                    )
                })(),
            )?;
            if current.kind == FENCE {
                if saved.statement() != current || current.native.parent != current.native.head {
                    return Err(WalletError::JournalRollback);
                }
            } else {
                if !recovery
                    && (request.destination != Path::new(I5_RESTORE_ROOT).join("recovery/r")
                        || request.coordinator != Path::new(I5_RESTORE_ROOT).join("r/c.sock"))
                {
                    return Err(WalletError::Network);
                }
                restore_stage(
                    "I5_PUBLISHED_RESUME",
                    check_i5_published_resume(
                        &pair,
                        &discovered.current,
                        &saved,
                        &discovered.history,
                        retained_generation,
                        retained_session,
                    ),
                )?;
            }
        } else if current.kind != FENCE || current.native.parent != current.native.head {
            return Err(WalletError::JournalRollback);
        }
        let native = restore_stage(
            "WRITER_NATIVE_AUTHORITY",
            authority(
                &request,
                selected_pair.clone(),
                &discovered.current,
                &request.kit.workspace.join("resume-writer-verifier"),
                selected.take().map(|s| s.anchor),
                &engine_path,
                engine_hash,
                &genesis,
                receiver_evidence,
            ),
        )?;
        restore_stage(
            "WRITER_NATIVE_CURRENT",
            guarded(native.verify_existing(current.native.head)),
        )?;
        restore_stage(
            "WRITER_RETAINED_EPOCH",
            native
                .check_retained_epoch(&quarantine.join("keyring"))
                .map_err(|_| WalletError::RecoveryGuarded),
        )?;
        let wallet_identity = original.0[128..]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        // The maintained recovery opener authenticates the durable exact kind2
        // intent/archive, replays signed history and compares all private rows
        // before finishing that same publication. No replay flag is decoded.
        let paths = HistoryPaths {
            helper: &request.history_helper.path,
            engine_genesis: &engine_path,
            blocks: &blocks,
            pages: &pages,
        };
        let (wallet, view) = restore_stage(
            "WRITER_SUPPLIED_PUBLICATION_REOPEN",
            (|| {
                if completed_protected {
                    let selected = protected.ok_or(WalletError::RecoveryGuarded)?;
                    let indexed = quarantine.join("data");
                    let keyring = quarantine.join("keyring");
                    // ReadOnlyOpen rejects every effect before its callback.
                    // This callback bounds DATA inspection only; it supplies no
                    // sealed-chain permission and this token is never activated.
                    let check: Arc<
                        dyn Fn() -> cec_abci::pndr_publication::Result<()> + Send + Sync,
                    > = Arc::new(move || {
                        if Instant::now() >= deadline {
                            Err(cec_abci::pndr_publication::Error::Guarded)
                        } else {
                            Ok(())
                        }
                    });
                    _completed_read_scope = Some(guarded(match (dpos_s02, b04) {
                        #[cfg(feature = "pndr-local-network-candidate")]
                        (true, false) => native.set_dpos_s02_native_use_guard(
                            &genesis,
                            &keyring,
                            wallet_identity,
                            check,
                        ),
                        (false, true) => native.set_b04_native_use_guard(
                            &genesis,
                            &keyring,
                            wallet_identity,
                            check,
                        ),
                        _ => native.set_b06_native_use_guard(
                            &genesis,
                            &keyring,
                            wallet_identity,
                            check,
                        ),
                    })?);
                    // Completed restoration must already be clean. Unlike an
                    // interrupted journal, it cannot publish/repair on reopen.
                    let c = genesis.ledger().context();
                    let head = guarded(OpenedJointHead::open_custodied(
                        &keyring,
                        &indexed.join("objects"),
                        Context {
                            network: c.network,
                            config: c.config,
                            profile: c.profile,
                            genesis: genesis.ledger().genesis_hash(),
                        },
                        wallet_identity,
                        shared_opening.as_ref().unwrap_or(selected.identity).clone(),
                        false,
                        Some(native.clone()),
                        |selection, material| {
                            crate::financial_custody::authenticate_selection(
                                &quarantine,
                                &keyring,
                                selection,
                                material,
                            )
                            .map_err(|_| cec_abci::joint_head::Error::Corrupt)
                        },
                    ))?;
                    guarded(head.check_successor_handoff_source())?;
                    let mut store = WalletStore::open_joint(&indexed, head)?;
                    store.audit()?;
                    store.audit_dpos_owner()?;
                    if b04 {
                        crate::dpos_owner::audit_b04_submission_recovery(&mut store)?;
                    } else {
                        crate::dpos_owner::audit_b06_submission_recovery(&mut store)?;
                    }
                    let view = guarded(VerifiedIncremental::restore(
                        &genesis,
                        store.joint_head()?,
                        &pages,
                    ))?;
                    guarded(native.verify_existing(view.selection_hash()))?;
                    store.check_native_writable()?;
                    return Ok((WalletV2::from_store(store), view));
                }
                Ok(match protected {
                    None => pndr_import_history::reopen_publication_with_history_until(
                        &quarantine.join("data"),
                        &quarantine.join("keyring"),
                        wallet_identity,
                        &genesis,
                        &paths,
                        native.clone(),
                        deadline,
                    )?,
                    Some(selected) => {
                        pndr_import_history::reopen_publication_with_history_until_with_identity(
                            &quarantine.join("data"),
                            &quarantine.join("keyring"),
                            wallet_identity,
                            &genesis,
                            &paths,
                            native.clone(),
                            deadline,
                            shared_opening.as_ref().unwrap_or(selected.identity),
                        )?
                    }
                })
            })(),
        )?;
        (wallet, view, native)
    } else {
        let archive = restore_stage(
            "ARCHIVE_SELECTED_BUILDER",
            (|| {
                // A separately installed receiver opener is used only for
                // this selected archive. The original kit checker stays bound
                // to the durable Restore and the signed runtime trust.
                let worker = protected
                    .and_then(|selected| selected.receiver_archive_opener)
                    .unwrap_or(&request.kit.worker);
                let archive = match protected {
                    None => PinnedArchiveWorker::pin(&worker.path, worker.sha256)?,
                    Some(selected) => PinnedArchiveWorker::pin_protected(
                        &worker.path,
                        worker.sha256,
                        if dpos_s02 {
                            &request.destination
                        } else {
                            selected.authority_root
                        },
                    )?
                    .select_protected_backend(selected.credential.duplicate_for_worker())?
                    .select_protected_archive_identity(selected.identity.clone())?
                    .select_protected_import_verifier(
                        {
                            let private_root = request.kit.workspace.join("native-import-verifier");
                            directory(&private_root)?;
                            let verifier = guarded(cec_abci::pndr_archive::Verifier::pin(
                                &request.archive_verifier.path,
                                request.archive_verifier.sha256,
                                &private_root,
                                60,
                            ))?;
                            let descriptor = genesis.ledger().descriptor();
                            let verifier = if dpos_s02 {
                                guarded(verifier.with_s02_contribution_scratch(descriptor))?
                            } else {
                                verifier.with_wallet_financial_scratch(descriptor)
                            };
                            Arc::new(
                                verifier
                                    .with_public_dependency(
                                        &request.history_helper.path,
                                        request.history_helper.sha256,
                                    )
                                    .map_err(|_| WalletError::RecoveryGuarded)?
                                    .with_public_dependency(&request.engine_genesis, engine_hash)
                                    .map_err(|_| WalletError::RecoveryGuarded)?
                                    .with_public_dependency(&engine_path, engine_hash)
                                    .map_err(|_| WalletError::RecoveryGuarded)?,
                            )
                        },
                        selected.vault_id,
                    )?,
                };
                let archive = match receiver_evidence {
                    Some(evidence) => archive.select_receiver_endpoint_evidence(evidence.clone())?,
                    None => archive,
                };
                if wallet_gui_s25 {
                    archive.select_gui_s25_restore_opener()
                } else {
                    Ok(archive)
                }
            })(),
        )?;
        let observer = restore_stage(
            "ARCHIVE_OBSERVER_AUTHORITY",
            (|| {
                Ok(if selected.is_none() {
                    let observer = authority(
                        &request,
                        pair.clone(),
                        &discovered.current,
                        &if resume_imported_guarded {
                            request
                                .kit
                                .workspace
                                .join("imported-guarded-observer-verifier")
                        } else if resume_pre_archive_observer {
                            request.kit.workspace.join("pre-archive-observer-verifier")
                        } else if resume_empty_archive {
                            request
                                .kit
                                .workspace
                                .join("empty-archive-observer-verifier")
                        } else {
                            if protected.is_some() {
                                request.kit.workspace.join("observer-verifier")
                            } else {
                                request.destination.join("observer-verifier")
                            }
                        },
                        None,
                        &engine_path,
                        engine_hash,
                        &genesis,
                        receiver_evidence,
                    )?;
                    restore_stage(
                        "OBSERVER_NATIVE_CURRENT",
                        guarded(
                            observer.verify_existing(discovered.current.statement().native.head),
                        ),
                    )?;
                    if resume_imported_guarded && !adopt_s06_fence && !shared {
                        // A local incomplete marker cannot prove that takeover did not
                        // happen. Only the separate exact post-FENCE writer resume has
                        // the retained successor-private provenance needed for it.
                        imported_guarded_current(
                            discovered.current.statement(),
                            discovered.current.statement(),
                        )?;
                    }
                    Some(observer)
                } else {
                    None
                })
            })(),
        )?;
        restore_stage(
            "ARCHIVE_RECONSTRUCTION_CUSTODY",
            (|| {
                if let Some(selected) = protected {
                    if resume_imported_guarded
                        || (recovered_master
                            && shared_prearchive
                            && fs::symlink_metadata(&reconstruction).is_ok())
                    {
                        crate::pndr_owner_setup::private_directory(&reconstruction)?;
                        if guarded(cec_abci::local_custody::read_marker(&reconstruction))?
                            != Some(selected.vault_id)
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    } else {
                        directory(&reconstruction)?;
                        write(
                            &reconstruction.join(cec_abci::local_custody::MARKER),
                            &cec_abci::local_custody::marker_bytes(selected.vault_id),
                        )?;
                    }
                }
                Ok(())
            })(),
        )?;
        let work = if protected.is_some() {
            request.kit.workspace.join("archive-work")
        } else {
            request.destination.join("archive-work")
        };
        let guarded_wallet = restore_stage(
            "ARCHIVE_SELECTED_RECOVERY",
            (|| {
                Ok(if recovered_master || dpos_s02 {
                    directory(&work)?;
                    archive.recover_original_protected_sender_archive(
                        &original,
                        &inputs.join("software-backend"),
                        &pair,
                        &discovered.current,
                        &discovered.history,
                        [&discovered.providers[0], &discovered.providers[1]],
                        &work,
                        &quarantine,
                        resume_imported_guarded,
                        request.archive_codec.into(),
                    )?
                } else if adopt_s06_fence || shared {
                    if protected.is_some() {
                        directory(&work)?;
                    }
                    if shared {
                        archive.recover_shared_fenced_sender_archive(
                            &original,
                            &inputs.join("software-backend"),
                            &pair,
                            &discovered.current,
                            &discovered.history,
                            [&discovered.providers[0], &discovered.providers[1]],
                            &work,
                            &quarantine,
                            resume_imported_guarded,
                            request.archive_codec.into(),
                        )?
                    } else {
                        archive.resume_s06_discovered_after_fence(
                            &original,
                            &inputs.join("software-backend"),
                            &pair,
                            &discovered.current,
                            &discovered.history,
                            [&discovered.providers[0], &discovered.providers[1]],
                            &work,
                            &quarantine,
                            request.archive_codec.into(),
                        )?
                    }
                } else if resume_imported_guarded {
                    if protected.is_some() {
                        directory(&work)?;
                    } else {
                        crate::pndr_owner_setup::private_directory(&work)?;
                    }
                    archive.resume_discovered_sender_archive_for_codec(
                        &original,
                        &inputs.join("software-backend"),
                        &pair,
                        &discovered.current,
                        &discovered.history,
                        [&discovered.providers[0], &discovered.providers[1]],
                        &work,
                        &quarantine,
                        request.archive_codec.into(),
                    )?
                } else {
                    if resume_empty_archive {
                        restore_stage(
                            "ARCHIVE_WORK_REOPEN",
                            crate::pndr_owner_setup::private_directory(&work),
                        )?;
                    } else {
                        restore_stage("ARCHIVE_WORK_CREATE", directory(&work))?;
                    }
                    archive
                        .recover_discovered_sender_archive_for_codec(
                            &original,
                            &inputs.join("software-backend"),
                            &pair,
                            &discovered.current,
                            &discovered.history,
                            [&discovered.providers[0], &discovered.providers[1]],
                            &work,
                            &quarantine,
                            request.archive_codec.into(),
                        )
                        .inspect_err(|error| {
                            eprintln!("PNDR_OWNER_RESTORE stage=ARCHIVE_IMPORT class={error}");
                        })?
                })
            })(),
        )?;
        // Persist before any owner FENCE or activation. Later catalog discovery
        // can still fail; the sole actor must refuse that partial destination
        // while preserving its authentic takeover and financial history.
        restore_stage(
            "ARCHIVE_OWNER_GUARD_RETAIN",
            retain_exact(
                &quarantine
                    .join("keyring")
                    .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER),
                b"CEC-OWNER-RESTORE-INCOMPLETE\n",
            ),
        )?;
        // This normal native path compares the exact original evidence root and
        // descriptor after full signature/consensus-byte replay. No equal-app-hash
        // substitute, serialized Verified token or controller expectation is used.
        let mut bound = restore_stage(
            "ARCHIVE_VERIFY_HISTORY",
            guarded_wallet.verify_history(
                &genesis,
                &pages,
                &request.history_helper.path,
                &engine_path,
                &blocks,
                Arc::new(AtomicBool::new(false)),
                deadline,
            ),
        )?;
        if dpos_s02 {
            // Fresh replay owns creation of the previously absent public root.
            // Check its private mode before handing authority over to this owner.
            restore_stage(
                "PROTECTED_PUBLIC_PAGES",
                crate::pndr_owner_setup::private_directory(&pages),
            )?;
        }
        if !recovery && !nam && tip.ok_or(WalletError::History)? < bound.height() {
            return Err(WalletError::NotSynchronized);
        }
        if resume_imported_guarded || shared {
            if !recovery && !nam && bound.height() != 294 {
                return Err(WalletError::JournalRollback);
            }
            // Full replay can take time. Enumerate/reconcile normally again,
            // then require the identical authenticated publication and fresh
            // two-provider epoch/head observations before the ordinary FENCE.
            if nam {
                let raw = guarded(protection::coordinator_request_for_capacity(
                    &request.coordinator,
                    40,
                    &[],
                    pair.capacity,
                ))?;
                let now = u64::from_be_bytes(
                    read(&request.clock, 8)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| WalletError::Artifact)?,
                );
                let (fresh, original_discovery) = crate::pndr_owner_replacement::decode_selection(
                    replacement.as_ref().ok_or(WalletError::RecoveryGuarded)?,
                    &raw,
                    now,
                    true,
                )?;
                let fresh_discovery =
                    decode_discovery(&original_discovery.ok_or(WalletError::Artifact)?, &pair)?;
                let previous = selected.as_ref().ok_or(WalletError::RecoveryGuarded)?;
                if fresh_discovery.current.statement() != discovered.current.statement()
                    || fresh.anchor.arrangement_identity() != previous.anchor.arrangement_identity()
                    || fresh.anchor.native_binding() != previous.anchor.native_binding()
                    || fresh.anchor.writer_generation() != previous.anchor.writer_generation()
                    || fresh.anchor.session() != previous.anchor.session()
                {
                    return Err(WalletError::JournalRollback);
                }
            } else {
                let fresh = discover_with_receiver_evidence(
                    &request.coordinator,
                    &pair,
                    receiver_evidence,
                )?;
                if let Some(decision) = device {
                    verify_device_fence(&pair, decision, &fresh, false)?;
                } else if adopt_s06_fence {
                    s06_fence_predecessor(&pair, &fresh.current, &fresh.history)?;
                    if !same_committed(&discovered.current, &fresh.current)
                        || discovered.current_raw != fresh.current_raw
                    {
                        return Err(WalletError::JournalRollback);
                    }
                } else {
                    imported_guarded_current(
                        discovered.current.statement(),
                        fresh.current.statement(),
                    )?;
                }
                guarded(
                    observer
                        .as_ref()
                        .ok_or(WalletError::RecoveryGuarded)?
                        .verify_existing(fresh.current.statement().native.head),
                )?;
            }
        }
        if recovery || nam {
            restore_stage(
                "RETAIN_RECOVERED_HISTORY",
                retain_recovered_history(&pages, &blocks, protected),
            )?;
        }
        if recovered_master {
            let selected = protected.ok_or(WalletError::RecoveryGuarded)?;
            let inner = bound.shared_archive_opening()?;
            retain_shared_archive_opening(selected, &inner)?;
            shared_opening = Some(inner);
        }
        drop(observer);
        let mut fence_body = Vec::new();
        if let Some(selected) = &selected {
            fence_body.extend(selected.anchor.native_binding().encode());
            fence_body.extend(selected.anchor.arrangement_identity());
            fence_body.extend(selected.anchor.writer_generation().to_be_bytes());
            fence_body.extend(selected.anchor.session());
            fence_body.extend(selected.anchor.publication());
        }
        let raw = restore_stage(
            "OWNER_RECOVERY_FENCE_RESPONSE",
            (|| {
                Ok(if adopt_s06_fence || shared {
                    // Exact signed current certificate, never a repeated takeover.
                    discovered
                        .current_raw
                        .clone()
                        .ok_or(WalletError::Artifact)?
                } else {
                    // Materialization and history verification can outlive the
                    // prior Catalog observation. Challenge the exact live head
                    // before dispatching a new installed recovery FENCE.
                    // Adoption above reads the already signed original certificate.
                    if recovery_destination
                        .is_some_and(RecoveryProfile::requires_installed_receiver)
                    {
                        let check_catalog = protected
                            .and_then(|custody| custody.before_new_fence)
                            .ok_or(WalletError::RecoveryGuarded)?;
                        check_catalog()?;
                        if cec_abci::pndr_transport::current_request_deadline()
                            .is_some_and(|end| Instant::now() >= end)
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                    guarded(protection::coordinator_request_with_receiver_evidence(
                        &request.coordinator,
                        if selected.is_some() { 41 } else { 33 },
                        &fence_body,
                        pair.capacity,
                        receiver_evidence,
                    ))?
                })
            })(),
        )?;
        let fence = committed(&raw, &selected_pair)?;
        let after = fence.statement();
        if let Some(expected) = &device_fence {
            if !same_committed(&fence, expected) {
                return Err(WalletError::JournalRollback);
            }
        } else {
            let before = if adopt_s06_fence {
                s06_fence_predecessor(&pair, &discovered.current, &discovered.history)?.statement()
            } else {
                discovered.current.statement()
            };
            let mut same_head = before.native.clone();
            same_head.parent = same_head.head;
            if after.kind != FENCE
                || after.native != same_head
                || after.generation != before.generation
                || after.session != before.session
            {
                return Err(WalletError::JournalRollback);
            }
            for i in 0..if selected.is_none() { 2 } else { 0 } {
                if !before.closure[i]
                    .members
                    .iter()
                    .all(|m| after.closure[i].members.contains(m))
                    || !before.closure[i]
                        .sets
                        .iter()
                        .all(|s| after.closure[i].sets.contains(s))
                {
                    return Err(WalletError::JournalRollback);
                }
            }
        }
        if pair.capacity == cec_core::pndr_publication::Capacity::DposI5LocalV1
            && selected.is_none()
            || nam
        {
            retain_exact(&request.destination.join("same-pair-fence"), &raw)?;
        }
        #[cfg(all(
            test,
            feature = "pndr-local-network-candidate",
            feature = "wallet-accounts-candidate",
            feature = "local-fault-tests",
            target_os = "linux"
        ))]
        crate::dpos_s02_fee_fixture::protected::observe_before_fence(
            discovered.current.statement().kind,
            discovered.current_raw.as_deref(),
        );
        let native = authority(
            &request,
            selected_pair,
            &fence,
            &if s06_guarded_resume {
                request.kit.workspace.join("guarded-fence-writer-verifier")
            } else {
                if protected.is_some() {
                    request.kit.workspace.join("writer-verifier")
                } else {
                    request.destination.join("writer-verifier")
                }
            },
            selected.take().map(|s| s.anchor),
            &engine_path,
            engine_hash,
            &genesis,
            receiver_evidence,
        )?;
        guarded(native.verify_existing(after.native.head))?;
        let mut epoch_bytes = native.generation().to_be_bytes().to_vec();
        epoch_bytes.extend(native.session());
        if shared {
            let selected = protected.ok_or(WalletError::RecoveryGuarded)?;
            let inner = bound.shared_archive_opening()?;
            retain_shared_archive_opening(selected, &inner)?;
            shared_opening = Some(inner);
            retain_exact(
                &quarantine.join("keyring/llwr-wallet-id"),
                &original.0[128..],
            )?;
            retained_restore_record(&writer_context, &epoch_bytes, 40, protected)?;
        }
        let (store, view) = bound.into_authorized(native.clone(), &genesis, &pages)?;
        if !shared {
            if protected.is_some() || s06_guarded_resume {
                retained_restore_record(&writer_context, &epoch_bytes, 40, protected)?;
            } else {
                write(&writer_context, &epoch_bytes)?;
            }
        }
        (WalletV2::from_store(store), view, native)
    };
    let actual_identity = wallet
        .store
        .joint_head()?
        .wallet_identity()
        .map_err(|_| WalletError::Artifact)?;
    if actual_identity.as_slice() != &original.0[128..] {
        return Err(WalletError::Network);
    }
    if nam {
        let saved = NamHistorySourceV1::decode(
            &read(&inputs.join("history-trust"), MAX_HISTORY_SOURCE_BYTES)?,
            &original.0,
        )?;
        let binding =
            cec_core::pndr_nam_binding::verify(&saved.binding).map_err(|_| WalletError::Network)?;
        let bob = binding
            .owners
            .iter()
            .find(|o| o.owner == "bob")
            .ok_or(WalletError::Network)?;
        if wallet.nam_owner()?.bytes() != bob.owner_key {
            return Err(WalletError::Network);
        }
    }
    if !shared && (s12 || s06 || swaps_s04 || swaps_s05 || swaps_s06 || swaps_s08 || swaps_s07) {
        let profile = recovery_profile.ok_or(WalletError::Network)?;
        let source = profile.history(
            &read(&inputs.join("history-trust"), MAX_HISTORY_SOURCE_BYTES)?,
            &original.0,
        )?;
        let permit =
            cec_core::cj::parse(&source.history.authorization()?, MAX_HISTORY_SOURCE_BYTES)
                .map_err(|_| WalletError::Artifact)?;
        let binding = profile.binding(&permit["pndr_binding"])?;
        let bob = binding
            .owners
            .iter()
            .find(|o| o.owner == profile.selected_owner())
            .ok_or(WalletError::Network)?;
        if wallet.nam_owner()?.bytes() != bob.owner_key {
            return Err(WalletError::Network);
        }
    }
    if let Some(check) = selected_check.as_deref_mut() {
        restore_stage("W03_SELECTED_RECOVERED_IDENTITY", check(&mut wallet.store))?;
    }
    if completed_protected {
        let selected = protected.ok_or(WalletError::RecoveryGuarded)?;
        let owner_root = request.destination.join("owner");
        restore_stage(
            "COMPLETED_ORIGINAL_INPUTS",
            check_selected_original_inputs(selected, &owner_root),
        )?;
        if read(&quarantine.join("keyring/llwr-wallet-id"), 32)?.as_slice() != actual_identity {
            return Err(WalletError::RecoveryGuarded);
        }
        // No new incoming delivery is imported by this completion-only join.
        // The clean store/view and all pending barriers above remain unchanged.
        return Ok(OwnerRestoreReport {
            destination: request.destination,
            original_inputs: owner_root,
            indexed_wallet: quarantine.join("data"),
            keyring: quarantine.join("keyring"),
            writer_context,
            public_pages: pages,
            history_cache: blocks,
            verified_height: view.height(),
            writer_generation: native.generation(),
            available_received: 0,
            disk_reopened: true,
            history_policy: "STRICT_EXACT_RETAINED_TRANSCRIPTS",
        });
    }
    retain_exact(&quarantine.join("keyring/llwr-wallet-id"), &actual_identity)?;
    let owner_root = request.destination.join("owner");
    if resume_writer || s06_guarded_resume {
        match fs::symlink_metadata(&owner_root) {
            Ok(_) => crate::pndr_owner_setup::private_directory(&owner_root)?,
            Err(error) if (recovery || nam) && error.kind() == std::io::ErrorKind::NotFound => {
                directory(&owner_root)?
            }
            Err(_) => return Err(WalletError::Permissions),
        }
    } else {
        directory(&owner_root)?;
    }
    if stop_after_fence {
        // The ordinary runtime/native openers reject this exact retained guard
        // before acquiring any owner authority. Retaining a verified FENCE does
        // not make an interrupted restore ready for financial commands.
        let keyring = quarantine.join("keyring");
        if read(
            &keyring.join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER),
            64,
        )?
        .as_slice()
            != b"CEC-OWNER-RESTORE-INCOMPLETE\n"
        {
            return Err(WalletError::RecoveryGuarded);
        }
        match fs::symlink_metadata(request.destination.join("restore-complete")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(WalletError::RecoveryGuarded),
        }
        native
            .check_retained_epoch(&keyring)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let verified_height = view.height();
        drop((wallet, view));
        return Ok(OwnerRestoreReport {
            destination: request.destination,
            original_inputs: inputs,
            indexed_wallet: quarantine.join("data"),
            keyring: quarantine.join("keyring"),
            writer_context,
            public_pages: pages,
            history_cache: blocks,
            verified_height,
            writer_generation: native.generation(),
            available_received: 0,
            disk_reopened: false,
            history_policy: "STRICT_EXACT_RETAINED_TRANSCRIPTS_FENCED_GUARDED",
        });
    }
    let encrypted_paths = match protected {
        Some(selected) => retain_selected_original_inputs(selected, &owner_root)?,
        None => BTreeSet::new(),
    };
    let (available_received, nullifiers) = if shared {
        // The exact FENCE inherits an audited, current protected selection.
        // The normal owner performs any subsequent history or receipt work.
        (0, Vec::new())
    } else {
        let mut service_config = OwnerServiceConfig {
            current_local_plan: None,
            replacement_bootstrap: replacement.as_ref().map(|_| replacement_path.clone()),
            archive_codec: request.archive_codec.into(),
            owner_root: owner_root.clone(),
            original: inputs.join("original"),
            receive_enrollment: inputs.join("enrollment"),
            recovery_backend: inputs.join("software-backend"),
            endpoint_root,
            writer_context: writer_context.clone(),
            clock: request.clock.clone(),
            // Restore reconciles owned incoming notes. New outgoing payments
            // require separately selected authenticated recipient routes.
            recipients: std::collections::BTreeMap::new(),
            sender_key_cipher: inputs.join("change-key-cipher"),
            discovery_original: inputs.join("receive-discovery"),
            discovery_key_cipher: inputs.join("receive-key-cipher"),
            archive_worker: worker(&request.kit.worker),
            archive_verifier: worker(&request.archive_verifier),
            envelope_worker: worker(&request.envelope_worker),
            provider_worker: worker(&request.provider_worker),
            current_discovery_worker: if wallet_gui_s25 {
                let permit = genesis.ledger().descriptor().local_pndr_authorization()
                    .ok_or(WalletError::Network)?;
                let binding = cec_core::pndr_wallet_gui_s25_binding::verify_manifest(permit.manifest())
                    .map_err(|_| WalletError::Network)?;
                let reader = &binding.workers["current_discovery"];
                Some(crate::pndr_owner_services::WorkerPin {
                    path: reader.path.clone(),
                    sha256: reader.sha256,
                })
            } else {
                None
            },
            directory_floor: None,
            history_helper: worker(&request.history_helper),
            engine_genesis: engine_path,
            history_blocks: blocks.clone(),
            public_pages: pages.clone(),
            required_until: card.required_until,
        };
        let services = match protected {
            None => PndrOwnerServices::new(service_config, genesis.clone())?,
            Some(selected) => {
                let mut encrypted_paths = encrypted_paths;
                encrypted_paths.insert(writer_context.clone());
                service_config.original = owner_root.join("original");
                service_config.receive_enrollment = owner_root.join("enrollment");
                service_config.recovery_backend = owner_root.join("software-backend");
                service_config.sender_key_cipher = owner_root.join("change-key-cipher");
                service_config.discovery_original = owner_root.join("receive-discovery");
                service_config.discovery_key_cipher = owner_root.join("receive-key-cipher");
                PndrOwnerServices::new_protected(
                    service_config,
                    genesis.clone(),
                    crate::pndr_owner_services::SelectedServiceCustody {
                        financial_identity: shared_opening
                            .as_ref()
                            .unwrap_or(selected.identity)
                            .clone(),
                        backend: selected.credential.duplicate_for_worker(),
                        records: selected.destination_records.clone(),
                        encrypted_paths,
                    },
                )?
            }
        };
        let tip = match tip {
            Some(tip) => tip,
            None => guarded(runtime_history::download_snapshot(
                &history_config,
                view.height(),
                Arc::new(AtomicBool::new(false)),
                deadline,
            ))?,
        };
        restore_stage(
            "ADVANCE_HISTORY",
            if s12 || s06 || swaps_s04 || swaps_s05 || swaps_s06 || swaps_s08 || swaps_s07 {
                services.advance_downloaded_history(&mut wallet, &mut view, tip, deadline)
            } else {
                services.advance_history(&mut wallet, &mut view, tip, deadline)
            },
        )?;
        if staking_recovery {
            // Each selected profile has a closed supported staking-state set.
            // The authenticated complete private/native audit must prove that no
            // ordinary payment state or liquid ownership exists before omitting
            // incoming-payment discovery.
            // An audit error refuses restoration; no worker failure selects this path.
            restore_stage(
                if p11 {
                    "P11_SHARE_SUFFIX_AUDIT"
                } else {
                    "P10_RESERVE_ONLY_SUFFIX_AUDIT"
                },
                (if p11 {
                    crate::wallet_store::pndr_recovery::audit_p11_share_recovery
                } else {
                    crate::wallet_store::pndr_recovery::audit_p10_reserve_recovery
                })(&mut wallet.store, &mut view, &genesis),
            )?;
            (0, Vec::new())
        } else {
            let deliveries =
                restore_stage("DISCOVER_DELIVERIES", services.discover(Some(deadline)))?;
            let imported = restore_stage(
                "IMPORT_DELIVERIES",
                services.import_discovered(&mut wallet, &mut view, deliveries),
            )?;
            (
                imported.iter().filter(|d| d.spendable).count(),
                imported
                    .iter()
                    .filter_map(|d| if d.spendable { d.nullifier } else { None })
                    .collect(),
            )
        }
    };
    if s06 && !protected_wallet {
        restore_stage(
            "S06_MIXED_SUFFIX_AUDIT",
            crate::wallet_store::pndr_recovery::audit_s06_mixed_recovery(
                &mut wallet.store,
                &mut view,
                &genesis,
            ),
        )?;
    }
    let verified_height = view.height();
    let selection = view.selection_hash();
    restore_stage(
        "FINAL_NATIVE_CURRENT",
        guarded(native.verify_existing(selection)),
    )?;
    drop((wallet, view));
    let keyring = quarantine.join("keyring");
    let indexed = quarantine.join("data");
    native
        .check_retained_epoch(&keyring)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    let identity = read(&keyring.join("llwr-wallet-id"), 32)?;
    let disk_context = Context {
        network: context.network,
        config: context.config,
        profile: context.profile,
        genesis: genesis.ledger().genesis_hash(),
    };
    let wallet_identity = identity
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let head = restore_stage(
        "DISK_OPEN_PUBLICATION",
        guarded(match protected {
            None => OpenedJointHead::open_publication(
                &keyring,
                &indexed.join("objects"),
                disk_context,
                wallet_identity,
                native.clone(),
            ),
            Some(selected) => OpenedJointHead::open_custodied(
                &keyring,
                &indexed.join("objects"),
                disk_context,
                wallet_identity,
                shared_opening.as_ref().unwrap_or(selected.identity).clone(),
                false,
                Some(native.clone()),
                |selection, material| {
                    crate::indexed_store::IndexedStore::authenticate_opening(selection, material)
                        .map_err(|_| cec_abci::joint_head::Error::Corrupt)
                },
            ),
        }),
    )?;
    let store = restore_stage("DISK_OPEN_PRIVATE", WalletStore::open_joint(&indexed, head))?;
    let mut reopened_view = restore_stage(
        "DISK_REPLAY_VIEW",
        guarded(VerifiedIncremental::restore(
            &genesis,
            store.joint_head()?,
            &pages,
        )),
    )?;
    let mut reopened = WalletV2::from_store(store);
    if reopened_view.height() != verified_height || reopened_view.selection_hash() != selection {
        return restore_stage("DISK_SELECTION_BINDING", Err(WalletError::JournalRollback));
    }
    for nf in nullifiers {
        restore_stage(
            "DISK_ELIGIBILITY",
            reopened.pndr_eligible(&mut reopened_view, nf),
        )?;
    }
    restore_stage("DISK_DPOS_OWNER", reopened.store.audit_dpos_owner())?;
    if staking_recovery {
        restore_stage(
            if p11 {
                "P11_SHARE_DISK_AUDIT"
            } else {
                "P10_RESERVE_ONLY_DISK_AUDIT"
            },
            (if p11 {
                crate::wallet_store::pndr_recovery::audit_p11_share_recovery
            } else {
                crate::wallet_store::pndr_recovery::audit_p10_reserve_recovery
            })(&mut reopened.store, &mut reopened_view, &genesis),
        )?;
    }
    if s06 && !protected_wallet {
        restore_stage(
            "S06_MIXED_DISK_AUDIT",
            crate::wallet_store::pndr_recovery::audit_s06_mixed_recovery(
                &mut reopened.store,
                &mut reopened_view,
                &genesis,
            ),
        )?;
    }
    if genesis.ledger().descriptor().swaps_enabled() {
        let actual =
            crate::swap_owner::native_context_for_descriptor(genesis.ledger().descriptor())?;
        restore_stage(
            "DISK_SWAP_NATIVE_CONTEXT",
            reopened.store.audit_swap_native_context(&actual),
        )?;
    }
    if let Some(check) = selected_check.as_deref_mut() {
        restore_stage("W03_SELECTED_REOPENED_IDENTITY", check(&mut reopened.store))?;
    }
    restore_stage("DISK_WRITABLE", reopened.store.check_native_writable())?;
    drop((reopened, reopened_view));
    let report = OwnerRestoreReport {
        destination: request.destination.clone(),
        original_inputs: if protected.is_some() {
            owner_root
        } else {
            inputs
        },
        indexed_wallet: indexed,
        keyring,
        writer_context,
        public_pages: pages,
        history_cache: blocks,
        verified_height,
        writer_generation: native.generation(),
        available_received,
        disk_reopened: true,
        history_policy: "STRICT_EXACT_RETAINED_TRANSCRIPTS",
    };
    if let Some(retain) = retain_shared_selection {
        restore_stage("SHARED_RETAIN_SELECTION", retain(&report))?;
    }
    retain_exact(
        &report.destination.join("restore-complete"),
        RESTORE_COMPLETE,
    )?;
    fs::remove_file(
        report
            .keyring
            .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER),
    )
    .map_err(|_| WalletError::Io)?;
    File::open(&report.keyring)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_prearchive_resume_preserves_exact_engine_and_empty_history() {
        fn prepare(parent: &Path, suffix: &str) -> PathBuf {
            let root = parent.join(suffix);
            directory_physical(&root).unwrap();
            write_physical(
                &root.join(cec_abci::local_custody::MARKER),
                &cec_abci::local_custody::marker_bytes([9; 32]),
            )
            .unwrap();
            write_physical(&root.join("engine-genesis.json"), b"original engine").unwrap();
            directory_physical(&root.join("history-cache")).unwrap();
            root
        }
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let engine = scratch.path().join("engine");
        write_physical(&engine, b"original engine").unwrap();
        let exact = prepare(scratch.path(), "exact");
        let before = fs::read(exact.join("engine-genesis.json")).unwrap();
        assert!(shared_prearchive_resume(&exact, &engine).unwrap());
        assert_eq!(fs::read(exact.join("engine-genesis.json")).unwrap(), before);
        assert_eq!(
            fs::read_dir(exact.join("history-cache")).unwrap().count(),
            0
        );
        let changed = prepare(scratch.path(), "changed");
        fs::write(changed.join("engine-genesis.json"), b"substitute engine").unwrap();
        assert!(shared_prearchive_resume(&changed, &engine).is_err());
        let populated = prepare(scratch.path(), "populated");
        write_physical(&populated.join("history-cache/block-1.json"), b"history").unwrap();
        assert!(shared_prearchive_resume(&populated, &engine).is_err());
        let reconstruction = prepare(scratch.path(), "reconstruction");
        directory_physical(&reconstruction.join("reconstruction")).unwrap();
        assert!(!shared_prearchive_resume(&reconstruction, &engine).unwrap());
        let extra = prepare(scratch.path(), "extra");
        write_physical(&extra.join("writer-context"), &[1; 40]).unwrap();
        assert!(!shared_prearchive_resume(&extra, &engine).unwrap());

        // Exercise the recovered-master phase classifier on a disposable
        // physical destination. This is phase DATA, not restore authority:
        // production derives the scope from its exact destination, and the
        // owning pending record is authenticated before this classifier.
        let early = prepare(scratch.path(), "recovered-before-history");
        fs::remove_dir(early.join("history-cache")).unwrap();
        let records = crate::protected_records::SelectedRecordKey::from_persisted(
            [1; 32], [9; 32], [3; 32], [4; 32], &early,
        )
        .unwrap();
        crate::private_authority_store::accept_protected(
            &early.join("recovered-owner-pending"),
            b"original pending operation",
            4096,
            &records,
            |_| Ok(()),
        )
        .unwrap();
        let original_engine = fs::read(early.join("engine-genesis.json")).unwrap();
        let original_pending = fs::read(early.join("recovered-owner-pending")).unwrap();
        assert_eq!(
            shared_prearchive_phase(&early, &engine, true).unwrap(),
            Some(SharedPrearchivePhase::BeforeHistory)
        );
        assert!(!early.join("history-cache").exists());
        // A foreign/ordinary destination cannot acquire the recovered scope.
        assert!(!is_recovered_master_destination(&early));
        assert!(!shared_prearchive_resume(&early, &engine).unwrap());
        fs::write(early.join("engine-genesis.json"), b"changed engine").unwrap();
        assert!(shared_prearchive_phase(&early, &engine, true).is_err());
        fs::write(early.join("engine-genesis.json"), &original_engine).unwrap();
        write_physical(&early.join("writer-context"), &[1; 40]).unwrap();
        assert!(
            shared_prearchive_phase(&early, &engine, true)
                .unwrap()
                .is_none()
        );
        fs::remove_file(early.join("writer-context")).unwrap();
        directory_physical(&early.join("reconstruction")).unwrap();
        assert!(
            shared_prearchive_phase(&early, &engine, true)
                .unwrap()
                .is_none()
        );
        fs::remove_dir(early.join("reconstruction")).unwrap();
        directory_physical(&early.join("history-cache")).unwrap();
        assert_eq!(
            shared_prearchive_phase(&early, &engine, true).unwrap(),
            Some(SharedPrearchivePhase::EmptyHistory)
        );
        write_physical(&early.join("history-cache/block-1.json"), b"history").unwrap();
        assert!(shared_prearchive_phase(&early, &engine, true).is_err());
        assert_eq!(
            fs::read(early.join("engine-genesis.json")).unwrap(),
            original_engine
        );
        assert_eq!(
            fs::read(early.join("recovered-owner-pending")).unwrap(),
            original_pending
        );
    }

    #[test]
    fn shared_archive_opening_requires_the_destination_and_operation() {
        use age::secrecy::ExposeSecret;
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let records = crate::protected_records::SelectedRecordKey::from_persisted(
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            scratch.path(),
        )
        .unwrap();
        let unrelated_operation = crate::protected_records::SelectedRecordKey::from_persisted(
            [5; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            scratch.path(),
        )
        .unwrap();
        let archive = age::x25519::Identity::generate();
        let destination = age::x25519::Identity::generate();
        let private = archive.to_string();
        let sealed =
            age::encrypt(&destination.to_public(), private.expose_secret().as_bytes()).unwrap();
        let path = scratch.path().join(SHARED_ARCHIVE_OPENING);
        crate::private_authority_store::accept_protected(
            &path,
            &sealed,
            MAX_SHARED_ARCHIVE_OPENING,
            &records,
            |_| Ok(()),
        )
        .unwrap();
        let opened = read_shared_archive_opening(&records, &destination).unwrap();
        assert!(opened.to_string().expose_secret() == private.expose_secret());
        assert!(read_shared_archive_opening(&records, &archive).is_err());
        assert!(read_shared_archive_opening(&unrelated_operation, &destination).is_err());
    }

    #[test]
    #[ignore = "read-only current I5 signed post-publication recovery fixture required"]
    fn i5_published_resume_authenticates_retained_epoch_and_exact_signed_anchors() -> Result<()> {
        let root = PathBuf::from(
            std::env::var_os("CEC_I5_PUBLISHED_RESUME_CONTEXT").ok_or(WalletError::Request)?,
        );
        if root != Path::new(I5_RESTORE_ROOT) {
            return Err(WalletError::Network);
        }
        let outgoing = read(&root.join("r/enrollment"), 16384)?;
        let (pair, _, _) =
            protection::enrollment_context(&outgoing).map_err(|_| WalletError::Network)?;
        let fence_raw = read(
            &root.join("recovery/r/same-pair-fence"),
            pair.capacity.max_body(),
        )?;
        let current_raw = read(
            &root.join("r/send/native-16/committed"),
            pair.capacity.max_body(),
        )?;
        let saved = committed(&fence_raw, &pair)?;
        let current = committed(&current_raw, &pair)?;
        let history = vec![
            committed(&fence_raw, &pair)?,
            committed(&current_raw, &pair)?,
        ];
        let context = read(&root.join("recovery/r/writer-context"), 40)?;
        let generation =
            u64::from_be_bytes(context[..8].try_into().map_err(|_| WalletError::Artifact)?);
        let session: [u8; 32] = context[8..].try_into().map_err(|_| WalletError::Artifact)?;
        // Historical signature/phase predicates only. Fresh CURRENT, complete
        // replay/private audit and disk reopen remain the actual native gates.
        check_i5_published_resume(&pair, &current, &saved, &history, generation, session)?;
        assert!(
            check_i5_published_resume(&pair, &current, &saved, &history, generation + 1, session)
                .is_err()
        );
        let mut wrong_session = session;
        wrong_session[0] ^= 1;
        assert!(
            check_i5_published_resume(&pair, &current, &saved, &history, generation, wrong_session)
                .is_err()
        );
        for subset in [&history[..0], &history[..1], &history[1..]] {
            assert!(
                check_i5_published_resume(&pair, &current, &saved, subset, generation, session)
                    .is_err()
            );
        }
        assert!(
            check_i5_published_resume(&pair, &saved, &saved, &history, generation, session)
                .is_err()
        );
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(
            check_i5_published_resume(&foreign, &current, &saved, &history, generation, session)
                .is_err()
        );
        foreign = pair.clone();
        foreign.capacity = cec_core::pndr_publication::Capacity::S28LocalV1;
        assert!(
            check_i5_published_resume(&foreign, &current, &saved, &history, generation, session)
                .is_err()
        );
        let mut corrupt = current_raw.to_vec();
        *corrupt.last_mut().ok_or(WalletError::Artifact)? ^= 1;
        assert!(committed(&corrupt, &pair).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires the retained original I5 public enrollment fixture"]
    fn i5_restore_joins_original_receive_and_outgoing_enrollment() -> Result<()> {
        let root =
            PathBuf::from(std::env::var_os("CEC_I5_RESTORE_CONTEXT").ok_or(WalletError::Request)?);
        let inputs = root.join("recovery/r/original-inputs");
        let original: [u8; 160] = read(&inputs.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let imported = read(&inputs.join("enrollment"), 16384)?;
        let own = read(&root.join("r/own-receive-enrollment"), 16384)?;
        let outgoing = read(&root.join("r/enrollment"), 16384)?;
        // These are the actual independently enrolled public encodings. The
        // valid case must exercise different recipient contexts, not equality
        // of the two roles that concealed this missing restore join.
        assert_ne!(imported.as_slice(), outgoing.as_slice());
        let selected = original_receive_enrollment(&original, &imported, &own, &outgoing)?;
        assert_eq!(selected.original, original);
        assert!(original_receive_enrollment(&original, &imported, &[], &outgoing).is_err());
        assert!(original_receive_enrollment(&original, &outgoing, &own, &outgoing).is_err());
        let mut wrong_original = original;
        wrong_original[0] ^= 1;
        assert!(original_receive_enrollment(&wrong_original, &imported, &own, &outgoing).is_err());
        let mut wrong_recipient = own.to_vec();
        wrong_recipient[own.len() - 8 - 296] ^= 1;
        assert!(
            original_receive_enrollment(&original, &imported, &wrong_recipient, &outgoing).is_err()
        );
        let mut wrong_sender = outgoing.to_vec();
        let last = wrong_sender.len() - 1;
        wrong_sender[last] ^= 1;
        assert!(protection::enrollment_context(&wrong_sender).is_ok());
        assert!(original_receive_enrollment(&original, &imported, &own, &wrong_sender).is_err());
        let change_pair = |raw: &[u8], pair: &Pair| -> Result<Vec<u8>> {
            let len = u32::from_be_bytes(raw[10..14].try_into().unwrap()) as usize;
            let encoded = guarded(pair.encode())?;
            let mut out = raw[..10].to_vec();
            out.extend((encoded.len() as u32).to_be_bytes());
            out.extend(encoded);
            out.extend(&raw[14 + len..]);
            Ok(out)
        };
        let mut other_pair = selected.clone();
        other_pair.original[0] ^= 1;
        let wrong_pair = change_pair(&outgoing, &other_pair)?;
        assert!(protection::enrollment_context(&wrong_pair).is_ok());
        assert!(original_receive_enrollment(&original, &imported, &own, &wrong_pair).is_err());
        other_pair = selected;
        other_pair.capacity = cec_core::pndr_publication::Capacity::S28LocalV1;
        let other_import = change_pair(&imported, &other_pair)?;
        let other_base = change_pair(&outgoing, &other_pair)?;
        assert!(protection::enrollment_context(&other_import).is_ok());
        assert!(
            original_receive_enrollment(&original, &other_import, &other_import, &other_base)
                .is_err()
        );
        assert!(
            original_receive_enrollment(
                &original,
                &imported[..imported.len() - 1],
                &own,
                &outgoing
            )
            .is_err()
        );
        Ok(())
    }

    fn signed_discovery(
        capacity: cec_core::pndr_publication::Capacity,
        count: usize,
    ) -> Result<(Pair, Vec<u8>, usize)> {
        use cec_core::pndr_publication as w;
        use ed25519_dalek::{Signer, SigningKey};

        fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend((bytes.len() as u32).to_be_bytes());
            out.extend(bytes);
        }
        let keys = [
            SigningKey::from_bytes(&[41; 32]),
            SigningKey::from_bytes(&[42; 32]),
        ];
        let pair = Pair {
            capacity,
            original: [9; 160],
            domains: std::array::from_fn(|domain| w::Domain {
                service: [domain as u8 + 1; 32],
                key: keys[domain].verifying_key().to_bytes(),
                enrollment: [domain as u8 + 3; 32],
            }),
        };
        let pair_id = guarded(pair.identity())?;
        let mut revisions = [0; 2];
        let mut cuts = [pair_id; 2];
        let mut parent = [0; 32];
        let mut history = Vec::new();
        for ordinal in 0..count {
            let head = w::digest(&(ordinal as u64).to_be_bytes());
            let statement = Statement {
                capacity,
                pair: pair_id,
                request: head,
                kind: w::PUBLISH,
                generation: 1,
                session: [9; 32],
                native: w::NativeBinding {
                    parent,
                    head,
                    private_manifest: head,
                    public_record: [4; 32],
                    command: [5; 32],
                    command_kind: if ordinal == 0 { 3 } else { 1 },
                    archive_digest: w::digest(b"archive"),
                    archive_length: 7,
                },
                intents: [[11; 140], [12; 140]],
                closure: std::array::from_fn(|domain| w::Closure {
                    root: [domain as u8 + 11; 140],
                    members: vec![[domain as u8 + 11; 140]],
                    sets: vec![[domain as u8 + 20; 64]],
                }),
                expected: [[0; 112]; 2],
                next_session: [0; 32],
                next_grants: [[0; 32]; 2],
            };
            let statement_id = guarded(statement.identity())?;
            let mut records = Vec::<Vec<u8>>::new();
            for (phase, domain) in [
                (w::PREPARED_A, 0),
                (w::PREPARED_B, 1),
                (w::COMMIT, 0),
                (w::RESOLVED_COMMIT, 1),
                (w::SETTLED_COMMIT, 0),
            ] {
                revisions[domain] += 1;
                let fields = w::RecordFields {
                    pair: pair_id,
                    request: statement.request,
                    statement: statement_id,
                    revision: revisions[domain],
                    previous: cuts[domain],
                    peer_record: records.last().map_or([0; 32], |raw| w::digest(raw)),
                    phase,
                    domain: domain as u8,
                };
                let mut raw = guarded(fields.body())?;
                raw.extend(keys[domain].sign(&w::signature_message(&raw)).to_bytes());
                cuts[domain] = w::digest(&raw);
                records.push(raw);
            }
            let mut transaction = Vec::new();
            blob(&mut transaction, &guarded(statement.encode())?);
            transaction.push(5);
            for record in records {
                blob(&mut transaction, &record);
            }
            history.push(transaction);
            parent = head;
        }
        let mut out = {
            let mut out = b"PNDRS19RD\x03".to_vec();
            out.extend(capacity.identity());
            out
        };
        blob(&mut out, history.last().ok_or(WalletError::Artifact)?);
        let count_offset = out.len();
        {
            out.extend((count as u16).to_be_bytes());
        }
        for transaction in history {
            blob(&mut out, &transaction);
        }
        // This envelope test authenticates the genuine signed history. Object
        // DATA is returned for the separate existing archive/receipt checks.
        for domain in 0..2 {
            {
                out.extend(1u16.to_be_bytes());
            }
            out.extend([domain + 11; 140]);
            blob(&mut out, b"ciphertext");
        }
        Ok((pair, out, count_offset))
    }

    #[test]
    fn nam_fenced_resume_requires_exact_signed_takeover_and_complete_successor_chain() -> Result<()>
    {
        use cec_core::pndr_publication::Capacity;
        for capacity in [Capacity::S28LocalV1, Capacity::DposI5LocalV1] {
            fenced_resume_capacity(capacity)?;
        }
        Ok(())
    }
    fn sign_test_statement(
        pair: &Pair,
        statement: Statement,
        previous: &Committed,
    ) -> Result<Committed> {
        use cec_core::pndr_publication as w;
        use ed25519_dalek::{Signer, SigningKey};

        let mut last = floors(previous)?;
        let identity = guarded(statement.identity())?;
        let mut records: Vec<Vec<u8>> = Vec::new();
        for (phase, domain) in [
            (w::PREPARED_A, 0),
            (w::PREPARED_B, 1),
            (w::COMMIT, 0),
            (w::RESOLVED_COMMIT, 1),
            (w::SETTLED_COMMIT, 0),
        ] {
            let fields = w::RecordFields {
                pair: guarded(pair.identity())?,
                request: statement.request,
                statement: identity,
                revision: last[domain].revision + 1,
                previous: last[domain].cut,
                peer_record: records.last().map_or([0; 32], |raw| w::digest(raw)),
                phase,
                domain: domain as u8,
            };
            let mut raw = guarded(fields.body())?;
            raw.extend(
                SigningKey::from_bytes(&[41 + domain as u8; 32])
                    .sign(&w::signature_message(&raw))
                    .to_bytes(),
            );
            last[domain] = Floor {
                revision: fields.revision,
                cut: w::digest(&raw),
            };
            records.push(raw);
        }
        let records: [Vec<u8>; 5] = records.try_into().map_err(|_| WalletError::Artifact)?;
        guarded(Committed::verify(
            &pair,
            statement,
            records.each_ref().map(Vec::as_slice),
        ))
    }
    fn fenced_resume_capacity(capacity: cec_core::pndr_publication::Capacity) -> Result<()> {
        use cec_core::pndr_publication as w;
        let (pair, raw, _) = signed_discovery(capacity, 1)?;
        let discovery = decode_discovery(&raw, &pair)?;
        let previous = discovery.current;
        let mut fence = previous.statement().clone();
        fence.request = [70; 32];
        fence.kind = w::FENCE;
        fence.native.parent = fence.native.head;
        fence.next_session = [71; 32];
        fence.next_grants = [[72; 32], [73; 32]];
        let fence = sign_test_statement(&pair, fence, &previous)?;
        let epoch = epoch(&fence)?;
        let current = fence.statement();
        let mut published = current.clone();
        published.kind = w::PUBLISH;
        published.request = [74; 32];
        published.generation = epoch.0;
        published.session = epoch.1;
        published.native.parent = current.native.head;
        published.native.head = [75; 32];
        published.native.command_kind = 2;
        published.next_session = [0; 32];
        published.next_grants = [[0; 32]; 2];
        published.expected = [[0; 112]; 2];
        let published = sign_test_statement(&pair, published, &fence)?;
        let history = vec![previous, fence, published];
        check_nam_fenced_resume(
            &pair,
            &history[1],
            &history[1],
            &history[..2],
            epoch.0,
            epoch.1,
        )?;
        check_nam_fenced_resume(&pair, &history[2], &history[1], &history, epoch.0, epoch.1)?;
        for subset in [&history[..1], &history[1..2], &history[2..]] {
            assert!(
                check_nam_fenced_resume(&pair, &history[2], &history[1], subset, epoch.0, epoch.1)
                    .is_err()
            );
        }
        assert!(
            check_nam_fenced_resume(
                &pair,
                &history[2],
                &history[1],
                &history,
                epoch.0 + 1,
                epoch.1
            )
            .is_err()
        );
        assert!(
            check_nam_fenced_resume(&pair, &history[2], &history[1], &history, epoch.0, [76; 32])
                .is_err()
        );
        let mut foreign = pair.clone();
        foreign.original[128] ^= 1;
        assert!(
            check_nam_fenced_resume(
                &foreign,
                &history[2],
                &history[1],
                &history,
                epoch.0,
                epoch.1
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn s06_guarded_fence_adoption_requires_exact_signed_direct_successor() -> Result<()> {
        use cec_core::pndr_publication as w;
        let (pair, raw, _) = signed_discovery(w::Capacity::DposI5LocalV1, 2)?;
        let discovery = decode_discovery(&raw, &pair)?;
        assert!(discovery.current_raw.is_some());
        assert!(same_committed(
            &committed(discovery.current_raw.as_deref().unwrap(), &pair)?,
            &discovery.current
        ));
        let mut history = discovery.history;
        let predecessor = history.last().ok_or(WalletError::Artifact)?;
        let mut statement = predecessor.statement().clone();
        statement.request = [91; 32];
        statement.kind = FENCE;
        statement.native.parent = statement.native.head;
        statement.next_session = [92; 32];
        statement.next_grants = [[93; 32], [94; 32]];
        let fence = sign_test_statement(&pair, statement.clone(), predecessor)?;
        history.push(fence);
        assert!(same_committed(
            s06_fence_predecessor(&pair, &history[2], &history)?,
            &history[1]
        ));
        // A locally absent reply does not permit an old publication or missing
        // signed suffix to stand in for the current, directly linked FENCE.
        assert!(s06_fence_predecessor(&pair, &history[1], &history).is_err());
        assert!(s06_fence_predecessor(&pair, &history[2], &history[..2]).is_err());
        let earlier = decode_discovery(&raw, &pair)?.history.remove(0);
        assert!(s06_fence_predecessor(&pair, &history[2], &[earlier]).is_err());
        for change in 0..4 {
            let mut changed = statement.clone();
            match change {
                0 => {
                    changed.native.head[0] ^= 1;
                    changed.native.parent = changed.native.head;
                }
                1 => changed.native.archive_digest[0] ^= 1,
                2 => changed.generation += 1,
                _ => changed.session[0] ^= 1,
            }
            let changed = sign_test_statement(&pair, changed, &history[1])?;
            let mut changed_history = decode_discovery(&raw, &pair)?.history;
            changed_history.push(changed);
            assert!(s06_fence_predecessor(&pair, &changed_history[2], &changed_history).is_err());
        }
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(s06_fence_predecessor(&foreign, &history[2], &history).is_err());
        // Keep the generic imported-guarded refusal unchanged.
        assert!(imported_guarded_current(history[2].statement(), history[2].statement()).is_err());
        Ok(())
    }

    #[test]
    fn s06_guarded_fence_retention_interruption_keeps_exact_data_and_guard() -> Result<()> {
        use cec_core::pndr_publication as w;
        let (pair, raw, _) = signed_discovery(w::Capacity::DposI5LocalV1, 1)?;
        let mut history = decode_discovery(&raw, &pair)?.history;
        let previous = &history[0];
        let mut statement = previous.statement().clone();
        statement.kind = FENCE;
        statement.request = [95; 32];
        statement.native.parent = statement.native.head;
        statement.next_session = [96; 32];
        statement.next_grants = [[97; 32], [98; 32]];
        let certificate = sign_test_statement(&pair, statement, previous)?;
        let statement = guarded(certificate.statement().encode())?;
        let mut exact = (statement.len() as u32).to_be_bytes().to_vec();
        exact.extend(statement);
        exact.push(5);
        for record in certificate.records() {
            exact.extend((record.bytes().len() as u32).to_be_bytes());
            exact.extend(record.bytes());
        }
        assert!(same_committed(&committed(&exact, &pair)?, &certificate));
        let (generation, session) = epoch(&certificate)?;
        history.push(certificate);
        s06_fence_predecessor(&pair, &history[1], &history)?;
        let root = imported_guarded_fixture();
        directory(&root.join("public-pages.original-sources")).unwrap();
        let head = root.join("restored/keyring/current-head");
        let before = fs::read(&head).unwrap();
        assert!(s06_imported_fence_shape(&root).unwrap());
        assert!(matches!(
            s06_imported_fence_resume(&root),
            Err(WalletError::Network)
        ));
        // Even genuine certificate bytes classify local DATA only. Re-entry
        // still authenticates original inputs, complete history and quarantine.
        let fence = root.join("same-pair-fence");
        retain_exact(&fence, &exact).unwrap();
        assert_eq!(
            s06_replay_pages(&root, false)?,
            root.join("public-pages-resume-01")
        );
        directory(&root.join("public-pages-resume-01.original-sources")).unwrap();
        assert_eq!(
            s06_replay_pages(&root, false)?,
            root.join("public-pages-resume-02")
        );
        directory(&root.join("public-pages-resume-01")).unwrap();
        assert_eq!(
            s06_replay_pages(&root, true)?,
            root.join("public-pages-resume-01")
        );
        directory(&root.join("owner")).unwrap();
        assert!(s06_imported_fence_shape(&root).unwrap());
        assert!(!p10_imported_guarded_shape(&root).unwrap());
        retain_exact(&fence, &exact).unwrap();
        assert!(retain_exact(&fence, b"different certificate DATA").is_err());
        let mut conflicting = exact.clone();
        *conflicting.last_mut().unwrap() ^= 1;
        assert!(matches!(
            retain_exact(&fence, &conflicting),
            Err(WalletError::JournalRollback)
        ));
        assert_eq!(read(&fence, exact.len())?.as_slice(), exact.as_slice());
        // Once the context is retained, only the existing authenticated writer
        // resume can reopen. The new imported DATA classifier does not accept it.
        let mut context = generation.to_be_bytes().to_vec();
        context.extend(session);
        retain_exact(&root.join("writer-context"), &context).unwrap();
        retain_exact(&root.join("writer-context"), &context).unwrap();
        assert!(!s06_imported_fence_shape(&root).unwrap());
        assert!(
            root.join("restored/keyring/pndr-restore-incomplete")
                .is_file()
        );
        assert!(!root.join("restore-complete").exists());
        assert_eq!(fs::read(head).unwrap(), before);
        fs::remove_dir_all(root).unwrap();
        Ok(())
    }

    #[test]
    fn s04_s06_stale_writer_ancestry_accepts_earlier_original_and_refuses_missing_or_crossed_steps()
    -> Result<()> {
        use cec_core::pndr_publication as w;
        let (pair, raw, _) = signed_discovery(w::Capacity::DposI5LocalV1, 3)?;
        let mut history = decode_discovery(&raw, &pair)?.history;
        let predecessor = history.last().ok_or(WalletError::Artifact)?;
        let mut statement = predecessor.statement().clone();
        statement.request = [81; 32];
        statement.kind = FENCE;
        statement.native.parent = statement.native.head;
        statement.next_session = [82; 32];
        statement.next_grants = [[83; 32], [84; 32]];
        let fence = sign_test_statement(&pair, statement, predecessor)?;
        history.push(fence);
        assert_ne!(
            history[0].statement().native.head,
            history[3].statement().native.head
        );
        for root in [
            cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            cec_core::pndr_wallet_s01b_binding::RUN_ROOT,
            cec_core::pndr_swaps_s04_binding::ROOTS[0],
        ] {
            let check = |pair: &Pair,
                         saved: &Committed,
                         fence: &Committed,
                         history: &[Committed]| {
                check_nam_stale_writer_fence(Path::new(root), pair, saved, fence, history, [82; 32])
            };
            check(&pair, &history[0], &history[3], &history)?;
            check(&pair, &history[2], &history[3], &history)?;
            assert!(check(&pair, &history[0], &history[3], &history[1..]).is_err());
            assert!(check(&pair, &history[0], &history[3], &history[..3]).is_err());
            let missing_middle = history.remove(1);
            assert!(check(&pair, &history[0], &history[2], &history).is_err());
            history.insert(1, missing_middle);
            for mutate in 0..3 {
                let mut changed = history[1].statement().clone();
                match mutate {
                    0 => changed.session = [85; 32],
                    1 => changed.generation += 1,
                    _ => changed.native.parent = [86; 32],
                }
                let changed = sign_test_statement(&pair, changed, &history[0])?;
                let original = std::mem::replace(&mut history[1], changed);
                assert!(check(&pair, &history[0], &history[3], &history).is_err());
                history[1] = original;
            }
            let mut foreign = pair.clone();
            foreign.original[0] ^= 1;
            assert!(check(&foreign, &history[0], &history[3], &history).is_err());
        }
        Ok(())
    }

    #[test]
    fn p10_stale_publication_artifact_uses_genuine_signed_writer_not_a_status_boolean() -> Result<()>
    {
        use ed25519_dalek::{Signer, SigningKey};
        for capacity in [
            cec_core::pndr_publication::Capacity::DposI5LocalV1,
            cec_core::pndr_publication::Capacity::S28LocalV1,
        ] {
            let (pair, raw, _) = signed_discovery(capacity, 1)?;
            let discovery = decode_discovery(&raw, &pair)?;
            for domain in 0..2 {
                let mut cap = b"PNDRJ12C\x01".to_vec();
                for field in [
                    pair.original[..32].try_into().unwrap(),
                    pair.domains[domain].service,
                    [20; 32],
                    [21; 32],
                    [22; 32],
                    [23; 32],
                    [24; 32],
                    [25; 32],
                    discovery.current.statement().session,
                ] {
                    cap.extend(field);
                }
                cap.extend(discovery.current.statement().generation.to_be_bytes());
                cap.push(2);
                assert_eq!(cap.len(), 306);
                let mut message = b"CEC-PNDR-S12E-AUTH\x01".to_vec();
                message.push(1);
                message.extend(306u32.to_be_bytes());
                message.extend(&cap);
                cap.extend(
                    SigningKey::from_bytes(&[41 + domain as u8; 32])
                        .sign(&message)
                        .to_bytes(),
                );
                p10_writer_header(&cap, &pair, domain, discovery.current.statement())?;
                let frame = p10_prepare_request(&cap, &discovery.current, domain)?;
                assert_eq!(&frame[4..13], b"PNDRPUBQ\x01");
                assert_eq!(frame[13], 1);
                assert_eq!(&frame[14..384], &cap);
                {
                    let probe = nam_current_writer_auth_header(&frame, [91; 32])?;
                    assert_eq!(probe.len(), 420);
                    assert_eq!(&probe[..4], &416u32.to_be_bytes());
                    assert_eq!(probe[13], 14);
                    assert_eq!(&probe[14..384], &cap);
                    assert_eq!(&probe[384..416], &[91; 32]);
                    assert_eq!(&probe[416..420], &0u32.to_be_bytes());
                    assert!(nam_current_writer_auth_header(&frame, [0; 32]).is_err());
                    let mut bad = frame.clone();
                    bad[416] ^= 1;
                    assert!(nam_current_writer_auth_header(&bad, [91; 32]).is_err());
                    let mut accepted = 43u32.to_be_bytes().to_vec();
                    accepted.extend(b"PNDRPUBR\x01");
                    accepted.extend([14, 0]);
                    accepted.extend([91; 32]);
                    assert!(p10_stale_writer_denial(&accepted).is_err());
                }

                assert_eq!(
                    u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize,
                    frame.len() - 4
                );
                let mut changed = cap.clone();
                changed[306] ^= 1;
                assert!(
                    p10_writer_header(&changed, &pair, domain, discovery.current.statement())
                        .is_err()
                );
                assert!(
                    p10_writer_header(&cap, &pair, 1 - domain, discovery.current.statement())
                        .is_err()
                );
                changed = cap;
                changed[304] ^= 1;
                assert!(
                    p10_writer_header(&changed, &pair, domain, discovery.current.statement())
                        .is_err()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn s06_current_writer_positive_control_requires_exact_success_query_and_empty_body() {
        let query = [91; 32];
        let mut accepted = 43u32.to_be_bytes().to_vec();
        accepted.extend(b"PNDRPUBR\x01");
        accepted.extend([14, 0]);
        accepted.extend(query);
        assert!(current_writer_positive_response(&accepted, query).is_ok());
        assert!(current_writer_positive_response(&accepted, [0; 32]).is_err());
        assert!(current_writer_positive_response(&accepted, [92; 32]).is_err());
        for at in 0..accepted.len() {
            let mut changed = accepted.clone();
            changed[at] ^= 1;
            assert!(
                current_writer_positive_response(&changed, query).is_err(),
                "byte {at}"
            );
        }
        for length in 0..accepted.len() {
            assert!(current_writer_positive_response(&accepted[..length], query).is_err());
        }
        accepted.push(0);
        assert!(current_writer_positive_response(&accepted, query).is_err());
        let mut denied = 43u32.to_be_bytes().to_vec();
        denied.extend(b"PNDRS09R\x01");
        denied.extend([0, 1]);
        denied.extend([0; 32]);
        assert!(current_writer_positive_response(&denied, query).is_err());
    }

    #[test]
    fn p10_stale_writer_requires_only_exact_anonymous_preauthorization_denial() {
        let mut denied = 43u32.to_be_bytes().to_vec();
        denied.extend(b"PNDRS09R\x01");
        denied.extend([0, 1]); // No reflected operation; actual DENIED class.
        denied.extend([0; 32]); // No reflected query.
        assert!(p10_stale_writer_denial(&denied).is_ok());
        // Every byte belongs to the fixed refusal contract. This rejects a
        // success, another family/class, reflected operation/query and bad size.
        for at in 0..denied.len() {
            let mut changed = denied.clone();
            changed[at] ^= 1;
            assert!(p10_stale_writer_denial(&changed).is_err(), "byte {at}");
        }
        for length in 0..denied.len() {
            assert!(p10_stale_writer_denial(&denied[..length]).is_err());
        }
        let mut extended = denied.clone();
        extended.push(0);
        assert!(p10_stale_writer_denial(&extended).is_err());
        let mut detailed_stale = denied;
        detailed_stale[4..13].copy_from_slice(b"PNDRPUBR\x01");
        detailed_stale[13] = 1;
        detailed_stale[14] = 9;
        assert!(p10_stale_writer_denial(&detailed_stale).is_err());
    }

    #[test]
    fn discovery_v3_decodes_full_signed_capacity_and_refuses_old_or_changed_frames() -> Result<()> {
        use cec_core::pndr_publication::Capacity;
        let capacity = Capacity::S28LocalV1;
        let (pair, raw, count_offset) = signed_discovery(capacity, capacity.max_transactions())?;
        let decoded = decode_discovery(&raw, &pair)?;
        assert_eq!(decoded.history.len(), capacity.max_transactions());
        assert_eq!(decoded.providers[0].len(), 1);
        assert_eq!(decoded.providers[1].len(), 1);
        let mut old = raw.clone();
        old[9] = 2;
        assert!(matches!(
            decode_discovery(&old, &pair),
            Err(WalletError::Artifact)
        ));
        for count in [0, capacity.max_transactions() + 1] {
            let mut oversized = raw.clone();
            oversized[count_offset..count_offset + 2]
                .copy_from_slice(&(count as u16).to_be_bytes());
            assert!(matches!(
                decode_discovery(&oversized, &pair),
                Err(WalletError::Limit)
            ));
        }
        assert!(decode_discovery(&raw[..count_offset + 1], &pair).is_err());
        let mut corrupt_signature = raw;
        corrupt_signature[count_offset - 1] ^= 1;
        assert!(decode_discovery(&corrupt_signature, &pair).is_err());
        Ok(())
    }

    #[test]
    fn i5_discovery_requires_its_independent_signed_capacity_identity() -> Result<()> {
        use cec_core::pndr_publication::Capacity;
        let (pair, raw, offset) = signed_discovery(Capacity::DposI5LocalV1, 2)?;
        assert_eq!(decode_discovery(&raw, &pair)?.history.len(), 2);
        let mut mixed = raw.clone();
        mixed[10..42].copy_from_slice(&Capacity::S28LocalV1.identity());
        assert!(decode_discovery(&mixed, &pair).is_err());
        let mut missing = raw.clone();
        missing.drain(10..42);
        assert!(decode_discovery(&missing, &pair).is_err());
        let mut excessive = raw.clone();
        excessive[offset..offset + 2]
            .copy_from_slice(&((pair.capacity.max_transactions() + 1) as u16).to_be_bytes());
        assert!(decode_discovery(&excessive, &pair).is_err());
        assert!(decode_discovery(&raw[..raw.len() - 1], &pair).is_err());
        Ok(())
    }

    #[test]
    fn pre_history_resume_refuses_any_later_restore_state() {
        let root = std::env::temp_dir().join(format!(
            "cec-pre-history-resume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        directory(&root.join("original-inputs")).unwrap();
        write(&root.join("engine-genesis.json"), b"shape-only").unwrap();
        assert!(pre_history_resume(&root).unwrap());
        for name in ["history-cache", "restored", "writer-context"] {
            write(&root.join(name), b"retained-state").unwrap();
            assert!(!pre_history_resume(&root).unwrap());
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_file(root.join("engine-genesis.json")).unwrap();
        assert!(!pre_history_resume(&root).unwrap());
        fs::remove_dir(root.join("original-inputs")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn empty_archive_resume_preserves_inputs_and_refuses_added_or_nonempty_state() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "cec-empty-archive-resume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        for name in [
            "original-inputs",
            "history-cache",
            "observer-verifier",
            "archive-work",
        ] {
            directory(&root.join(name)).unwrap();
        }
        write(
            &root.join("engine-genesis.json"),
            b"shape-only; no authority",
        )
        .unwrap();
        let original = root.join("original-inputs/kit-materialized");
        write(&original, b"retained-original-inputs").unwrap();
        let before = fs::read(&original).unwrap();
        let original_inode = fs::symlink_metadata(&original).unwrap().ino();
        assert!(empty_archive_resume(&root).unwrap());
        for name in ["history-cache", "observer-verifier", "archive-work"] {
            let retained = root.join(name).join("retained-state");
            write(&retained, b"must not erase").unwrap();
            assert!(!empty_archive_resume(&root).unwrap());
            assert_eq!(fs::read(&retained).unwrap(), b"must not erase");
            fs::remove_file(retained).unwrap();
        }
        for name in ["writer-context", "same-pair-fence", "restored"] {
            write(&root.join(name), b"later-state").unwrap();
            assert!(!empty_archive_resume(&root).unwrap());
            fs::remove_file(root.join(name)).unwrap();
        }
        let observer = root.join("observer-verifier");
        fs::set_permissions(&observer, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            empty_archive_resume(&root),
            Err(WalletError::Permissions)
        ));
        fs::set_permissions(&observer, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir(&observer).unwrap();
        let target = root.join("history-cache");
        std::os::unix::fs::symlink(&target, &observer).unwrap();
        // The legacy custody boundary sees the alias before the later shape
        // permission check. Its joint Permissions error maps to RecoveryGuarded.
        assert!(matches!(
            cec_abci::local_custody::refuse_legacy(&observer),
            Err(cec_abci::joint_head::Error::Permissions)
        ));
        assert!(matches!(
            empty_archive_resume(&root),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(fs::read_link(&observer).unwrap(), target);
        assert_eq!(fs::read(&original).unwrap(), before);
        assert_eq!(
            fs::symlink_metadata(&original).unwrap().ino(),
            original_inode
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn w03_pre_archive_observer_shape_is_exact_empty_private_and_preserves_inputs() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "cec-w03-pre-observer-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        for name in ["original-inputs", "history-cache", "observer-verifier"] {
            directory(&root.join(name)).unwrap();
        }
        write(
            &root.join("engine-genesis.json"),
            b"retained public genesis",
        )
        .unwrap();
        let original = root.join("original-inputs/original");
        write(&original, b"retained exact original factor").unwrap();
        assert!(w03_pre_archive_observer_shape(&root).unwrap());
        assert!(
            w03_pre_archive_observer_resume(&root).is_err(),
            "foreign route refuses"
        );
        for name in [
            "archive-work",
            "writer-context",
            "same-pair-fence",
            "restored",
            "extra",
        ] {
            write(&root.join(name), b"retained later data").unwrap();
            assert!(!w03_pre_archive_observer_shape(&root).unwrap());
            fs::remove_file(root.join(name)).unwrap();
        }
        for name in ["history-cache", "observer-verifier"] {
            let retained = root.join(name).join("retained");
            write(&retained, b"must survive refusal").unwrap();
            assert!(!w03_pre_archive_observer_shape(&root).unwrap());
            assert_eq!(fs::read(&retained).unwrap(), b"must survive refusal");
            fs::remove_file(&retained).unwrap();
        }
        for name in ["original-inputs", "history-cache", "observer-verifier"] {
            let path = root.join(name);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                w03_pre_archive_observer_shape(&root),
                Err(WalletError::Permissions)
            ));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let observer = root.join("observer-verifier");
        fs::remove_dir(&observer).unwrap();
        std::os::unix::fs::symlink(root.join("history-cache"), &observer).unwrap();
        assert!(matches!(
            w03_pre_archive_observer_shape(&root),
            Err(WalletError::Permissions)
        ));
        assert_eq!(
            fs::read(&original).unwrap(),
            b"retained exact original factor"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_archive_resume_refuses_genuine_signed_current_or_historical_fence() -> Result<()> {
        use cec_core::pndr_publication as w;
        let (pair, raw, _) = signed_discovery(w::Capacity::DposI5LocalV1, 2)?;
        let discovery = decode_discovery(&raw, &pair)?;
        require_unfenced_archive_discovery(&discovery)?;
        let previous = discovery.current;
        let mut statement = previous.statement().clone();
        statement.kind = w::FENCE;
        statement.request = [90; 32];
        statement.native.parent = statement.native.head;
        statement.next_session = [91; 32];
        statement.next_grants = [[92; 32], [93; 32]];
        let fence = sign_test_statement(&pair, statement, &previous)?;
        let guarded = Discovery {
            current: fence,
            current_raw: None,
            history: vec![previous],
            providers: [vec![], vec![]],
        };
        assert!(matches!(
            require_unfenced_archive_discovery(&guarded),
            Err(WalletError::RecoveryGuarded)
        ));
        let fence = guarded.current;
        let (generation, session) = epoch(&fence)?;
        let mut statement = fence.statement().clone();
        statement.kind = w::PUBLISH;
        statement.request = [94; 32];
        statement.generation = generation;
        statement.session = session;
        statement.native.head = [95; 32];
        statement.native.command_kind = 2;
        statement.next_session = [0; 32];
        statement.next_grants = [[0; 32]; 2];
        statement.expected = [[0; 112]; 2];
        let mut history = guarded.history;
        let current = sign_test_statement(&pair, statement, &fence)?;
        history.push(fence);
        let guarded = Discovery {
            current,
            current_raw: None,
            history,
            providers: [vec![], vec![]],
        };
        assert!(matches!(
            require_unfenced_archive_discovery(&guarded),
            Err(WalletError::RecoveryGuarded)
        ));
        Ok(())
    }

    fn imported_guarded_fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "cec-imported-guarded-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        for name in [
            "original-inputs",
            "archive-work",
            "observer-verifier",
            "history-cache",
            "public-pages",
            "restored",
            "restored/data",
            "restored/data/objects",
            "restored/keyring",
        ] {
            directory(&root.join(name)).unwrap();
        }
        for name in [
            "engine-genesis.json",
            "restored/keyring/current-head",
            "restored/keyring/identity.txt",
            "restored/keyring/pndr-publication-v1",
            "restored/keyring/writer.lock",
        ] {
            write(&root.join(name), b"shape-only; no authority").unwrap();
        }
        write(
            &root.join("restored/keyring/pndr-restore-incomplete"),
            b"CEC-OWNER-RESTORE-INCOMPLETE\n",
        )
        .unwrap();
        let recovered = root
            .join("archive-work")
            .join(IMPORTED_GUARDED_ARCHIVE_WORKER);
        directory(&recovered).unwrap();
        for name in ["descriptor.recovered", "native.recovered"] {
            write(&recovered.join(name), b"shape-only; no authority").unwrap();
        }
        root
    }

    #[test]
    fn p10_guarded_import_shape_remains_non_authorizing_and_exact() {
        let root = imported_guarded_fixture();
        directory(&root.join("public-pages.original-sources")).unwrap();
        let head = root.join("restored/keyring/current-head");
        let before = fs::read(&head).unwrap();
        let inode = fs::symlink_metadata(&head).unwrap().ino();
        assert!(p10_imported_guarded_shape(&root).unwrap());
        assert!(matches!(
            p10_imported_guarded_resume(&root),
            Err(WalletError::Network)
        ));
        let selected = Path::new(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT);
        for foreign in [
            selected.parent().unwrap().join("./operator"),
            selected.parent().unwrap().join("other"),
            Path::new(cec_core::pndr_p9_binding::RUN_ROOT).join("restored/operator"),
        ] {
            assert!(matches!(
                p10_imported_guarded_resume(&foreign),
                Err(WalletError::Network)
            ));
        }
        assert!(!imported_guarded_resume(&root).unwrap());
        for name in [
            "same-pair-fence",
            "writer-context",
            "restore-complete",
            "public-pages-resume-01",
            "unexpected",
        ] {
            write(&root.join(name), b"phase DATA; never authority").unwrap();
            assert!(!p10_imported_guarded_shape(&root).unwrap());
            fs::remove_file(root.join(name)).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        let sources = root.join("public-pages.original-sources");
        fs::set_permissions(&sources, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            p10_imported_guarded_shape(&root),
            Err(WalletError::Permissions)
        ));
        fs::set_permissions(&sources, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join("restored/keyring/pndr-restore-incomplete"),
            b"changed",
        )
        .unwrap();
        assert!(matches!(
            p10_imported_guarded_shape(&root),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(fs::read(&head).unwrap() == before);
        assert_eq!(fs::symlink_metadata(&head).unwrap().ino(), inode);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn imported_guarded_resume_is_exact_phase_data_and_preserves_retained_head() {
        let root = imported_guarded_fixture();
        let head = root.join("restored/keyring/current-head");
        let before = fs::read(&head).unwrap();
        let inode = fs::symlink_metadata(&head).unwrap().ino();
        assert!(!pre_history_resume(&root).unwrap());
        assert!(imported_guarded_resume(&root).unwrap());
        for name in [
            "writer-context",
            "same-pair-fence",
            "restore-complete",
            "unexpected",
        ] {
            write(&root.join(name), b"retained-state").unwrap();
            assert!(!imported_guarded_resume(&root).unwrap());
            fs::remove_file(root.join(name)).unwrap();
        }
        assert_eq!(fs::read(&head).unwrap(), before);
        assert_eq!(fs::symlink_metadata(&head).unwrap().ino(), inode);
        fs::write(
            root.join("restored/keyring/pndr-restore-incomplete"),
            b"changed",
        )
        .unwrap();
        assert!(matches!(
            imported_guarded_resume(&root),
            Err(WalletError::RecoveryGuarded)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn imported_guarded_resume_refuses_nonprivate_or_wrong_types() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = imported_guarded_fixture();
        let head = root.join("restored/keyring/current-head");
        let before = fs::read(&head).unwrap();
        let head_inode = fs::symlink_metadata(&head).unwrap().ino();
        fs::set_permissions(&head, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            imported_guarded_resume(&root),
            Err(WalletError::Permissions)
        ));
        fs::set_permissions(&head, fs::Permissions::from_mode(0o600)).unwrap();
        let pages = root.join("public-pages");
        fs::set_permissions(&pages, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            imported_guarded_resume(&root),
            Err(WalletError::Permissions)
        ));
        fs::set_permissions(&pages, fs::Permissions::from_mode(0o700)).unwrap();
        let lock = root.join("restored/keyring/writer.lock");
        fs::remove_file(&lock).unwrap();
        directory(&lock).unwrap();
        assert!(matches!(
            imported_guarded_resume(&root),
            Err(WalletError::Permissions)
        ));
        fs::remove_dir(&lock).unwrap();
        symlink(&head, &lock).unwrap();
        // An alias is rejected at the outer legacy-custody boundary, before
        // the later regular-file predicate. Do not accept arbitrary errors.
        assert!(matches!(
            cec_abci::local_custody::refuse_legacy(&lock),
            Err(cec_abci::joint_head::Error::Permissions)
        ));
        assert!(matches!(
            imported_guarded_resume(&root),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(fs::read_link(&lock).unwrap(), head);
        assert_eq!(fs::read(&head).unwrap(), before);
        assert_eq!(fs::symlink_metadata(&head).unwrap().ino(), head_inode);
        assert_eq!(fs::symlink_metadata(&head).unwrap().mode() & 0o7777, 0o600);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn imported_guarded_replay_pages_requires_one_absent_path_and_retains_old_pages() {
        let root = imported_guarded_fixture();
        let old = root.join("public-pages");
        write(&old.join("retained-page"), b"retained failed replay DATA").unwrap();
        let inode = fs::symlink_metadata(&old).unwrap().ino();
        let fresh = imported_guarded_replay_pages(&root).unwrap();
        assert_eq!(fresh, root.join("public-pages-resume-01"));
        assert!(!fresh.exists());
        directory(&fresh).unwrap();
        assert!(matches!(
            imported_guarded_replay_pages(&root),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(!root.join("public-pages-resume-02").exists());
        assert_eq!(fs::symlink_metadata(&old).unwrap().ino(), inode);
        assert_eq!(
            fs::read(old.join("retained-page")).unwrap(),
            b"retained failed replay DATA"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn imported_guarded_current_refuses_fence_advanced_or_other_profile() -> Result<()> {
        let (pair, raw, _) =
            signed_discovery(cec_core::pndr_publication::Capacity::DposI5LocalV1, 1)?;
        let discovered = decode_discovery(&raw, &pair)?;
        let current = discovered.current.statement();
        imported_guarded_current(current, current)?;
        for change in [0, 1, 2] {
            let mut changed = current.clone();
            match change {
                0 => changed.kind = FENCE,
                1 => changed.generation += 1,
                _ => changed.native.head[0] ^= 1,
            }
            assert!(matches!(
                imported_guarded_current(current, &changed),
                Err(WalletError::JournalRollback)
            ));
        }
        let mut other = current.clone();
        other.capacity = cec_core::pndr_publication::Capacity::S28LocalV1;
        assert!(imported_guarded_current(&other, &other).is_err());
        Ok(())
    }

    #[test]
    fn resume_rejects_added_replacement_authority_and_missing_originals() {
        let root = std::env::temp_dir().join(format!(
            "cec-s30-originals-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let imported = root.join("imported");
        let retained = root.join("retained");
        for path in [&imported, &retained] {
            directory(path).unwrap();
            write(&path.join("original"), &[1; 160]).unwrap();
        }
        assert!(same_original_inputs(&imported, &retained).is_ok());
        write(
            &retained.join("replacement-bootstrap"),
            b"post-loss-authority",
        )
        .unwrap();
        assert!(matches!(
            same_original_inputs(&imported, &retained),
            Err(WalletError::JournalRollback)
        ));
        fs::remove_file(retained.join("replacement-bootstrap")).unwrap();
        fs::remove_file(retained.join("original")).unwrap();
        assert!(matches!(
            same_original_inputs(&imported, &retained),
            Err(WalletError::JournalRollback)
        ));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn original_history_source_rejects_unknown_fields() {
        assert!(serde_json::from_str::<OriginalHistorySource>(r#"{"schema":"cec-pndr-original-history-source-v1","engine_genesis_sha256_hex":"00","address":"127.0.0.1:1","latest_height":6}"#).is_err());
        let mut r = Reader {
            raw: &[0, 0, 0, 2, 1],
            at: 0,
        };
        assert!(r.blob(65536).is_err());
    }
}

/// Independently selected current I5 initialization trust saved BEFORE the first
/// original kit export. Public bytes appoint no authority unless authenticated
/// as that original kit's HistoryTrust file and checked against its original card.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentHistorySourceV2 {
    pub schema: String,
    pub profile: String,
    pub source: OriginalHistorySource,
    pub genesis_artifact_hex: String,
    pub proof_hex: String,
    pub policy_hex: String,
    pub descriptor_hex: String,
    pub local_authorization_b64: String,
}
/// Exact current NAM recovery roles selected before original kit export.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamHistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const NAM_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-nam-history-source-v1";
impl NamHistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if value.schema != NAM_HISTORY_SOURCE_SCHEMA
            || value.history.profile != "nam-local-v1"
            || !value.history_helper_path.is_absolute()
            || value
                .history_helper_path
                .as_os_str()
                .as_encoded_bytes()
                .split(|b| *b == b'/')
                .any(|p| p == b"." || p == b"..")
        {
            return Err(WalletError::Network);
        }
        original_pin(&value.history_helper_sha256_hex)?;
        value.history.validate(original)?;
        cec_core::pndr_nam_binding::verify(&value.binding).map_err(|_| WalletError::Network)?;
        Ok(value)
    }
}

/// Current NAM healthy original-pair recovery uses the shared FENCE engine.
/// Its independently selected fixture binding grants no replacement or restricted
/// DPoS authority, and is part of the original kit before later receipts.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamS12HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const NAM_S12_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-nam-s12-history-source-v1";
impl NamS12HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &value,
            original,
            NAM_S12_HISTORY_SOURCE_SCHEMA,
            "nam-s12-local-v1",
            cec_core::pndr_nam_s12_binding::verify,
        )?;
        Ok(value)
    }
}

/// S06's original kit binds its own current native history and healthy pair.
/// This wrapper never converts a retained NAM or P10/P11 history source.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DposS06HistorySourceV3 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const DPOS_S06_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-dpos-s06-history-source-v3";
impl From<DposS06HistorySourceV3> for NamS12HistorySourceV1 {
    fn from(value: DposS06HistorySourceV3) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl DposS06HistorySourceV3 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        // Validate the common carrier once; profile/schema and binding verifier
        // remain explicit so no historical source gains S06 authority.
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            DPOS_S06_HISTORY_SOURCE_SCHEMA,
            "dpos-s06-local-v3",
            cec_core::pndr_dpos_s06_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
/// Fresh S01B original history and exact role pins, distinct from S06 authority.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletS01bHistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const WALLET_W06_S06_R2_HISTORY_SOURCE_SCHEMA: &str =
    cec_core::pndr_wallet_w06_s06_r2_binding::R2_HISTORY_SCHEMA;
pub const WALLET_W06_S06_R5_HISTORY_SOURCE_SCHEMA: &str =
    cec_core::pndr_wallet_w06_s06_r2_binding::R5_HISTORY_SCHEMA;
pub const WALLET_W06_S06_R4_HISTORY_SOURCE_SCHEMA: &str =
    cec_core::pndr_wallet_w06_s06_r2_binding::R4_HISTORY_SCHEMA;
pub const WALLET_W06_S06_R3_HISTORY_SOURCE_SCHEMA: &str =
    cec_core::pndr_wallet_w06_s06_r2_binding::R3_HISTORY_SCHEMA;
pub const WALLET_W06_S06_HISTORY_SOURCE_SCHEMA: &str = "cec-wallet-w06-w10-s06-history-source-v1";
pub const WALLET_S05B_HISTORY_SOURCE_SCHEMA: &str = "cec-wallet-w06-w10-s05b-history-source-v1";
/// Original setup material only: this profile appoints no Restore destination.
pub const WALLET_S07R1_HISTORY_SOURCE_SCHEMA: &str = "cec-wallet-w06-w10-s07r1-history-source-v1";
pub const WALLET_W06_S10_HISTORY_SOURCE_SCHEMA: &str =
    cec_core::pndr_wallet_w06_s10_binding::HISTORY_SCHEMA;
pub const WALLET_S10_HISTORY_SOURCE_SCHEMA: &str =
    "cec-pndr-original-wallet-w04-w05-s10-history-source-v1";
pub const DPOS_B04_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-dpos-b04-history-source-v1";
pub const DPOS_B06_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-dpos-b06-f1-history-source-v1";
pub const DPOS_S02_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-dpos-s02-history-source-v1";
pub const WALLET_S09_HISTORY_SOURCE_SCHEMA: &str =
    "cec-pndr-original-wallet-w04-w05-s09-history-source-v1";
pub const WALLET_S08_HISTORY_SOURCE_SCHEMA: &str =
    "cec-pndr-original-wallet-w04-w05-s08-history-source-v1";
pub const WALLET_S02_HISTORY_SOURCE_SCHEMA: &str =
    "cec-pndr-original-wallet-w04-w05-s02-history-source-v1";
pub const WALLET_S01B_HISTORY_SOURCE_SCHEMA: &str =
    "cec-pndr-original-wallet-w04-w05-s01b-history-source-v1";
/// Closed dispatch for the two authenticated protected-wallet purposes sharing
/// one isolated layout. Each keeps its own history/profile/permit binding.
pub(crate) fn decode_protected_wallet_history(
    raw: &[u8],
    original: &[u8; 160],
) -> Result<NamS12HistorySourceV1> {
    if raw.len() > MAX_HISTORY_SOURCE_BYTES {
        return Err(WalletError::Limit);
    }
    let value: NamS12HistorySourceV1 =
        serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    match value.schema.as_str() {
        cec_core::pndr_wallet_w06_s09_binding::PRIMARY_HISTORY_SCHEMA
        | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_HISTORY_SCHEMA
        | cec_core::pndr_wallet_w06_s09_binding::FINAL_HISTORY_SCHEMA
        | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_HISTORY_SCHEMA
        | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_HISTORY_SCHEMA => {
            let route = cec_core::pndr_wallet_w06_s09_binding::for_profile(&value.history.profile)
                .ok_or(WalletError::Network)?;
            if route.history_schema != value.schema {
                return Err(WalletError::Network);
            }
            validate_original_pair_history(
                &value,
                original,
                route.history_schema,
                route.profile,
                cec_core::pndr_wallet_w06_s09_binding::verify,
            )?;
        }
        SWAPS_S18_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            SWAPS_S18_HISTORY_SOURCE_SCHEMA,
            "swaps-s18-local-v1",
            cec_core::pndr_swaps_s18_binding::verify,
        )?,
        DPOS_B04_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            DPOS_B04_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_dpos_b04_binding::PROFILE,
            cec_core::pndr_dpos_b04_binding::verify,
        )?,
        DPOS_B06_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            DPOS_B06_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_dpos_b06_binding::PROFILE,
            cec_core::pndr_dpos_b06_binding::verify,
        )?,
        DPOS_S02_HISTORY_SOURCE_SCHEMA => {
            let permit =
                cec_core::cj::parse(&value.history.authorization()?, MAX_HISTORY_SOURCE_BYTES)
                    .map_err(|_| WalletError::Artifact)?;
            let run = Path::new(permit["run_root"].as_str().ok_or(WalletError::Network)?);
            validate_original_pair_history(
                &value,
                original,
                DPOS_S02_HISTORY_SOURCE_SCHEMA,
                cec_core::pndr_dpos_s02_binding::PROFILE,
                |binding| cec_core::pndr_dpos_s02_binding::verify_for_run(binding, run),
            )?;
        }
        WALLET_W06_S06_R2_HISTORY_SOURCE_SCHEMA
        | WALLET_W06_S06_R3_HISTORY_SOURCE_SCHEMA
        | WALLET_W06_S06_R4_HISTORY_SOURCE_SCHEMA
        | WALLET_W06_S06_R5_HISTORY_SOURCE_SCHEMA => {
            let route =
                cec_core::pndr_wallet_w06_s06_r2_binding::for_profile(&value.history.profile)
                    .ok_or(WalletError::Network)?;
            if route.history_schema != value.schema {
                return Err(WalletError::Network);
            }
            validate_original_pair_history(
                &value,
                original,
                route.history_schema,
                route.profile,
                cec_core::pndr_wallet_w06_s06_r2_binding::verify,
            )?;
        }
        WALLET_W06_S06_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_W06_S06_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_wallet_w06_s06_binding::PROFILE,
            cec_core::pndr_wallet_w06_s06_binding::verify,
        )?,
        WALLET_W06_S10_HISTORY_SOURCE_SCHEMA => {
            let route = cec_core::pndr_wallet_w06_s10_binding::for_profile(&value.history.profile)
                .ok_or(WalletError::Network)?;
            let checked = cec_core::pndr_wallet_w06_s10_binding::verify(&value.binding)
                .map_err(|_| WalletError::Network)?;
            if checked.owners[0].owner_root != Path::new(route.owner) {
                return Err(WalletError::Network);
            }
            validate_original_pair_history(
                &value,
                original,
                WALLET_W06_S10_HISTORY_SOURCE_SCHEMA,
                route.profile,
                cec_core::pndr_wallet_w06_s10_binding::verify,
            )?;
        }
        WALLET_S07R1_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S07R1_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_wallet_s07r1_binding::PROFILE,
            cec_core::pndr_wallet_s07r1_binding::verify,
        )?,
        WALLET_S05B_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S05B_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_wallet_s05b_binding::PROFILE,
            cec_core::pndr_wallet_s05b_binding::verify,
        )?,
        cec_core::pndr_wallet_gui_s11_binding::HISTORY_SCHEMA => validate_original_pair_history(
            &value,
            original,
            cec_core::pndr_wallet_gui_s11_binding::HISTORY_SCHEMA,
            cec_core::pndr_wallet_gui_s11_binding::PROFILE,
            cec_core::pndr_wallet_gui_s11_binding::verify,
        )?,
        cec_core::pndr_wallet_gui_s25_binding::HISTORY_SCHEMA => {
            use cec_core::pndr_wallet_gui_s25_binding as s25;
            validate_original_pair_history(
                &value, original, s25::HISTORY_SCHEMA, s25::PROFILE, s25::verify,
            )?;
            let binding = s25::verify(&value.binding).map_err(|_| WalletError::Network)?;
            let helper = &binding.workers["history_helper"];
            if value.history_helper_path != helper.path
                || value.history_helper_sha256_hex != hex::encode(helper.sha256)
            {
                return Err(WalletError::Network);
            }
        }
        WALLET_S10_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S10_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_wallet_s10_binding::PROFILE,
            cec_core::pndr_wallet_s10_binding::verify,
        )?,
        WALLET_S09_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S09_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_wallet_s09_binding::PROFILE,
            cec_core::pndr_wallet_s09_binding::verify,
        )?,
        WALLET_S08_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S08_HISTORY_SOURCE_SCHEMA,
            cec_core::pndr_wallet_s08_binding::PROFILE,
            cec_core::pndr_wallet_s08_binding::verify,
        )?,
        WALLET_S02_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S02_HISTORY_SOURCE_SCHEMA,
            "wallet-w04-w05-s02-local-v1",
            cec_core::pndr_wallet_s02_binding::verify,
        )?,
        WALLET_S01B_HISTORY_SOURCE_SCHEMA => validate_original_pair_history(
            &value,
            original,
            WALLET_S01B_HISTORY_SOURCE_SCHEMA,
            "wallet-w04-w05-s01b-local-v1",
            cec_core::pndr_wallet_s01b_binding::verify,
        )?,
        _ => return Err(WalletError::Network),
    }
    Ok(value)
}

impl WalletS01bHistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            WALLET_S01B_HISTORY_SOURCE_SCHEMA,
            "wallet-w04-w05-s01b-local-v1",
            cec_core::pndr_wallet_s01b_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS04HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S04_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s04-history-source-v1";
impl From<SwapsS04HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS04HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS04HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        // Validate the common carrier once; profile/schema and binding verifier
        // remain explicit so no historical source gains S04 authority.
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S04_HISTORY_SOURCE_SCHEMA,
            "swaps-s04-local-v1",
            cec_core::pndr_swaps_s04_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS08HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S08_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s08-history-source-v1";

/// Original signed history for the fresh S09 owners. This admits no restored
/// destination or historical S07/S08 source under the new purpose.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS09HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S09_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s09-history-source-v1";
impl From<SwapsS09HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS09HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS09HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S09_HISTORY_SOURCE_SCHEMA,
            "swaps-s09-local-v1",
            cec_core::pndr_swaps_s09_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS18HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S18_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s18-history-source-v1";
impl From<SwapsS18HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS18HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS18HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S18_HISTORY_SOURCE_SCHEMA,
            "swaps-s18-local-v1",
            cec_core::pndr_swaps_s18_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
impl From<SwapsS08HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS08HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS08HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        // Validate the common carrier once; profile/schema and binding verifier
        // remain explicit so no historical source gains S07 authority.
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S08_HISTORY_SOURCE_SCHEMA,
            "swaps-s08-local-v1",
            cec_core::pndr_swaps_s08_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS07HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S07_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s07-history-source-v1";
impl From<SwapsS07HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS07HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS07HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        // Validate the common carrier once; profile/schema and binding verifier
        // remain explicit so no historical source gains S07 authority.
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S07_HISTORY_SOURCE_SCHEMA,
            "swaps-s07-local-v1",
            cec_core::pndr_swaps_s07_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS06HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S06_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s06-history-source-v1";
impl From<SwapsS06HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS06HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS06HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        // Validate the common carrier once; profile/schema and binding verifier
        // remain explicit so no historical source gains S06 authority.
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S06_HISTORY_SOURCE_SCHEMA,
            "swaps-s06-local-v1",
            cec_core::pndr_swaps_s06_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapsS05HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
    pub binding: serde_json::Value,
}
pub const SWAPS_S05_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-swaps-s05-history-source-v1";
impl From<SwapsS05HistorySourceV1> for NamS12HistorySourceV1 {
    fn from(value: SwapsS05HistorySourceV1) -> Self {
        Self {
            schema: value.schema,
            history: value.history,
            history_helper_path: value.history_helper_path,
            history_helper_sha256_hex: value.history_helper_sha256_hex,
            binding: value.binding,
        }
    }
}
impl SwapsS05HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        // Validate the common carrier once; profile/schema and binding verifier
        // remain explicit so no historical source gains S05 authority.
        let shared: NamS12HistorySourceV1 =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        validate_original_pair_history(
            &shared,
            original,
            SWAPS_S05_HISTORY_SOURCE_SCHEMA,
            "swaps-s05-local-v1",
            cec_core::pndr_swaps_s05_binding::verify,
        )?;
        Ok(Self {
            schema: shared.schema,
            history: shared.history,
            history_helper_path: shared.history_helper_path,
            history_helper_sha256_hex: shared.history_helper_sha256_hex,
            binding: shared.binding,
        })
    }
}
fn validate_original_pair_history(
    value: &NamS12HistorySourceV1,
    original: &[u8; 160],
    schema: &str,
    profile: &str,
    verify: impl FnOnce(&serde_json::Value) -> cec_core::Result<cec_core::pndr_p6_binding::Binding>,
) -> Result<()> {
    if value.schema != schema
        || value.history.profile != profile
        || !value.history_helper_path.is_absolute()
        || value
            .history_helper_path
            .components()
            .collect::<PathBuf>()
            .as_os_str()
            != value.history_helper_path.as_os_str()
        || value
            .history_helper_path
            .components()
            .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
    {
        return Err(WalletError::Network);
    }
    original_pin(&value.history_helper_sha256_hex)?;
    value.history.validate(original)?;
    verify(&value.binding).map_err(|_| WalletError::Network)?;
    let permit = cec_core::cj::parse(&value.history.authorization()?, MAX_HISTORY_SOURCE_BYTES)
        .map_err(|_| WalletError::Artifact)?;
    if permit["pndr_binding"] != value.binding {
        return Err(WalletError::Network);
    }
    Ok(())
}

/// P10's original kit also appoints the exact native observer helper. A path
/// selected after device loss cannot silently select another verifier.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P10HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
}
pub const P10_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-p10-history-source-v1";
impl P10HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if value.schema != P10_HISTORY_SOURCE_SCHEMA
            || value.history.profile != "dpos-p10-local-v1"
            || !value.history_helper_path.is_absolute()
            || value
                .history_helper_path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return Err(WalletError::Network);
        }
        original_pin(&value.history_helper_sha256_hex)?;
        value.history.validate(original)?;
        Ok(value)
    }
}
/// P11 appoints the same worker roles through a distinct original-kit schema.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P11HistorySourceV1 {
    pub schema: String,
    pub history: CurrentHistorySourceV2,
    pub history_helper_path: PathBuf,
    pub history_helper_sha256_hex: String,
}
pub const P11_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-p11-history-source-v1";
impl P11HistorySourceV1 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if value.schema != P11_HISTORY_SOURCE_SCHEMA
            || value.history.profile != "dpos-p11-local-v1"
            || !value.history_helper_path.is_absolute()
            // Path::components normalizes interior `.` and repeated separators.
            // Compare the rebuilt spelling too; a signed pin selects one exact
            // absolute worker path rather than an alias for that path.
            || value.history_helper_path.components().collect::<PathBuf>().as_os_str()
                != value.history_helper_path.as_os_str()
            || value
                .history_helper_path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return Err(WalletError::Network);
        }
        original_pin(&value.history_helper_sha256_hex)?;
        value.history.validate(original)?;
        Ok(value)
    }
}
pub const CURRENT_HISTORY_SOURCE_SCHEMA: &str = "cec-pndr-original-current-history-source-v2";
pub const MAX_HISTORY_SOURCE_BYTES: usize = 262144;
fn original_pin(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(WalletError::Artifact);
    }
    let pin: [u8; 32] = hex::decode(value)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    if pin == [0; 32] {
        return Err(WalletError::Artifact);
    }
    Ok(pin)
}
impl CurrentHistorySourceV2 {
    pub fn decode(raw: &[u8], original: &[u8; 160]) -> Result<Self> {
        if raw.len() > MAX_HISTORY_SOURCE_BYTES {
            return Err(WalletError::Limit);
        }
        let schema: serde_json::Value =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if schema["schema"] == SWAPS_S18_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS18HistorySourceV1::decode(raw, original)?.history);
        } else if schema["schema"] == SWAPS_S09_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS09HistorySourceV1::decode(raw, original)?.history);
        } else if schema["schema"] == SWAPS_S08_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS08HistorySourceV1::decode(raw, original)?.history);
        } else if schema["schema"] == SWAPS_S07_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS07HistorySourceV1::decode(raw, original)?.history);
        } else if schema["schema"] == SWAPS_S06_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS06HistorySourceV1::decode(raw, original)?.history);
        }
        if schema["schema"] == SWAPS_S05_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS05HistorySourceV1::decode(raw, original)?.history);
        }
        if schema["schema"] == SWAPS_S04_HISTORY_SOURCE_SCHEMA {
            return Ok(SwapsS04HistorySourceV1::decode(raw, original)?.history);
        }
        if schema["schema"] == DPOS_B04_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == DPOS_B06_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == DPOS_S02_HISTORY_SOURCE_SCHEMA
            || cec_core::pndr_wallet_w06_s09_binding::ROUTES
                .into_iter()
                .any(|route| schema["schema"] == route.history_schema)
            || schema["schema"] == WALLET_W06_S06_R5_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_W06_S06_R4_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_W06_S06_R3_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_W06_S06_R2_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_W06_S06_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S05B_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == cec_core::pndr_wallet_gui_s11_binding::HISTORY_SCHEMA
            || schema["schema"] == cec_core::pndr_wallet_gui_s25_binding::HISTORY_SCHEMA
            || schema["schema"] == WALLET_W06_S10_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S07R1_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S10_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S09_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S08_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S02_HISTORY_SOURCE_SCHEMA
            || schema["schema"] == WALLET_S01B_HISTORY_SOURCE_SCHEMA
        {
            return Ok(decode_protected_wallet_history(raw, original)?.history);
        }
        if schema["schema"] == DPOS_S06_HISTORY_SOURCE_SCHEMA {
            return Ok(DposS06HistorySourceV3::decode(raw, original)?.history);
        }
        if schema["schema"] == NAM_S12_HISTORY_SOURCE_SCHEMA {
            return Ok(NamS12HistorySourceV1::decode(raw, original)?.history);
        }
        if schema["schema"] == NAM_HISTORY_SOURCE_SCHEMA {
            return Ok(NamHistorySourceV1::decode(raw, original)?.history);
        }
        if schema["schema"] == P10_HISTORY_SOURCE_SCHEMA {
            return Ok(P10HistorySourceV1::decode(raw, original)?.history);
        }
        if schema["schema"] == P11_HISTORY_SOURCE_SCHEMA {
            return Ok(P11HistorySourceV1::decode(raw, original)?.history);
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if matches!(
            value.profile.as_str(),
            cec_core::pndr_dpos_b04_binding::PROFILE
                | cec_core::pndr_dpos_b06_binding::PROFILE
                | cec_core::pndr_dpos_s02_binding::PROFILE
                | "nam-local-v1"
                | "nam-s12-local-v1"
                | "dpos-s06-local-v3"
                | "wallet-w04-w05-s01b-local-v1"
                | "wallet-w04-w05-s02-local-v1"
                | "wallet-w04-w05-s08-local-v1"
                | "wallet-w04-w05-s09-local-v1"
                | "wallet-w04-w05-s10-local-v1"
                | "wallet-w06-w10-s05b-local-v1"
                | cec_core::pndr_wallet_gui_s11_binding::PROFILE
                | cec_core::pndr_wallet_gui_s25_binding::PROFILE
                | cec_core::pndr_wallet_w06_s10_binding::PRIMARY_PROFILE
                | cec_core::pndr_wallet_w06_s10_binding::REPLACEMENT_PROFILE
                | cec_core::pndr_wallet_s07r1_binding::PROFILE
                | "wallet-w06-w10-s06-local-v1"
                | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R3_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_PROFILE
                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_PROFILE
                | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_PROFILE
                | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_PROFILE
                | cec_core::pndr_wallet_w06_s09_binding::FINAL_PROFILE
                | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_PROFILE
                | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_PROFILE
                | "swaps-s04-local-v1"
                | "swaps-s05-local-v1"
                | "swaps-s06-local-v1"
                | "swaps-s08-local-v1"
                | "swaps-s09-local-v1"
        ) {
            return Err(WalletError::Network);
        } else if matches!(
            value.profile.as_str(),
            "nam-local-v1"
                | "nam-s12-local-v1"
                | "dpos-s06-local-v3"
                | "swaps-s04-local-v1"
                | "swaps-s05-local-v1"
                | "swaps-s06-local-v1"
                | "swaps-s08-local-v1"
                | "swaps-s07-local-v1"
        ) {
            return Err(WalletError::Network);
        }
        value.validate(original)?;
        Ok(value)
    }
    pub fn initialization_trust(&self) -> Result<cec_ledger::InitializationTrust> {
        Ok(cec_ledger::InitializationTrust {
            genesis: cec_nam::genesis::Trust {
                artifact: original_pin(&self.genesis_artifact_hex)?,
                proof: original_pin(&self.proof_hex)?,
                policy: original_pin(&self.policy_hex)?,
            },
            descriptor: original_pin(&self.descriptor_hex)?,
        })
    }
    pub fn authorization(&self) -> Result<Vec<u8>> {
        let bytes = cec_api::decode(&self.local_authorization_b64, MAX_HISTORY_SOURCE_BYTES)
            .map_err(|_| WalletError::Artifact)?;
        if cec_api::encode(&bytes) != self.local_authorization_b64 {
            return Err(WalletError::Artifact);
        }
        cec_core::cj::parse(&bytes, MAX_HISTORY_SOURCE_BYTES).map_err(|_| WalletError::Artifact)?;
        Ok(bytes)
    }
    fn validate(&self, original: &[u8; 160]) -> Result<()> {
        if self.schema != CURRENT_HISTORY_SOURCE_SCHEMA
            || !matches!(
                self.profile.as_str(),
                cec_core::pndr_dpos_b04_binding::PROFILE
                    | cec_core::pndr_dpos_b06_binding::PROFILE
                    | cec_core::pndr_dpos_s02_binding::PROFILE
                    | "nam-local-v1"
                    | "nam-s10-local-v1"
                    | "nam-s12-local-v1"
                    | "dpos-i5-local-v1"
                    | "dpos-p6-local-v1"
                    | "dpos-p7-local-v1"
                    | "dpos-p9-local-v1"
                    | "dpos-p10-local-v1"
                    | "dpos-p11-local-v1"
                    | "dpos-s06-local-v3"
                    | "wallet-w04-w05-s01b-local-v1"
                    | "wallet-w04-w05-s02-local-v1"
                    | "wallet-w04-w05-s08-local-v1"
                    | "wallet-w04-w05-s09-local-v1"
                    | "wallet-w04-w05-s10-local-v1"
                    | "wallet-w06-w10-s05b-local-v1"
                    | cec_core::pndr_wallet_gui_s11_binding::PROFILE
                    | cec_core::pndr_wallet_gui_s25_binding::PROFILE
                    | cec_core::pndr_wallet_w06_s10_binding::PRIMARY_PROFILE
                    | cec_core::pndr_wallet_w06_s10_binding::REPLACEMENT_PROFILE
                    | cec_core::pndr_wallet_s07r1_binding::PROFILE
                    | "wallet-w06-w10-s06-local-v1"
                    | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R3_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_PROFILE
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_PROFILE
                    | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_PROFILE
                    | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_PROFILE
                    | cec_core::pndr_wallet_w06_s09_binding::FINAL_PROFILE
                    | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_PROFILE
                    | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_PROFILE
                    | "swaps-s04-local-v1"
                    | "swaps-s05-local-v1"
                    | "swaps-s06-local-v1"
                    | "swaps-s08-local-v1"
                    | "swaps-s07-local-v1"
                    | "swaps-s09-local-v1"
                    | "swaps-s18-local-v1"
            )
            || self.source.schema != HISTORY_SOURCE_SCHEMA
            || !self.source.address.ip().is_loopback()
            || self.source.address.port() == 0
        {
            return Err(WalletError::Network);
        }
        let trust = self.initialization_trust()?;
        let engine = original_pin(&self.source.engine_genesis_sha256_hex)?;
        if trust.genesis.proof.as_slice() != &original[64..96] {
            return Err(WalletError::Network);
        }
        let authorization = self.authorization()?;
        let permit = cec_core::cj::parse(&authorization, MAX_HISTORY_SOURCE_BYTES)
            .map_err(|_| WalletError::Artifact)?;
        let nam = self.profile == "nam-local-v1";
        let s10 = self.profile == "nam-s10-local-v1";
        let s12 = self.profile == "nam-s12-local-v1";
        let s01b = self.profile == "wallet-w04-w05-s01b-local-v1";
        let s02 = self.profile == "wallet-w04-w05-s02-local-v1";
        let s08 = self.profile == cec_core::pndr_wallet_s08_binding::PROFILE;
        let wallet_r2 = cec_core::pndr_wallet_w06_s06_r2_binding::for_profile(&self.profile);
        let wallet_s09 = cec_core::pndr_wallet_w06_s09_binding::for_profile(&self.profile);
        let wallet_w06_s06 = self.profile == cec_core::pndr_wallet_w06_s06_binding::PROFILE;
        let wallet_s05b = self.profile == cec_core::pndr_wallet_s05b_binding::PROFILE;
        let wallet_gui_s11 = self.profile == cec_core::pndr_wallet_gui_s11_binding::PROFILE;
        let wallet_gui_s25 = self.profile == cec_core::pndr_wallet_gui_s25_binding::PROFILE;
        let wallet_w06_s10 = cec_core::pndr_wallet_w06_s10_binding::for_profile(&self.profile);
        let wallet_s07r1 = self.profile == cec_core::pndr_wallet_s07r1_binding::PROFILE;
        let wallet_s10 = self.profile == cec_core::pndr_wallet_s10_binding::PROFILE;
        let s09 = self.profile == cec_core::pndr_wallet_s09_binding::PROFILE;
        let s06 = self.profile == "dpos-s06-local-v3";
        let b04 = self.profile == cec_core::pndr_dpos_b04_binding::PROFILE;
        let b06 = self.profile == cec_core::pndr_dpos_b06_binding::PROFILE;
        let dpos_s02 = self.profile == cec_core::pndr_dpos_s02_binding::PROFILE;
        let swaps_s04 = self.profile == "swaps-s04-local-v1";
        let swaps_s05 = self.profile == "swaps-s05-local-v1";
        let swaps_s08 = self.profile == "swaps-s08-local-v1";
        let swaps_s07 = self.profile == "swaps-s07-local-v1";
        let swaps_s09 = self.profile == "swaps-s09-local-v1";
        let swaps_s18 = self.profile == "swaps-s18-local-v1";
        let swaps_s06 = self.profile == "swaps-s06-local-v1";
        let p6 = self.profile == "dpos-p6-local-v1";
        let p7 = self.profile == "dpos-p7-local-v1";
        let p9 = self.profile == "dpos-p9-local-v1";
        let p10 = self.profile == "dpos-p10-local-v1";
        let p11 = self.profile == "dpos-p11-local-v1";
        let expected_schema = if b04 {
            cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
        } else if b06 {
            cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
        } else if dpos_s02 {
            cec_core::dpos_s02_candidate::AUTHORIZATION_SCHEMA
        } else if let Some(route) = wallet_s09 {
            route.authorization
        } else if let Some(route) = wallet_r2 {
            route.authorization
        } else if wallet_w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
        } else if wallet_w06_s10.is_some() {
            cec_core::pndr_wallet_w06_s10_binding::AUTHORIZATION_SCHEMA
        } else if wallet_s07r1 {
            cec_core::pndr_wallet_s07r1_binding::AUTHORIZATION_SCHEMA
        } else if wallet_s05b {
            cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
        } else if wallet_gui_s25 {
            cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
        } else if wallet_gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
        } else if wallet_s10 {
            cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
        } else if s08 {
            cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
        } else if s02 {
            cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA
        } else if s01b {
            "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
        } else if swaps_s18 {
            "cec-swaps-s18-local-network-authorization-v1"
        } else if swaps_s09 {
            "cec-swaps-s09-local-network-authorization-v1"
        } else if swaps_s08 {
            "cec-swaps-s08-local-network-authorization-v1"
        } else if swaps_s07 {
            "cec-swaps-s07-local-network-authorization-v1"
        } else if swaps_s06 {
            "cec-swaps-s06-local-network-authorization-v1"
        } else if swaps_s05 {
            "cec-swaps-s05-local-network-authorization-v1"
        } else if swaps_s04 {
            "cec-swaps-s04-local-network-authorization-v1"
        } else if s06 {
            use cec_core::pndr_dpos_s06_binding::{
                GUI_S18_AUTHORIZATION_SCHEMA, GUI_S18_R1_BINDING_SCHEMA,
            };
            if permit["pndr_binding"]["schema_version"] == GUI_S18_R1_BINDING_SCHEMA {
                GUI_S18_AUTHORIZATION_SCHEMA
            } else if permit["pndr_binding"]["schema_version"]
                == cec_core::pndr_wallet_installed_binding::BINDING_SCHEMA
            {
                cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
            } else {
                "cec-dpos-s06-local-network-authorization-v3"
            }
        } else if nam {
            "cec-nam-local-network-authorization-v1"
        } else if s12 {
            "cec-nam-s12-local-network-authorization-v1"
        } else if s10 {
            "cec-nam-s10-local-network-authorization-v1"
        } else if p11 {
            "cec-dpos-s05-p11-local-network-authorization-v1"
        } else if p10 {
            "cec-dpos-s05-p10-local-network-authorization-v1"
        } else if p9 {
            "cec-dpos-s05-p9-local-network-authorization-v1"
        } else if p7 {
            "cec-dpos-s05-p7-local-network-authorization-v1"
        } else if p6 {
            "cec-dpos-s05-p6-local-network-authorization-v1"
        } else {
            "cec-dpos-i5-local-network-authorization-v1"
        };
        if permit["schema_version"] != expected_schema
            || permit["nodes"].as_array().is_none_or(|nodes| {
                nodes.len()
                    != if dpos_s02 {
                        cec_core::pndr_dpos_b10_a8_binding::ROLE_COUNT
                    } else if nam
                        || s10
                        || s12
                        || s06
                        || b04
                        || b06
                        || s01b
                        || s02
                        || s08
                        || s09
                        || wallet_s10
                        || wallet_r2.is_some()
                        || wallet_s09.is_some()
                        || wallet_w06_s06
                        || wallet_s05b
                        || wallet_gui_s11
                        || wallet_gui_s25
                        || wallet_w06_s10.is_some()
                        || wallet_s07r1
                        || swaps_s04
                        || swaps_s05
                        || swaps_s06
                        || swaps_s08
                        || swaps_s07
                        || swaps_s09
                        || swaps_s18
                        || p6
                        || p7
                        || p9
                        || p10
                        || p11
                    {
                        4
                    } else {
                        1
                    }
            })
        {
            return Err(WalletError::Network);
        }
        if b04 {
            cec_core::pndr_dpos_b04_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if b06 {
            cec_core::pndr_dpos_b06_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if dpos_s02 {
            cec_core::pndr_dpos_s02_binding::verify_manifest(&permit)
                .map_err(|_| WalletError::Network)?;
            crate::pndr_owner_runtime::s02_native_endpoint(
                &permit,
                &self.source.address.to_string(),
            )
            .map_err(|_| WalletError::Network)?;
        } else if wallet_s09.is_some() {
            cec_core::pndr_wallet_w06_s09_binding::verify_manifest(&permit)
                .map_err(|_| WalletError::Network)?;
        } else if wallet_r2.is_some() {
            cec_core::pndr_wallet_w06_s06_r2_binding::verify_manifest(&permit)
                .map_err(|_| WalletError::Network)?;
        } else if wallet_w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if let Some(route) = wallet_w06_s10 {
            let checked = cec_core::pndr_wallet_w06_s10_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
            if checked.owners[0].owner_root != Path::new(route.owner) {
                return Err(WalletError::Network);
            }
        } else if wallet_s07r1 {
            cec_core::pndr_wallet_s07r1_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if wallet_s05b {
            cec_core::pndr_wallet_s05b_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if wallet_gui_s25 {
            cec_core::pndr_wallet_gui_s25_binding::verify_manifest(&permit)
                .map_err(|_| WalletError::Network)?;
        } else if wallet_gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if wallet_s10 {
            cec_core::pndr_wallet_s10_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s08 {
            cec_core::pndr_wallet_s08_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s02 {
            cec_core::pndr_wallet_s02_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s01b {
            cec_core::pndr_wallet_s01b_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s18 {
            cec_core::pndr_swaps_s18_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s09 {
            cec_core::pndr_swaps_s09_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s08 {
            cec_core::pndr_swaps_s08_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s07 {
            cec_core::pndr_swaps_s07_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s06 {
            cec_core::pndr_swaps_s06_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s05 {
            cec_core::pndr_swaps_s05_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if swaps_s04 {
            cec_core::pndr_swaps_s04_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s06 {
            cec_core::pndr_dpos_s06_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s12 {
            cec_core::pndr_nam_s12_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if s10 {
            cec_core::pndr_nam_s10_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if p11 {
            cec_core::pndr_p11_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if p10 {
            cec_core::pndr_p10_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if p9 {
            cec_core::pndr_p9_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if p7 {
            cec_core::pndr_p7_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else if p6 {
            cec_core::pndr_p6_binding::verify(&permit["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        }
        for (field, expected) in [
            ("network_id_hex", original[..32].try_into().unwrap()),
            ("config_hash_hex", original[32..64].try_into().unwrap()),
            ("genesis_hash_hex", original[96..128].try_into().unwrap()),
            ("engine_genesis_sha256_hex", engine),
            ("proof_profile_id_hex", trust.genesis.proof),
            ("genesis_artifact_hex", trust.genesis.artifact),
            ("resource_policy_id_hex", trust.genesis.policy),
            ("descriptor_id_hex", trust.descriptor),
        ] {
            if original_pin(permit[field].as_str().ok_or(WalletError::Artifact)?)? != expected {
                return Err(WalletError::Network);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod original_i5_history_tests {
    use super::*;
    fn fixture() -> (CurrentHistorySourceV2, [u8; 160]) {
        let mut original = [0; 160];
        for (index, part) in original.chunks_mut(32).enumerate() {
            part.fill(index as u8 + 1);
        }
        let permit = serde_json::json!({"schema_version":"cec-dpos-i5-local-network-authorization-v1","nodes":[{}],"network_id_hex":hex::encode([1;32]),"config_hash_hex":hex::encode([2;32]),"genesis_hash_hex":hex::encode([4;32]),"engine_genesis_sha256_hex":hex::encode([6;32]),"proof_profile_id_hex":hex::encode([3;32]),"genesis_artifact_hex":hex::encode([7;32]),"resource_policy_id_hex":hex::encode([8;32]),"descriptor_id_hex":hex::encode([9;32])});
        (
            CurrentHistorySourceV2 {
                schema: CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                profile: "dpos-i5-local-v1".into(),
                source: OriginalHistorySource {
                    schema: HISTORY_SOURCE_SCHEMA.into(),
                    engine_genesis_sha256_hex: hex::encode([6; 32]),
                    address: "127.0.0.1:1234".parse().unwrap(),
                },
                genesis_artifact_hex: hex::encode([7; 32]),
                proof_hex: hex::encode([3; 32]),
                policy_hex: hex::encode([8; 32]),
                descriptor_hex: hex::encode([9; 32]),
                local_authorization_b64: cec_api::encode(&cec_core::cj::encode(&permit).unwrap()),
            },
            original,
        )
    }
    #[test]
    fn s06_closed_route_history_separates_r3_from_retained_r2() {
        use cec_core::pndr_wallet_w06_s06_r2_binding as routes;
        for route in routes::ROUTES {
            let (mut history, original) = fixture();
            history.profile = route.profile.into();
            let binding = serde_json::json!({
                "schema_version": route.schema, "restored_owner_root": route.restored,
                "capacity_id_hex": hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "owners": [{"owner": "alice", "owner_key_hex": hex::encode([1; 32]), "owner_root": route.owner, "endpoint_root": format!("{}/p", route.root)}],
                "workers": routes::ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), serde_json::json!({"path": format!("/immutable/{role}"), "sha256_hex": hex::encode([i as u8 + 10; 32]), "abi": routes::abi(role)}))).collect::<serde_json::Map<_, _>>()
            });
            let mut permit: serde_json::Value =
                serde_json::from_slice(&history.authorization().unwrap()).unwrap();
            permit["schema_version"] = route.authorization.into();
            permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
            permit["pndr_binding"] = binding.clone();
            history.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
            let source = NamS12HistorySourceV1 {
                schema: route.history_schema.into(),
                history,
                history_helper_path: "/immutable/helper".into(),
                history_helper_sha256_hex: hex::encode([19; 32]),
                binding,
            };
            let raw = serde_json::to_vec(&source).unwrap();
            assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
            let selected = RecoveryProfile::from_destination(Path::new(route.restored)).unwrap();
            assert!(selected.history(&raw, &original).is_ok());
            assert!(selected.binding(&source.binding).is_ok());
            for other in routes::ROUTES
                .into_iter()
                .filter(|other| other.root != route.root)
            {
                let crossed = RecoveryProfile::from_destination(Path::new(other.restored)).unwrap();
                assert!(crossed.history(&raw, &original).is_err());
                assert!(crossed.binding(&source.binding).is_err());
                let mut value = serde_json::to_value(&source).unwrap();
                value["history"]["profile"] = other.profile.into();
                assert!(
                    CurrentHistorySourceV2::decode(&serde_json::to_vec(&value).unwrap(), &original)
                        .is_err()
                );
                if route.history_schema != other.history_schema {
                    let mut value = serde_json::to_value(&source).unwrap();
                    value["schema"] = other.history_schema.into();
                    assert!(
                        CurrentHistorySourceV2::decode(
                            &serde_json::to_vec(&value).unwrap(),
                            &original
                        )
                        .is_err()
                    );
                }
            }
            let mut foreign_original = original;
            foreign_original[32] ^= 1;
            assert!(CurrentHistorySourceV2::decode(&raw, &foreign_original).is_err());
        }
    }

    #[test]
    fn protected_s01b_history_binds_four_validators_and_exact_selected_owner() {
        use cec_core::pndr_wallet_s01b_binding::{
            OWNER_ROOT, RESTORED_OWNER_ROOT, ROLES, RUN_ROOT, SCHEMA, abi,
        };
        let (mut history, original) = fixture();
        history.profile = "wallet-w04-w05-s01b-local-v1".into();
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        let binding = serde_json::json!({"schema_version":SCHEMA,"restored_owner_root":RESTORED_OWNER_ROOT,
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[{"owner":"alice","owner_key_hex":hex::encode([1;32]),"owner_root":OWNER_ROOT,"endpoint_root":format!("{RUN_ROOT}/p")}],
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)})))
                .collect::<serde_json::Map<_,_>>()});
        permit["schema_version"] =
            serde_json::json!("cec-wallet-w04-w05-s01b-local-network-authorization-v1");
        permit["pndr_binding"] = binding.clone();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let source = WalletS01bHistorySourceV1 {
            schema: WALLET_S01B_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: PathBuf::from("/immutable/helper"),
            history_helper_sha256_hex: hex::encode([19; 32]),
            binding,
        };
        let valid = serde_json::to_value(source).unwrap();
        let decode = |value: &serde_json::Value| {
            WalletS01bHistorySourceV1::decode(&serde_json::to_vec(value).unwrap(), &original)
        };
        assert!(decode(&valid).is_ok());
        for nodes in [serde_json::json!([{}]), serde_json::json!([{}, {}, {}])] {
            let mut changed = valid.clone();
            let mut wrong = permit.clone();
            wrong["nodes"] = nodes;
            changed["history"]["local_authorization_b64"] =
                serde_json::json!(cec_api::encode(&cec_core::cj::encode(&wrong).unwrap()));
            assert!(decode(&changed).is_err());
        }
        let layout = RecoveryProfile::from_destination(Path::new(RESTORED_OWNER_ROOT)).unwrap();
        let mut s02 = valid.clone();
        s02["schema"] = serde_json::json!(WALLET_S02_HISTORY_SOURCE_SCHEMA);
        s02["history"]["profile"] = serde_json::json!("wallet-w04-w05-s02-local-v1");
        s02["binding"]["schema_version"] =
            serde_json::json!(cec_core::pndr_wallet_s02_binding::SCHEMA);
        let mut s02_permit = permit.clone();
        s02_permit["schema_version"] =
            serde_json::json!(cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA);
        s02_permit["pndr_binding"] = s02["binding"].clone();
        s02["history"]["local_authorization_b64"] =
            serde_json::json!(cec_api::encode(&cec_core::cj::encode(&s02_permit).unwrap()));
        let s02_raw = serde_json::to_vec(&s02).unwrap();
        assert!(layout.history(&s02_raw, &original).is_ok());
        assert!(layout.binding(&s02["binding"]).is_ok());
        assert!(CurrentHistorySourceV2::decode(&s02_raw, &original).is_ok());
        assert!(
            decode(&s02).is_err(),
            "S01B-specific decoder accepted S02 purpose"
        );
        assert!(
            layout
                .history(&serde_json::to_vec(&valid).unwrap(), &original)
                .is_ok()
        );
        let mut mixed = s02.clone();
        mixed["schema"] = serde_json::json!(WALLET_S01B_HISTORY_SOURCE_SCHEMA);
        assert!(
            layout
                .history(&serde_json::to_vec(&mixed).unwrap(), &original)
                .is_err()
        );
        let mut mixed = s02.clone();
        mixed["history"]["local_authorization_b64"] =
            valid["history"]["local_authorization_b64"].clone();
        assert!(
            layout
                .history(&serde_json::to_vec(&mixed).unwrap(), &original)
                .is_err()
        );
        let mut mixed = s02;
        mixed["binding"] = valid["binding"].clone();
        assert!(
            layout
                .history(&serde_json::to_vec(&mixed).unwrap(), &original)
                .is_err()
        );
        let mut changed = valid;
        changed["binding"]["owners"][0]["owner_root"] =
            serde_json::json!(format!("{RUN_ROOT}/w/p"));
        assert!(decode(&changed).is_err());
    }

    #[test]
    fn nam_original_history_requires_complete_current_role_binding_and_context() {
        let (mut history, original) = fixture();
        history.profile = "nam-local-v1".into();
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        permit["schema_version"] = serde_json::json!("cec-nam-local-network-authorization-v1");
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        use cec_core::pndr_nam_binding::{RESTORED_OWNER_ROOT, ROLES, RUN_ROOT, abi};
        let workers=ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({
            "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        let owners=[("alice","p"),("bob","q"),("carol","r")].into_iter().enumerate().map(|(i,(name,role))|serde_json::json!({
            "owner":name,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{RUN_ROOT}/w/{role}"),"endpoint_root":format!("{RUN_ROOT}/{role}")
        })).collect::<Vec<_>>();
        let source = NamHistorySourceV1 {
            schema: NAM_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: "/immutable/native-observer".into(),
            history_helper_sha256_hex: hex::encode([35; 32]),
            binding: serde_json::json!({"capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::S28LocalV1.identity()),
                "owners":owners,"workers":workers,"restored_owner_root":RESTORED_OWNER_ROOT}),
        };
        let raw = serde_json::to_vec(&source).unwrap();
        assert!(NamHistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        assert!(
            CurrentHistorySourceV2::decode(
                &serde_json::to_vec(&source.history).unwrap(),
                &original
            )
            .is_err()
        );
        let mut wrong = original;
        wrong[32] ^= 1;
        assert!(NamHistorySourceV1::decode(&raw, &wrong).is_err());
        let value = serde_json::to_value(&source).unwrap();
        for (pointer, replacement) in [
            ("/history/profile", serde_json::json!("dpos-p11-local-v1")),
            (
                "/binding/restored_owner_root",
                serde_json::json!(format!("{RUN_ROOT}/w/q")),
            ),
            (
                "/binding/owners/1/endpoint_root",
                serde_json::json!(format!("{RUN_ROOT}/p")),
            ),
            (
                "/binding/workers/seal/abi",
                serde_json::json!(abi("envelope")),
            ),
            (
                "/history_helper_sha256_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                NamHistorySourceV1::decode(&serde_json::to_vec(&changed).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
        let mut missing = value;
        missing.as_object_mut().unwrap().remove("binding");
        assert!(
            NamHistorySourceV1::decode(&serde_json::to_vec(&missing).unwrap(), &original).is_err()
        );
        let old = serde_json::to_vec(&source.history.source).unwrap();
        assert!(CurrentHistorySourceV2::decode(&old, &original).is_err());
    }

    #[test]
    fn swaps_s18_protected_history_keeps_current_permit_and_exact_bob_destination() {
        use cec_core::pndr_swaps_s18_binding::{ROLES, ROUTES, abi};
        for route in ROUTES {
            let run_root = route.root;
            let restored_owner_root = route.restored;
            let (mut history, original) = fixture();
            history.profile = "swaps-s18-local-v1".into();
            let binding = serde_json::json!({
                "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "validator_keys_hex":([40u8,41,42,43]).map(|n|hex::encode([n;32])),
                "owners":([("alice","p"),("bob","q"),("carol","r"),("validator3","validator3")]).into_iter().enumerate().map(|(i,(owner,role))|
                    serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([if i==3 {43} else {i as u8+20};32]),
                        "owner_root":format!("{run_root}/w/{role}/account"),"endpoint_root":format!("{run_root}/{role}")})).collect::<Vec<_>>(),
                "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({
                    "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
            });
            let mut permit: serde_json::Value =
                serde_json::from_slice(&history.authorization().unwrap()).unwrap();
            permit["schema_version"] = "cec-swaps-s18-local-network-authorization-v1".into();
            permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
            permit["pndr_binding"] = binding.clone();
            history.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
            let source = SwapsS18HistorySourceV1 {
                schema: SWAPS_S18_HISTORY_SOURCE_SCHEMA.into(),
                history,
                history_helper_path: "/immutable/native-observer".into(),
                history_helper_sha256_hex: hex::encode([35; 32]),
                binding,
            };
            let raw = serde_json::to_vec(&source).unwrap();
            assert!(SwapsS18HistorySourceV1::decode(&raw, &original).is_ok());
            assert!(decode_protected_wallet_history(&raw, &original).is_ok());
            assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
            let profile =
                RecoveryProfile::from_destination(Path::new(restored_owner_root)).unwrap();
            assert!(profile.is_swaps_s18() && profile.is_dpos_recovery());
            assert!(is_recovered_master_destination(Path::new(
                restored_owner_root
            )));
            assert_eq!(profile.selected_owner(), "bob");
            assert_eq!(profile.coordinator_role(), "q");
            assert!(profile.history(&raw, &original).is_ok());
            for other in ROUTES.into_iter().filter(|other| *other != route) {
                let crossed = RecoveryProfile::from_destination(Path::new(other.restored)).unwrap();
                assert!(crossed.history(&raw, &original).is_err());
                assert!(crossed.binding(&source.binding).is_err());
            }
            assert!(
                RecoveryProfile::from_destination(&Path::new(run_root).join("restored/./bob"))
                    .is_err()
            );
            assert_eq!(profile.run_root(), Path::new(run_root));
            assert_eq!(profile.restored_root(), Path::new(restored_owner_root));
            assert!(RecoveryProfile::SwapsS08.history(&raw, &original).is_err());
            assert!(SwapsS09HistorySourceV1::decode(&raw, &original).is_err());
            assert!(
                RecoveryProfile::from_destination(&Path::new(run_root).join("restored/alice"))
                    .is_err()
            );
            let value = serde_json::to_value(source).unwrap();
            for (pointer, replacement) in [
                (
                    "/schema",
                    serde_json::json!(SWAPS_S09_HISTORY_SOURCE_SCHEMA),
                ),
                ("/history/profile", serde_json::json!("swaps-s09-local-v1")),
                (
                    "/binding/owners/1/owner_root",
                    serde_json::json!(format!("{run_root}/w/q")),
                ),
                (
                    "/binding/validator_keys_hex/0",
                    serde_json::json!(hex::encode([21; 32])),
                ),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert!(
                    SwapsS18HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                        .is_err(),
                    "{pointer}"
                );
            }
        }
    }

    #[test]
    fn swaps_s08_history_requires_its_exact_profile_permit_binding_and_destination() {
        use cec_core::pndr_swaps_s08_binding::{ROLES, RUN_ROOT, abi};
        let root = RUN_ROOT;
        let (mut history, original) = fixture();
        history.profile = "swaps-s08-local-v1".into();
        let binding = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "restored_owner_root":format!("{root}/restored/bob"),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        permit["schema_version"] = "cec-swaps-s08-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = binding.clone();
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let source = SwapsS08HistorySourceV1 {
            schema: SWAPS_S08_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: "/immutable/native-observer".into(),
            history_helper_sha256_hex: hex::encode([35; 32]),
            binding,
        };
        let raw = serde_json::to_vec(&source).unwrap();
        assert!(SwapsS08HistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        assert!(
            CurrentHistorySourceV2::decode(
                &serde_json::to_vec(&source.history).unwrap(),
                &original
            )
            .is_err()
        );
        assert!(SwapsS04HistorySourceV1::decode(&raw, &original).is_err());
        let destination = Path::new(root).join("restored/bob");
        let profile = RecoveryProfile::from_destination(&destination).unwrap();
        assert!(profile.is_swaps_s08());
        assert!(!profile.is_swaps_s04());
        assert!(!profile.is_swaps_s06());
        assert!(SwapsS06HistorySourceV1::decode(&raw, &original).is_err());
        assert!(profile.full_discovery());
        assert_eq!(profile.coordinator_role(), "q");
        assert_eq!(profile.stale_schema(), SWAPS_S08_STALE_WRITER_SCHEMA);
        assert!(profile.history(&raw, &original).is_ok());
        assert!(RecoveryProfile::SwapsS04.history(&raw, &original).is_err());
        for refused in [
            "restored/alice",
            "restored/carol",
            "restored/../restored/bob",
            "../r2/restored/bob",
        ] {
            assert!(RecoveryProfile::from_destination(&Path::new(root).join(refused)).is_err());
        }
        let value = serde_json::to_value(&source).unwrap();
        for (pointer, replacement) in [
            (
                "/schema",
                serde_json::json!(SWAPS_S04_HISTORY_SOURCE_SCHEMA),
            ),
            ("/history/profile", serde_json::json!("swaps-s04-local-v1")),
            (
                "/binding/restored_owner_root",
                serde_json::json!(format!("{root}/w/q")),
            ),
            (
                "/binding/workers/seal/sha256_hex",
                serde_json::json!(hex::encode([93; 32])),
            ),
        ] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
        permit["schema_version"] = "cec-swaps-s04-local-network-authorization-v1".into();
        let mut bad = value;
        bad["history"]["local_authorization_b64"] =
            cec_api::encode(&cec_core::cj::encode(&permit).unwrap()).into();
        assert!(
            SwapsS08HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err()
        );
        for part in 0..4 {
            let mut changed = original;
            changed[32 * part] ^= 1;
            assert!(SwapsS08HistorySourceV1::decode(&raw, &changed).is_err());
        }
    }
    #[test]
    fn swaps_s07_history_requires_its_exact_profile_permit_binding_and_destination() {
        use cec_core::pndr_swaps_s07_binding::{ROLES, RUN_ROOT, abi};
        let root = RUN_ROOT;
        let (mut history, original) = fixture();
        history.profile = "swaps-s07-local-v1".into();
        let binding = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "restored_owner_root":format!("{root}/restored/bob"),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        permit["schema_version"] = "cec-swaps-s07-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = binding.clone();
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let source = SwapsS07HistorySourceV1 {
            schema: SWAPS_S07_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: "/immutable/native-observer".into(),
            history_helper_sha256_hex: hex::encode([35; 32]),
            binding,
        };
        let raw = serde_json::to_vec(&source).unwrap();
        assert!(SwapsS07HistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        assert!(
            CurrentHistorySourceV2::decode(
                &serde_json::to_vec(&source.history).unwrap(),
                &original
            )
            .is_err()
        );
        assert!(SwapsS04HistorySourceV1::decode(&raw, &original).is_err());
        let destination = Path::new(root).join("restored/bob");
        let profile = RecoveryProfile::from_destination(&destination).unwrap();
        assert!(profile.is_swaps_s07());
        assert!(!profile.is_swaps_s04());
        assert!(!profile.is_swaps_s06());
        assert!(SwapsS06HistorySourceV1::decode(&raw, &original).is_err());
        assert!(profile.full_discovery());
        assert_eq!(profile.coordinator_role(), "q");
        assert_eq!(profile.stale_schema(), SWAPS_S07_STALE_WRITER_SCHEMA);
        assert!(profile.history(&raw, &original).is_ok());
        assert!(RecoveryProfile::SwapsS04.history(&raw, &original).is_err());
        for refused in [
            "restored/alice",
            "restored/carol",
            "restored/../restored/bob",
            "../r2/restored/bob",
        ] {
            assert!(RecoveryProfile::from_destination(&Path::new(root).join(refused)).is_err());
        }
        let value = serde_json::to_value(&source).unwrap();
        for (pointer, replacement) in [
            (
                "/schema",
                serde_json::json!(SWAPS_S04_HISTORY_SOURCE_SCHEMA),
            ),
            ("/history/profile", serde_json::json!("swaps-s04-local-v1")),
            (
                "/binding/restored_owner_root",
                serde_json::json!(format!("{root}/w/q")),
            ),
            (
                "/binding/workers/seal/sha256_hex",
                serde_json::json!(hex::encode([93; 32])),
            ),
        ] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
        permit["schema_version"] = "cec-swaps-s04-local-network-authorization-v1".into();
        let mut bad = value;
        bad["history"]["local_authorization_b64"] =
            cec_api::encode(&cec_core::cj::encode(&permit).unwrap()).into();
        assert!(
            SwapsS07HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err()
        );
        for part in 0..4 {
            let mut changed = original;
            changed[32 * part] ^= 1;
            assert!(SwapsS07HistorySourceV1::decode(&raw, &changed).is_err());
        }
    }
    #[test]
    fn swaps_s06_history_requires_its_exact_profile_permit_binding_and_destination() {
        use cec_core::pndr_swaps_s06_binding::{ROLES, RUN_ROOT, abi};
        let root = RUN_ROOT;
        let (mut history, original) = fixture();
        history.profile = "swaps-s06-local-v1".into();
        let binding = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "restored_owner_root":format!("{root}/restored/bob"),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        permit["schema_version"] = "cec-swaps-s06-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = binding.clone();
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let source = SwapsS06HistorySourceV1 {
            schema: SWAPS_S06_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: "/immutable/native-observer".into(),
            history_helper_sha256_hex: hex::encode([35; 32]),
            binding,
        };
        let raw = serde_json::to_vec(&source).unwrap();
        assert!(SwapsS06HistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        assert!(
            CurrentHistorySourceV2::decode(
                &serde_json::to_vec(&source.history).unwrap(),
                &original
            )
            .is_err()
        );
        assert!(SwapsS04HistorySourceV1::decode(&raw, &original).is_err());
        let destination = Path::new(root).join("restored/bob");
        let profile = RecoveryProfile::from_destination(&destination).unwrap();
        assert!(profile.is_swaps_s06());
        assert!(!profile.is_swaps_s04());
        assert!(profile.full_discovery());
        assert_eq!(profile.coordinator_role(), "q");
        assert_eq!(profile.stale_schema(), SWAPS_S06_STALE_WRITER_SCHEMA);
        assert!(profile.history(&raw, &original).is_ok());
        assert!(RecoveryProfile::SwapsS04.history(&raw, &original).is_err());
        for refused in [
            "restored/alice",
            "restored/carol",
            "restored/../restored/bob",
            "../r2/restored/bob",
        ] {
            assert!(RecoveryProfile::from_destination(&Path::new(root).join(refused)).is_err());
        }
        let value = serde_json::to_value(&source).unwrap();
        for (pointer, replacement) in [
            (
                "/schema",
                serde_json::json!(SWAPS_S04_HISTORY_SOURCE_SCHEMA),
            ),
            ("/history/profile", serde_json::json!("swaps-s04-local-v1")),
            (
                "/binding/restored_owner_root",
                serde_json::json!(format!("{root}/w/q")),
            ),
            (
                "/binding/workers/seal/sha256_hex",
                serde_json::json!(hex::encode([93; 32])),
            ),
        ] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
        permit["schema_version"] = "cec-swaps-s04-local-network-authorization-v1".into();
        let mut bad = value;
        bad["history"]["local_authorization_b64"] =
            cec_api::encode(&cec_core::cj::encode(&permit).unwrap()).into();
        assert!(
            SwapsS06HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err()
        );
        for part in 0..4 {
            let mut changed = original;
            changed[32 * part] ^= 1;
            assert!(SwapsS06HistorySourceV1::decode(&raw, &changed).is_err());
        }
    }
    #[test]
    fn swaps_s05_history_requires_its_exact_profile_permit_binding_and_destination() {
        use cec_core::pndr_swaps_s05_binding::{ROLES, RUN_ROOT, abi};
        let root = RUN_ROOT;
        let (mut history, original) = fixture();
        history.profile = "swaps-s05-local-v1".into();
        let binding = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "restored_owner_root":format!("{root}/restored/bob"),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        permit["schema_version"] = "cec-swaps-s05-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = binding.clone();
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let source = SwapsS05HistorySourceV1 {
            schema: SWAPS_S05_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: "/immutable/native-observer".into(),
            history_helper_sha256_hex: hex::encode([35; 32]),
            binding,
        };
        let raw = serde_json::to_vec(&source).unwrap();
        assert!(SwapsS05HistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        assert!(
            CurrentHistorySourceV2::decode(
                &serde_json::to_vec(&source.history).unwrap(),
                &original
            )
            .is_err()
        );
        assert!(SwapsS04HistorySourceV1::decode(&raw, &original).is_err());
        let destination = Path::new(root).join("restored/bob");
        let profile = RecoveryProfile::from_destination(&destination).unwrap();
        assert!(profile.is_swaps_s05());
        assert!(!profile.is_swaps_s04());
        assert!(profile.full_discovery());
        assert_eq!(profile.coordinator_role(), "q");
        assert_eq!(profile.stale_schema(), SWAPS_S05_STALE_WRITER_SCHEMA);
        assert!(profile.history(&raw, &original).is_ok());
        assert!(RecoveryProfile::SwapsS04.history(&raw, &original).is_err());
        for refused in [
            "restored/alice",
            "restored/carol",
            "restored/../restored/bob",
            "../r2/restored/bob",
        ] {
            assert!(RecoveryProfile::from_destination(&Path::new(root).join(refused)).is_err());
        }
        let value = serde_json::to_value(&source).unwrap();
        for (pointer, replacement) in [
            (
                "/schema",
                serde_json::json!(SWAPS_S04_HISTORY_SOURCE_SCHEMA),
            ),
            ("/history/profile", serde_json::json!("swaps-s04-local-v1")),
            (
                "/binding/restored_owner_root",
                serde_json::json!(format!("{root}/w/q")),
            ),
            (
                "/binding/workers/seal/sha256_hex",
                serde_json::json!(hex::encode([93; 32])),
            ),
        ] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
        permit["schema_version"] = "cec-swaps-s04-local-network-authorization-v1".into();
        let mut bad = value;
        bad["history"]["local_authorization_b64"] =
            cec_api::encode(&cec_core::cj::encode(&permit).unwrap()).into();
        assert!(
            SwapsS05HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err()
        );
        for part in 0..4 {
            let mut changed = original;
            changed[32 * part] ^= 1;
            assert!(SwapsS05HistorySourceV1::decode(&raw, &changed).is_err());
        }
    }

    #[test]
    fn swaps_s04_original_history_binds_exact_pair_roles_permit_and_destination() {
        use cec_core::pndr_swaps_s04_binding::{ROLES, ROOTS, abi};
        for root in ROOTS {
            let (mut history, original) = fixture();
            history.profile = "swaps-s04-local-v1".into();
            let binding = serde_json::json!({
                "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "restored_owner_root":format!("{root}/restored/bob"),
                "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                    serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
                "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
            });
            let mut permit: serde_json::Value =
                serde_json::from_slice(&history.authorization().unwrap()).unwrap();
            permit["schema_version"] = "cec-swaps-s04-local-network-authorization-v1".into();
            permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
            permit["pndr_binding"] = binding.clone();
            history.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
            let source = SwapsS04HistorySourceV1 {
                schema: SWAPS_S04_HISTORY_SOURCE_SCHEMA.into(),
                history,
                history_helper_path: "/immutable/native-observer".into(),
                history_helper_sha256_hex: hex::encode([35; 32]),
                binding,
            };
            let raw = serde_json::to_vec(&source).unwrap();
            assert!(SwapsS04HistorySourceV1::decode(&raw, &original).is_ok());
            assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
            assert!(
                CurrentHistorySourceV2::decode(
                    &serde_json::to_vec(&source.history).unwrap(),
                    &original
                )
                .is_err()
            );
            assert!(NamHistorySourceV1::decode(&raw, &original).is_err());
            let destination = Path::new(root).join("restored/bob");
            let profile = RecoveryProfile::from_destination(&destination).unwrap();
            assert!(profile.is_swaps_s04());
            assert!(profile.full_discovery());
            assert_eq!(profile.coordinator_role(), "q");
            assert!(!profile.is_dpos_s06());
            for refused in [
                "restored/alice",
                "restored/carol",
                "w/q",
                "restored/../restored/bob",
            ] {
                assert!(RecoveryProfile::from_destination(&Path::new(root).join(refused)).is_err());
            }
            assert!(profile.history(&raw, &original).is_ok());
            for other in ROOTS.into_iter().filter(|other| *other != root) {
                let other_destination = Path::new(other).join("restored/bob");
                let other = RecoveryProfile::from_destination(&other_destination).unwrap();
                assert!(other.history(&raw, &original).is_err());
            }
            let value = serde_json::to_value(&source).unwrap();
            for (pointer, replacement) in [
                ("/history/profile", serde_json::json!("dpos-p11-local-v1")),
                (
                    "/binding/capacity_id_hex",
                    serde_json::json!(hex::encode(
                        cec_core::pndr_publication::Capacity::S28LocalV1.identity()
                    )),
                ),
                (
                    "/binding/restored_owner_root",
                    serde_json::json!(format!("{root}/w/q")),
                ),
                (
                    "/binding/workers/seal/sha256_hex",
                    serde_json::json!(hex::encode([93; 32])),
                ),
                (
                    "/history_helper_path",
                    serde_json::json!("/immutable/./native-observer"),
                ),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert!(
                    SwapsS04HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                        .is_err(),
                    "{pointer}"
                );
            }
            for part in 0..4 {
                let mut changed = original;
                changed[32 * part] ^= 1;
                assert!(SwapsS04HistorySourceV1::decode(&raw, &changed).is_err());
            }
        }
    }

    #[test]
    fn nam_s12_original_history_binds_exact_pair_roles_permit_and_destination() {
        use cec_core::pndr_nam_s12_binding::{PREFLIGHT_ROOT, ROLES, RUN_ROOT, abi};
        for root in [RUN_ROOT, PREFLIGHT_ROOT] {
            let (mut history, original) = fixture();
            history.profile = "nam-s12-local-v1".into();
            let binding = serde_json::json!({
                "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "restored_owner_root":format!("{root}/restored/bob"),
                "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                    serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
                "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
            });
            let mut permit: serde_json::Value =
                serde_json::from_slice(&history.authorization().unwrap()).unwrap();
            permit["schema_version"] = "cec-nam-s12-local-network-authorization-v1".into();
            permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
            permit["pndr_binding"] = binding.clone();
            history.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
            let source = NamS12HistorySourceV1 {
                schema: NAM_S12_HISTORY_SOURCE_SCHEMA.into(),
                history,
                history_helper_path: "/immutable/native-observer".into(),
                history_helper_sha256_hex: hex::encode([35; 32]),
                binding,
            };
            let raw = serde_json::to_vec(&source).unwrap();
            assert!(NamS12HistorySourceV1::decode(&raw, &original).is_ok());
            assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
            assert!(
                CurrentHistorySourceV2::decode(
                    &serde_json::to_vec(&source.history).unwrap(),
                    &original
                )
                .is_err()
            );
            assert!(NamHistorySourceV1::decode(&raw, &original).is_err());
            let destination = Path::new(root).join("restored/bob");
            let profile = RecoveryProfile::from_destination(&destination).unwrap();
            assert!(profile.is_nam_s12());
            assert!(profile.history(&raw, &original).is_ok());
            let other = if root == RUN_ROOT {
                RecoveryProfile::NamS12Preflight
            } else {
                RecoveryProfile::NamS12
            };
            assert!(other.history(&raw, &original).is_err());
            let value = serde_json::to_value(&source).unwrap();
            for (pointer, replacement) in [
                ("/history/profile", serde_json::json!("dpos-p11-local-v1")),
                (
                    "/binding/capacity_id_hex",
                    serde_json::json!(hex::encode(
                        cec_core::pndr_publication::Capacity::S28LocalV1.identity()
                    )),
                ),
                (
                    "/binding/restored_owner_root",
                    serde_json::json!(format!("{root}/w/q")),
                ),
                (
                    "/binding/workers/seal/sha256_hex",
                    serde_json::json!(hex::encode([93; 32])),
                ),
                (
                    "/history_helper_path",
                    serde_json::json!("/immutable/./native-observer"),
                ),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert!(
                    NamS12HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                        .is_err(),
                    "{pointer}"
                );
            }
            for part in 0..4 {
                let mut changed = original;
                changed[32 * part] ^= 1;
                assert!(NamS12HistorySourceV1::decode(&raw, &changed).is_err());
            }
        }
    }

    #[test]
    fn wallet_w03_s07_history_and_layout_bind_exact_selected_owner_and_attempt() {
        use cec_core::pndr_dpos_s06_binding::{ROLES, WALLET_W03_S07_ROOTS, abi};
        for root in WALLET_W03_S07_ROOTS {
            let (mut history, original) = fixture();
            history.profile = "dpos-s06-local-v3".into();
            let binding = serde_json::json!({
                "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "restored_owner_roots":{"alice":format!("{root}/restored/p"),"bob":format!("{root}/restored/q")},
                "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                    serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
                "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
            });
            let mut permit: serde_json::Value =
                serde_json::from_slice(&history.authorization().unwrap()).unwrap();
            permit["schema_version"] = "cec-dpos-s06-local-network-authorization-v3".into();
            permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
            permit["pndr_binding"] = binding.clone();
            history.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
            let source = DposS06HistorySourceV3 {
                schema: DPOS_S06_HISTORY_SOURCE_SCHEMA.into(),
                history,
                history_helper_path: "/immutable/native-observer".into(),
                history_helper_sha256_hex: hex::encode([35; 32]),
                binding: binding.clone(),
            };
            let raw = serde_json::to_vec(&source).unwrap();
            assert!(DposS06HistorySourceV3::decode(&raw, &original).is_ok());
            for (role, owner) in [("p", "alice"), ("q", "bob")] {
                let destination = Path::new(root).join("restored").join(role);
                let selected = RecoveryProfile::from_destination(&destination).unwrap();
                assert!(selected.is_wallet_w03_s07());
                assert!(selected.full_discovery());
                assert_eq!(selected.coordinator_role(), role);
                assert_eq!(selected.selected_owner(), owner);
                assert!(selected.history(&raw, &original).is_ok());
                assert!(selected.binding(&binding).is_ok());
                let original_path = destination.join("original-inputs/original");
                let writer = destination.join("writer-context");
                let endpoint = Path::new(root).join(role);
                let layout = crate::pndr_owner_services::recovery_same_pair_restore_layout;
                assert_eq!(
                    layout(&original_path, &endpoint, &writer, &destination),
                    Some(destination.clone())
                );
                let other_role = if role == "p" { "q" } else { "p" };
                assert!(
                    layout(
                        &original_path,
                        &Path::new(root).join(other_role),
                        &writer,
                        &destination
                    )
                    .is_none()
                );
                assert!(
                    layout(
                        &original_path,
                        &endpoint,
                        &Path::new(root)
                            .join("restored")
                            .join(other_role)
                            .join("writer-context"),
                        &destination
                    )
                    .is_none()
                );
                for other in RecoveryProfile::WALLET_W03_S07_PROFILES
                    .into_iter()
                    .filter(|other| other.run_root() != Path::new(root))
                {
                    assert!(other.history(&raw, &original).is_err());
                    assert!(other.binding(&binding).is_err());
                }
                assert!(RecoveryProfile::DposS06.history(&raw, &original).is_err());
            }
            for refused in [
                "restored/bob",
                "restored/r",
                "restored/p/child",
                "restored/../restored/p",
                "restored//p",
            ] {
                assert!(
                    RecoveryProfile::from_destination(&Path::new(root).join(refused)).is_err(),
                    "{refused}"
                );
            }
        }
    }

    #[test]
    fn s06_original_history_binds_exact_pair_workers_and_refuses_retained_profiles() {
        use cec_core::pndr_dpos_s06_binding::{PREFLIGHT_ROOT, ROLES, RUN_ROOT, abi};
        for root in [RUN_ROOT, PREFLIGHT_ROOT] {
            let (mut history, original) = fixture();
            history.profile = "dpos-s06-local-v3".into();
            let binding = serde_json::json!({
                "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                "restored_owner_root":format!("{root}/restored/bob"),
                "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                    serde_json::json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+20;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
                "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()
            });
            let mut permit: serde_json::Value =
                serde_json::from_slice(&history.authorization().unwrap()).unwrap();
            permit["schema_version"] = "cec-dpos-s06-local-network-authorization-v3".into();
            permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
            permit["pndr_binding"] = binding.clone();
            history.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
            let source = DposS06HistorySourceV3 {
                schema: DPOS_S06_HISTORY_SOURCE_SCHEMA.into(),
                history,
                history_helper_path: "/immutable/native-observer".into(),
                history_helper_sha256_hex: hex::encode([35; 32]),
                binding,
            };
            let raw = serde_json::to_vec(&source).unwrap();
            assert!(DposS06HistorySourceV3::decode(&raw, &original).is_ok());
            assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
            assert!(
                CurrentHistorySourceV2::decode(
                    &serde_json::to_vec(&source.history).unwrap(),
                    &original
                )
                .is_err()
            );
            assert!(NamHistorySourceV1::decode(&raw, &original).is_err());
            let destination = Path::new(root).join("restored/bob");
            let profile = RecoveryProfile::from_destination(&destination).unwrap();
            assert!(profile.is_dpos_s06());
            assert!(profile.full_discovery());
            assert_eq!(profile.coordinator_role(), "q");
            assert!(NamS12HistorySourceV1::decode(&raw, &original).is_err());
            assert!(
                RecoveryProfile::ReserveP10
                    .history(&raw, &original)
                    .is_err()
            );
            assert!(RecoveryProfile::ShareP11.history(&raw, &original).is_err());
            assert!(profile.history(&raw, &original).is_ok());
            let other = if root == RUN_ROOT {
                RecoveryProfile::DposS06Preflight
            } else {
                RecoveryProfile::DposS06
            };
            assert!(other.history(&raw, &original).is_err());
            let value = serde_json::to_value(&source).unwrap();
            for schema in [
                "cec-dpos-s06-local-network-authorization-v1",
                "cec-dpos-s06-local-network-authorization-v2",
            ] {
                let mut retired_permit = permit.clone();
                retired_permit["schema_version"] = serde_json::json!(schema);
                let mut retired_history = value.clone();
                retired_history["history"]["local_authorization_b64"] = serde_json::json!(
                    cec_api::encode(&cec_core::cj::encode(&retired_permit).unwrap())
                );
                assert!(
                    DposS06HistorySourceV3::decode(
                        &serde_json::to_vec(&retired_history).unwrap(),
                        &original
                    )
                    .is_err()
                );
            }
            for (pointer, replacement) in [
                (
                    "/schema",
                    serde_json::json!("cec-pndr-original-dpos-s06-history-source-v1"),
                ),
                (
                    "/schema",
                    serde_json::json!("cec-pndr-original-dpos-s06-history-source-v2"),
                ),
                ("/history/profile", serde_json::json!("dpos-s06-local-v1")),
                ("/history/profile", serde_json::json!("dpos-s06-local-v2")),
                ("/schema", serde_json::json!(NAM_S12_HISTORY_SOURCE_SCHEMA)),
                ("/history/profile", serde_json::json!("dpos-p11-local-v1")),
                (
                    "/history_helper_sha256_hex",
                    serde_json::json!(hex::encode([0; 32])),
                ),
                (
                    "/history/source/address",
                    serde_json::json!("192.0.2.1:1234"),
                ),
                (
                    "/binding/capacity_id_hex",
                    serde_json::json!(hex::encode(
                        cec_core::pndr_publication::Capacity::S28LocalV1.identity()
                    )),
                ),
                (
                    "/binding/restored_owner_root",
                    serde_json::json!(format!("{root}/w/q")),
                ),
                (
                    "/binding/workers/seal/sha256_hex",
                    serde_json::json!(hex::encode([93; 32])),
                ),
                (
                    "/history_helper_path",
                    serde_json::json!("/immutable/./native-observer"),
                ),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert!(
                    DposS06HistorySourceV3::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                        .is_err(),
                    "{pointer}"
                );
            }
            let mut unknown = value.clone();
            unknown["current_wallet"] = serde_json::json!("forbidden-current-hint");
            assert!(
                DposS06HistorySourceV3::decode(&serde_json::to_vec(&unknown).unwrap(), &original)
                    .is_err()
            );
            let mut crossed = value.clone();
            crossed["binding"]["restored_owner_root"] = serde_json::json!(format!(
                "{}/restored/bob",
                if root == RUN_ROOT {
                    PREFLIGHT_ROOT
                } else {
                    RUN_ROOT
                }
            ));
            assert!(
                DposS06HistorySourceV3::decode(&serde_json::to_vec(&crossed).unwrap(), &original)
                    .is_err()
            );
            for part in 0..4 {
                let mut changed = original;
                changed[32 * part] ^= 1;
                assert!(DposS06HistorySourceV3::decode(&raw, &changed).is_err());
            }
        }
    }

    #[test]
    fn original_current_trust_requires_all_independent_pins_and_exact_permit() {
        let (value, original) = fixture();
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(CurrentHistorySourceV2::decode(&bytes, &original).is_ok());
        for field in [
            "genesis_artifact_hex",
            "proof_hex",
            "policy_hex",
            "descriptor_hex",
            "local_authorization_b64",
        ] {
            let mut bad: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            bad.as_object_mut().unwrap().remove(field);
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                    .is_err()
            );
        }
        for field in [
            "genesis_artifact_hex",
            "proof_hex",
            "policy_hex",
            "descriptor_hex",
        ] {
            let mut bad: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            bad[field] = hex::encode([99; 32]).into();
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original)
                    .is_err()
            );
        }
        let mut wrong = original;
        wrong[0] ^= 1;
        assert!(CurrentHistorySourceV2::decode(&bytes, &wrong).is_err());
        let mut bad = value;
        bad.profile = "nam-v1".into();
        assert!(
            CurrentHistorySourceV2::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err()
        );
        let old = serde_json::to_vec(&bad.source).unwrap();
        assert!(CurrentHistorySourceV2::decode(&old, &original).is_err());
    }

    #[test]
    fn p11_original_kit_history_requires_exact_share_profile_workers_and_namespace() {
        let (mut history, original) = fixture();
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        let root = cec_core::pndr_p11_binding::RUN_ROOT;
        let workers = cec_core::pndr_p11_binding::ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), serde_json::json!({
            "path":format!("/immutable/{role}"), "sha256_hex":hex::encode([i as u8 + 10;32]),
            "abi":cec_core::pndr_p11_binding::abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        permit["schema_version"] = "cec-dpos-s05-p11-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o", "owner_key_hex":hex::encode([11;32]),
                "owner_root":format!("{root}/w/operator"), "endpoint_root":format!("{root}/p")}],
            "restored_owner_root":cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT, "workers":workers
        });
        history.profile = "dpos-p11-local-v1".into();
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let value = P11HistorySourceV1 {
            schema: P11_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: PathBuf::from("/immutable/native-history-helper"),
            history_helper_sha256_hex: hex::encode([19; 32]),
        };
        let raw = serde_json::to_vec(&value).unwrap();
        assert!(P11HistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        assert!(P10HistorySourceV1::decode(&raw, &original).is_err());
        for (pointer, replacement) in [
            ("/schema", serde_json::json!(P10_HISTORY_SOURCE_SCHEMA)),
            ("/history/profile", serde_json::json!("dpos-p10-local-v1")),
            (
                "/history_helper_path",
                serde_json::json!("/immutable/./observer"),
            ),
            (
                "/history_helper_path",
                serde_json::json!("/immutable//observer"),
            ),
            (
                "/history_helper_path",
                serde_json::json!("/immutable/observer/"),
            ),
            (
                "/history_helper_sha256_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
            (
                "/history/proof_hex",
                serde_json::json!(hex::encode([20; 32])),
            ),
        ] {
            let mut bad: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                P11HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err(),
                "{pointer}"
            );
        }
        for (pointer, replacement) in [
            (
                "/schema_version",
                serde_json::json!("cec-dpos-s05-p10-local-network-authorization-v1"),
            ),
            (
                "/pndr_binding/restored_owner_root",
                serde_json::json!(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT),
            ),
            (
                "/pndr_binding/owners/0/endpoint_root",
                serde_json::json!(format!("{root}/q")),
            ),
            (
                "/pndr_binding/workers/seal/abi",
                serde_json::json!(cec_core::pndr_p11_binding::abi("envelope")),
            ),
        ] {
            let mut bad = permit.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            let mut wrapped: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            wrapped["history"]["local_authorization_b64"] =
                cec_api::encode(&cec_core::cj::encode(&bad).unwrap()).into();
            assert!(
                P11HistorySourceV1::decode(&serde_json::to_vec(&wrapped).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn p10_original_kit_history_selects_distinct_permit_destination_and_helper() {
        let (mut history, original) = fixture();
        let mut permit: serde_json::Value =
            serde_json::from_slice(&history.authorization().unwrap()).unwrap();
        let root = cec_core::pndr_p10_binding::RUN_ROOT;
        let workers = cec_core::pndr_p10_binding::ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), serde_json::json!({
            "path":format!("/immutable/{role}"), "sha256_hex":hex::encode([i as u8 + 10;32]),
            "abi":cec_core::pndr_p10_binding::abi(role)
        }))).collect::<serde_json::Map<_,_>>();
        permit["schema_version"] = "cec-dpos-s05-p10-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o", "owner_key_hex":hex::encode([11;32]),
                "owner_root":format!("{root}/w/operator"), "endpoint_root":format!("{root}/p")}],
            "restored_owner_root":cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT, "workers":workers
        });
        history.profile = "dpos-p10-local-v1".into();
        history.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        let value = P10HistorySourceV1 {
            schema: P10_HISTORY_SOURCE_SCHEMA.into(),
            history,
            history_helper_path: PathBuf::from("/immutable/native-history-helper"),
            history_helper_sha256_hex: hex::encode([19; 32]),
        };
        let raw = serde_json::to_vec(&value).unwrap();
        assert!(P10HistorySourceV1::decode(&raw, &original).is_ok());
        assert!(CurrentHistorySourceV2::decode(&raw, &original).is_ok());
        for (pointer, replacement) in [
            ("/schema", serde_json::json!(CURRENT_HISTORY_SOURCE_SCHEMA)),
            (
                "/history_helper_path",
                serde_json::json!("/immutable/../replacement"),
            ),
            (
                "/history_helper_sha256_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
            ("/history/profile", serde_json::json!("dpos-p9-local-v1")),
            (
                "/history/proof_hex",
                serde_json::json!(hex::encode([20; 32])),
            ),
        ] {
            let mut bad: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                P10HistorySourceV1::decode(&serde_json::to_vec(&bad).unwrap(), &original).is_err(),
                "{pointer}"
            );
        }
        for (pointer, replacement) in [
            (
                "/schema_version",
                serde_json::json!("cec-dpos-i5-local-network-authorization-v1"),
            ),
            (
                "/pndr_binding/restored_owner_root",
                serde_json::json!(format!("{root}/w/operator")),
            ),
            (
                "/pndr_binding/workers/envelope/abi",
                serde_json::json!(cec_core::pndr_p10_binding::abi("seal")),
            ),
        ] {
            let mut bad = permit.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            let mut wrapped: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            wrapped["history"]["local_authorization_b64"] =
                cec_api::encode(&cec_core::cj::encode(&bad).unwrap()).into();
            assert!(
                P10HistorySourceV1::decode(&serde_json::to_vec(&wrapped).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn p9_history_source_requires_its_complete_original_owner_binding() {
        let (mut value, original) = fixture();
        let mut permit: serde_json::Value =
            serde_json::from_slice(&value.authorization().unwrap()).unwrap();
        let root = cec_core::pndr_p9_binding::RUN_ROOT;
        let workers = cec_core::pndr_p9_binding::ROLES
            .into_iter()
            .enumerate()
            .map(|(i, role)| {
                (
                    role.to_owned(),
                    serde_json::json!({
                        "path":format!("/immutable/{role}"),
                        "sha256_hex":hex::encode([i as u8 + 10;32]),
                        "abi":cec_core::pndr_p9_binding::abi(role)
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        permit["schema_version"] = "cec-dpos-s05-p9-local-network-authorization-v1".into();
        permit["nodes"] = serde_json::json!([{}, {}, {}, {}]);
        permit["pndr_binding"] = serde_json::json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o", "owner_key_hex":hex::encode([11;32]),
                "owner_root":format!("{root}/w/operator"), "endpoint_root":format!("{root}/p")}],
            "workers":workers
        });
        value.profile = "dpos-p9-local-v1".into();
        value.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        assert!(
            CurrentHistorySourceV2::decode(&serde_json::to_vec(&value).unwrap(), &original).is_ok()
        );
        for (pointer, replacement) in [
            (
                "/schema_version",
                serde_json::json!("cec-dpos-s05-p7-local-network-authorization-v1"),
            ),
            (
                "/pndr_binding/owners/0/owner_root",
                serde_json::json!(format!(
                    "{}/w/operator",
                    cec_core::pndr_p7_binding::RUN_ROOT
                )),
            ),
            (
                "/pndr_binding/workers/seal/abi",
                serde_json::json!(cec_core::pndr_p9_binding::abi("envelope")),
            ),
            (
                "/pndr_binding/workers/verifier/sha256_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
        ] {
            let mut changed = permit.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            value.local_authorization_b64 =
                cec_api::encode(&cec_core::cj::encode(&changed).unwrap());
            assert!(
                CurrentHistorySourceV2::decode(&serde_json::to_vec(&value).unwrap(), &original)
                    .is_err(),
                "{pointer}"
            );
        }
        permit["nodes"].as_array_mut().unwrap().pop();
        value.local_authorization_b64 = cec_api::encode(&cec_core::cj::encode(&permit).unwrap());
        assert!(
            CurrentHistorySourceV2::decode(&serde_json::to_vec(&value).unwrap(), &original)
                .is_err()
        );
    }
}

#[cfg(test)]
mod protected_restore_selection_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn protected_restore_pages_are_private_and_refuse_loose_existing_metadata() {
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let pages = scratch.path().join("public-pages");
        protected_restore_pages(&pages).unwrap();
        assert_eq!(
            fs::metadata(&pages).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        protected_restore_pages(&pages).unwrap();
        fs::set_permissions(&pages, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            protected_restore_pages(&pages),
            Err(WalletError::Permissions)
        ));
        assert_eq!(
            fs::metadata(&pages).unwrap().permissions().mode() & 0o7777,
            0o775
        );
    }

    #[test]
    fn completed_restore_phase_requires_exact_marker_and_absent_guards() {
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let root = scratch.path();
        assert!(!protected_completed_restore(root).unwrap());
        write_physical(&root.join("restore-complete"), RESTORE_COMPLETE).unwrap();
        for dir in [
            root.join("reconstruction"),
            root.join("reconstruction/restored"),
            root.join("reconstruction/restored/keyring"),
        ] {
            directory_physical(&dir).unwrap();
        }
        assert!(protected_completed_restore(root).unwrap());
        let guard = root
            .join("reconstruction/restored/keyring")
            .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER);
        write_physical(&guard, b"CEC-OWNER-RESTORE-INCOMPLETE\n").unwrap();
        assert!(protected_completed_restore(root).is_err());
        fs::remove_file(guard).unwrap();
        fs::write(root.join("restore-complete"), b"different completion").unwrap();
        assert!(protected_completed_restore(root).is_err());
    }

    #[test]
    fn protected_b06_prearchive_requires_exact_engine_and_no_later_state() {
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let engine = scratch.path().join("selected-engine");
        write_physical(&engine, b"selected original engine").unwrap();
        let destination = scratch.path().join("destination");
        directory_physical(&destination).unwrap();
        write_physical(
            &destination.join(cec_abci::local_custody::MARKER),
            &cec_abci::local_custody::marker_bytes([9; 32]),
        )
        .unwrap();
        assert!(!protected_b06_prearchive_resume(&destination, &engine).unwrap());
        let retained = destination.join("engine-genesis.json");
        write_physical(&retained, b"selected original engine").unwrap();
        assert!(protected_b06_prearchive_resume(&destination, &engine).unwrap());
        fs::write(&retained, b"different engine").unwrap();
        assert!(protected_b06_prearchive_resume(&destination, &engine).is_err());
        fs::write(&retained, b"selected original engine").unwrap();
        write_physical(&destination.join("writer-context"), b"later state").unwrap();
        assert!(!protected_b06_prearchive_resume(&destination, &engine).unwrap());
        assert_eq!(fs::read(retained).unwrap(), b"selected original engine");
    }

    #[test]
    fn coordinator_rebind_preserves_tagged_factors_and_legacy_paths() {
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let factors: [&[u8]; 3] = [&[1; 160], &[2; 234], &[3; 300]];
        let mut expected_inline = b"PNDRW09REBIND\x01".to_vec();
        let mut expected_paths = Vec::new();
        for (name, bytes) in ["original", "software-backend", "service-recovery"]
            .into_iter()
            .zip(factors)
        {
            let path = scratch.path().join(name);
            write_physical(&path, bytes).unwrap();
            expected_inline.extend((bytes.len() as u32).to_be_bytes());
            expected_inline.extend(bytes);
            let path_bytes = path.as_os_str().as_encoded_bytes();
            expected_paths.extend((path_bytes.len() as u32).to_be_bytes());
            expected_paths.extend(path_bytes);
        }
        assert_eq!(
            coordinator_rebind_body(scratch.path(), true, read_physical)
                .unwrap()
                .as_slice(),
            expected_inline
        );
        assert_eq!(
            coordinator_rebind_body(scratch.path(), false, |_, _| {
                panic!("legacy path wire must not read factor contents")
            })
            .unwrap()
            .as_slice(),
            expected_paths
        );
    }

    #[test]
    fn b04_saved_material_selects_destination_owned_custody_only() {
        use cec_core::pndr_dpos_b04_binding as b04;
        let destination = Path::new(b04::RESTORED_OWNER_ROOT);
        assert!(matches!(
            RecoveryProfile::from_destination(destination).unwrap(),
            RecoveryProfile::DposB04
        ));
        assert!(is_recovered_master_destination(destination));
        assert!(RecoveryProfile::DposB04.full_discovery());
        assert_eq!(RecoveryProfile::DposB04.selected_owner(), "alice");
        assert_eq!(RecoveryProfile::DposB04.coordinator_role(), "p");
        assert!(
            check_protected_restore_pair(
                Path::new(b04::OWNER_ROOT),
                destination,
                &Path::new(b04::RUN_ROOT).join("p/c.sock")
            )
            .is_err()
        );
        for refused in [
            PathBuf::from(b04::OWNER_ROOT),
            PathBuf::from(b04::RECIPIENT_ROOT),
            PathBuf::from(format!("{}/.", b04::RESTORED_OWNER_ROOT)),
        ] {
            assert!(RecoveryProfile::from_destination(&refused).is_err());
            assert!(!is_recovered_master_destination(&refused));
        }
    }

    #[test]
    fn b06_saved_kit_destination_does_not_select_independent_master_custody() {
        let b06 = Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT);
        assert!(matches!(
            RecoveryProfile::from_destination(b06).unwrap(),
            RecoveryProfile::DposB06
        ));
        assert!(!is_recovered_master_destination(b06));
        assert!(!is_recovered_master_destination(Path::new(
            cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT
        )));
        for root in [
            cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
        ] {
            assert!(is_recovered_master_destination(Path::new(root)));
        }
    }

    #[test]
    fn protected_restore_selection_binds_each_authenticated_source_to_its_pair() {
        use cec_core::{pndr_dpos_b06_binding as b06, pndr_wallet_s01b_binding as s01b};
        for (source, destination, run) in [
            (s01b::OWNER_ROOT, s01b::RESTORED_OWNER_ROOT, s01b::RUN_ROOT),
            (b06::OWNER_ROOT, b06::RESTORED_OWNER_ROOT, b06::RUN_ROOT),
        ] {
            assert!(
                check_protected_restore_pair(
                    Path::new(source),
                    Path::new(destination),
                    &Path::new(run).join("p/c.sock")
                )
                .is_ok()
            );
        }
        for (source, destination, run) in [
            (s01b::OWNER_ROOT, b06::RESTORED_OWNER_ROOT, b06::RUN_ROOT),
            (b06::OWNER_ROOT, s01b::RESTORED_OWNER_ROOT, s01b::RUN_ROOT),
            (b06::OWNER_ROOT, b06::RESTORED_OWNER_ROOT, s01b::RUN_ROOT),
            ("/foreign/account", b06::RESTORED_OWNER_ROOT, b06::RUN_ROOT),
            (
                b06::RESTORED_OWNER_ROOT,
                b06::RESTORED_OWNER_ROOT,
                b06::RUN_ROOT,
            ),
        ] {
            assert!(
                check_protected_restore_pair(
                    Path::new(source),
                    Path::new(destination),
                    &Path::new(run).join("p/c.sock")
                )
                .is_err()
            );
        }
        let nonexact = PathBuf::from(format!("{}/.", b06::RESTORED_OWNER_ROOT));
        assert!(
            check_protected_restore_pair(
                Path::new(b06::OWNER_ROOT),
                &nonexact,
                &Path::new(b06::RUN_ROOT).join("p/c.sock")
            )
            .is_err()
        );
    }

    /// Phase classification only: arbitrary marker bytes are not custody. The
    /// production caller first authenticates the actual marker/account scope.
    #[test]
    fn protected_setup_scaffold_does_not_reclassify_partial_engine_state() {
        let root = crate::tests::scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!protected_setup_scaffold(&root).unwrap());
        let marker = root.join(cec_abci::local_custody::MARKER);
        write_physical(&marker, b"phase DATA only").unwrap();
        assert!(protected_setup_scaffold(&root).unwrap());
        write_physical(&root.join("restore-incomplete"), b"partial journal DATA").unwrap();
        assert!(!protected_setup_scaffold(&root).unwrap());
        assert_eq!(fs::read(marker).unwrap(), b"phase DATA only");
    }
}
