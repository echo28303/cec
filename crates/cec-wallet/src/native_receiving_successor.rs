//! The selected installed owner's one public role-1 successor record.

use crate::{
    Id, Result, WalletError,
    native_receiving::ManagedReceivingResult,
    native_share::encode_complete_receiving,
    private_authority_store::read_selected_protected,
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    receiving_package::{ReceivingPackage, encode_history},
    secret_store::read_private,
};
use cec_crypto::{
    pndr_contacts::{BUNDLE_BODY_LEN, ContactPublicKey},
    pndr_nd1::Context,
};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};
use zeroize::Zeroizing;

pub(crate) const RECORD: &str = "s22-installed-receiving-successor";
const TAG: &[u8] = b"CEC-GUI-S22-INSTALLED-RECEIVING-SUCCESSOR\x01";
const HEADER: usize = TAG.len() + 6 * 32;
pub(crate) const RECORD_MAX: usize = HEADER + BUNDLE_BODY_LEN + 64;

pub(crate) fn read_intent(path: &Path, key: &SelectedRecordKey) -> Result<Option<Vec<u8>>> {
    let lock = path.with_extension("authority-lock");
    match fs::symlink_metadata(&lock) {
        Ok(_) => read_private(&lock, RECORD_MAX + OVERHEAD).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(WalletError::Io),
    }
}

pub(crate) fn open_intent(
    path: &Path,
    key: &SelectedRecordKey,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    key.open(path, RecordPurpose::Authority, sealed, RECORD_MAX)
        .map_err(|_| WalletError::RecoveryGuarded)
}

/// Passive reads require a fully selected floor and the original immutable
/// intent. A lock-only or partial initial install must be explicitly resumed.
pub(crate) fn read_selected(
    path: &Path,
    key: &SelectedRecordKey,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let selected = read_selected_protected(path, RECORD_MAX, key)
        .map_err(|_| WalletError::RecoveryGuarded)?
        .map(Zeroizing::new);
    if let Some(floor) = &selected {
        let intent = read_intent(path, key)?.ok_or(WalletError::RecoveryGuarded)?;
        if open_intent(path, key, &intent)?.as_slice() != floor.as_slice() {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(selected)
}

pub(crate) fn proposal_prefix(
    installation: Id,
    renewal: Id,
    signature: Id,
    account: Id,
    original_digest: Id,
    prior_digest: Id,
) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(HEADER + BUNDLE_BODY_LEN);
    prefix.extend(TAG);
    for digest in [
        installation,
        renewal,
        signature,
        account,
        original_digest,
        prior_digest,
    ] {
        prefix.extend(digest);
    }
    prefix
}

pub(crate) fn authenticate(
    record: &[u8],
    account: Id,
    original: &[u8; 160],
    prior: &[u8],
    root: ContactPublicKey,
    delivery: &Context,
    owner: Id,
    trusted_now: u64,
) -> Result<(ReceivingPackage, ManagedReceivingResult)> {
    if record.len() != RECORD_MAX || !record.starts_with(TAG) {
        return Err(WalletError::RecoveryGuarded);
    }
    let header = &record[TAG.len()..HEADER];
    if header.chunks_exact(32).any(|field| field == [0; 32])
        || header[96..128] != account
        || header[128..160] != <Id>::from(Sha256::digest(original))
        || header[160..192] != <Id>::from(Sha256::digest(prior))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let history = encode_history(&[prior.to_vec(), record[HEADER..].to_vec()])?;
    let package =
        ReceivingPackage::authenticate_retained(&history, root, delivery, owner, trusted_now)?;
    package.check_exact_successor(prior)?;
    let envelope =
        encode_complete_receiving(package.export()).map_err(|_| WalletError::Artifact)?;
    let result = ManagedReceivingResult {
        proposal_sha256: Sha256::digest(&record[..record.len() - 64]).into(),
        package_sha256: Sha256::digest(&envelope).into(),
        bundle_id: package.bundle_id(),
        result_id: Sha256::digest(record).into(),
    };
    Ok((package, result))
}
