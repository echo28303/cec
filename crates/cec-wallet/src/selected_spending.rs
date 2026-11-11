//! Root-free, inactive selected spending authority. The closed body receives
//! only a terminal leaf and original account factors, never source root/Catalog.
//! Historical paths nested in checked factors remain inert evidence.
use crate::{
    Result, WalletError,
    pndr_recovery_kit::{
        ArchiveWorkerPin, ExpectedKitAccount, KitCheckRequest, KitTrust, RecoveryFactor,
        SoftwareRecoveryKitV1, TransportMode,
    },
    wallet_recovery_package::{OfflineChecker, files, parse_card},
};
use age::x25519::{Identity, Recipient};
use cec_wallet_catalog::ImportedIdentity;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;
mod wire;

pub const MAX_AUTHORITY_BYTES: usize = 3 * 1024 * 1024 + 4096 + 512;
pub const MAX_SELECTED_CIPHERTEXT_BYTES: usize = MAX_AUTHORITY_BYTES + 65536;
const ENVELOPE: &[u8; 10] = b"CECW06SE\0\x01";
const TRANSFER: &[u8; 10] = b"CECW06ST\0\x01";
type Id = [u8; 32];
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn hash(domain: &[u8], raw: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    h.update((raw.len() as u64).to_be_bytes());
    h.update(raw);
    h.finalize().into()
}

/// Independent caller-retained expectations; no data from the same incoming
/// carrier authenticates its sender. A floor is an explicit recovery obligation.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedSpendingExpected {
    pub identity: ImportedIdentity,
    pub authority_digest: Id,
    pub minimum_required_until: u64,
}
#[derive(Clone, PartialEq, Eq)]
pub struct SpendingTransferBinding {
    pub request_id: Id,
    pub source: Id,
    pub source_generation: u64,
    pub recipient: Id,
    pub destination: Id,
}
#[derive(Clone, PartialEq, Eq)]
pub struct SpendingTransferApproval {
    pub expected: SelectedSpendingExpected,
    pub binding: SpendingTransferBinding,
}
/// Disclosure for the one supported original profile. The signed public path
/// strings are retained exactly as evidence and never used as runtime inputs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpendingFactorInventory {
    pub original_roles: u8,
    pub software_backend_credentials: u8,
    pub delivery_keys: u8,
    pub contact_recovery_pairs: u8,
    pub same_owner_service_domains: u8,
    pub journal_read_and_original_recovery: bool,
    pub inert_public_helper_owner_endpoint_paths: bool,
}
impl SpendingTransferApproval {
    pub fn digest(&self) -> Id {
        let mut b = wire::identity_bytes(self.expected.identity).to_vec();
        b.extend(self.expected.authority_digest);
        b.extend(self.expected.minimum_required_until.to_be_bytes());
        b.extend(binding_bytes(&self.binding));
        hash(b"CEC-W06-SELECTED-SPENDING-APPROVAL-v1\0", &b)
    }
}
pub fn recipient_digest(recipient: &Recipient) -> Id {
    hash(
        b"CEC-W06-SELECTED-SPENDING-RECIPIENT-v1\0",
        recipient.to_string().as_bytes(),
    )
}
fn binding_bytes(b: &SpendingTransferBinding) -> Vec<u8> {
    let mut out = Vec::with_capacity(136);
    out.extend(b.request_id);
    out.extend(b.source);
    out.extend(b.source_generation.to_be_bytes());
    out.extend(b.recipient);
    out.extend(b.destination);
    out
}
fn valid_binding(b: &SpendingTransferBinding) -> Result<()> {
    require(![b.request_id, b.source, b.recipient, b.destination].contains(&[0; 32]))
}

/// Private terminal capability: no public raw constructor, Clone, Debug, serde,
/// writer, actor, FENCE or allocation API. Persistence alone does not activate it.
pub(crate) struct SelectedSpending {
    leaf: Zeroizing<Id>,
    expected: ExpectedKitAccount,
    trust: KitTrust,
    kit: Zeroizing<Vec<u8>>,
    card: Zeroizing<Vec<u8>>,
    digest: Id,
}
impl SelectedSpending {
    pub(crate) fn from_custody(
        leaf: &Id,
        kit: Zeroizing<Vec<u8>>,
        card: Zeroizing<Vec<u8>>,
        expected: ExpectedKitAccount,
        trust: KitTrust,
        checker: &OfflineChecker,
    ) -> Result<Self> {
        let mut value = Self {
            leaf: Zeroizing::new(*leaf),
            expected,
            trust,
            kit,
            card,
            digest: [0; 32],
        };
        value.check(checker)?;
        value.digest = hash(
            b"CEC-W06-SELECTED-SPENDING-AUTHORITY-v1\0",
            &wire::encode(&value)?,
        );
        Ok(value)
    }
    pub(crate) fn identity(&self) -> ImportedIdentity {
        ImportedIdentity {
            owner: self.expected.owner,
            network: self.expected.network,
            configuration: self.expected.config,
            profile: self.expected.profile,
            genesis: self.expected.genesis,
        }
    }
    pub(crate) fn authority_digest(&self) -> Id {
        self.digest
    }
    pub(crate) fn expectation(&self, minimum_required_until: u64) -> SelectedSpendingExpected {
        SelectedSpendingExpected {
            identity: self.identity(),
            authority_digest: self.digest,
            minimum_required_until,
        }
    }
    /// Only trusted wallet seams may borrow the terminal seed. It is not a
    /// derivation seed/root and cannot be converted into public NamAccountSeed.
    pub(crate) fn borrow_for_nam(&self) -> &Id {
        &self.leaf
    }
    pub(crate) fn encode_authority(&self) -> Result<Zeroizing<Vec<u8>>> {
        wire::encode(self)
    }
    pub(crate) fn decode_authority(
        raw: &[u8],
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
    ) -> Result<Self> {
        require(raw.len() <= MAX_AUTHORITY_BYTES && expected.authority_digest != [0; 32])?;
        let mut value = wire::decode(raw)?;
        require(
            value.identity() == expected.identity
                && value.trust.required_until >= expected.minimum_required_until,
        )?;
        value.digest = hash(b"CEC-W06-SELECTED-SPENDING-AUTHORITY-v1\0", raw);
        require(value.digest == expected.authority_digest)?;
        value.check(checker)?;
        require(value.encode_authority()?.as_slice() == raw)?;
        Ok(value)
    }
    pub(crate) fn restore_trust(&self) -> &KitTrust {
        &self.trust
    }

    pub(crate) fn association(&self) -> Id {
        self.expected.association
    }

    pub(crate) fn materialize(
        &self,
        checker: &OfflineChecker,
    ) -> Result<crate::pndr_recovery_kit::ProtectedKitInputs> {
        self.with_kit_request(checker, |request| {
            SoftwareRecoveryKitV1::materialize_selected_spending(request, &self.expected)
        })
    }

    fn check(&self, checker: &OfflineChecker) -> Result<()> {
        require(!self.kit.is_empty() && self.kit.len() <= 3 * 1024 * 1024)?;
        require(
            crate::nam_owner_from_seed(&self.leaf)? == self.expected.owner
                && self.expected.association != [0; 32],
        )?;
        let mut context = Vec::with_capacity(128);
        for id in [
            self.expected.network,
            self.expected.config,
            self.expected.profile,
            self.expected.genesis,
        ] {
            require(id != [0; 32])?;
            context.extend(id);
        }
        require(
            self.trust.original[..128] == context
                && self.trust.original[128..] != [0; 32]
                && self.trust.transport == TransportMode::Off,
        )?;
        require(parse_card(&self.card)? == self.trust)?;
        self.with_kit_request(checker, |request| {
            SoftwareRecoveryKitV1::self_check_selected_spending(request, &self.expected).map(|_| ())
        })
    }

    fn with_kit_request<T>(
        &self,
        checker: &OfflineChecker,
        f: impl FnOnce(&KitCheckRequest) -> Result<T>,
    ) -> Result<T> {
        crate::protected_worker::require_tmpfs(&checker.workspace)?;
        let scratch = files::Scratch::new(&checker.workspace)?;
        let kit = scratch.path.join("selected-original-kit");
        files::publish_tmpfs_new(&kit, &self.kit)?;
        let result = f(&KitCheckRequest {
            trust: self.trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit,
            worker: ArchiveWorkerPin {
                path: checker.worker.path.clone(),
                sha256: checker.worker.sha256,
            },
            workspace: scratch.path.join("check"),
        });
        scratch.finish()?;
        result
    }

    pub(crate) fn inventory(&self) -> SpendingFactorInventory {
        SpendingFactorInventory::SUPPORTED_ORIGINAL
    }
}
impl SpendingFactorInventory {
    pub(crate) const SUPPORTED_ORIGINAL: Self = Self {
        original_roles: 8,
        software_backend_credentials: 1,
        delivery_keys: 2,
        contact_recovery_pairs: 2,
        same_owner_service_domains: 2,
        journal_read_and_original_recovery: true,
        inert_public_helper_owner_endpoint_paths: true,
    };
}

pub(crate) fn publish_saved(
    path: &Path,
    parent: (u64, u64),
    authority: &SelectedSpending,
    recipient: &Recipient,
    approval: &SpendingTransferApproval,
) -> Result<()> {
    let saved = seal(authority, recipient, approval)?;
    files::publish_new_bound(path, &saved, parent)?;
    require(files::read(path, MAX_SELECTED_CIPHERTEXT_BYTES)?.as_slice() == saved)?;
    Ok(())
}

pub(crate) fn check_transfer(
    authority: &SelectedSpending,
    recipient: &Recipient,
    approval: &SpendingTransferApproval,
) -> Result<()> {
    valid_binding(&approval.binding)?;
    require(
        approval.binding.recipient == recipient_digest(recipient)
            && approval.expected.identity == authority.identity()
            && approval.expected.authority_digest == authority.digest
            && authority.trust.required_until >= approval.expected.minimum_required_until,
    )
}

pub(crate) fn seal(
    authority: &SelectedSpending,
    recipient: &Recipient,
    approval: &SpendingTransferApproval,
) -> Result<Vec<u8>> {
    check_transfer(authority, recipient, approval)?;
    let mut plain = Zeroizing::new(TRANSFER.to_vec());
    plain.extend(binding_bytes(&approval.binding));
    plain.extend(approval.digest());
    plain.extend(authority.encode_authority()?.iter());
    let encrypted = age::encrypt(recipient, &plain).map_err(|_| WalletError::Crypto)?;
    let mut saved = ENVELOPE.to_vec();
    saved.extend(encrypted);
    require(saved.len() <= MAX_SELECTED_CIPHERTEXT_BYTES)?;
    Ok(saved)
}

pub(crate) fn open_saved(
    path: &Path,
    identity: &Identity,
    approval: &SpendingTransferApproval,
    checker: &OfflineChecker,
) -> Result<SelectedSpending> {
    let saved = files::read(path, MAX_SELECTED_CIPHERTEXT_BYTES)?;
    open_envelope(&saved, identity, approval, checker)
}
pub(crate) fn open_envelope(
    saved: &[u8],
    identity: &Identity,
    approval: &SpendingTransferApproval,
    checker: &OfflineChecker,
) -> Result<SelectedSpending> {
    valid_binding(&approval.binding)?;
    require(
        saved.len() <= MAX_SELECTED_CIPHERTEXT_BYTES
            && saved.starts_with(ENVELOPE)
            && recipient_digest(&identity.to_public()) == approval.binding.recipient,
    )?;
    let decryptor = age::Decryptor::new_buffered(&saved[ENVELOPE.len()..])
        .map_err(|_| WalletError::Artifact)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Crypto)?;
    let mut plain = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take((MAX_AUTHORITY_BYTES + TRANSFER.len() + 168 + 1) as u64)
        .read_to_end(&mut plain)
        .map_err(|_| WalletError::Artifact)?;
    require(plain.len() <= MAX_AUTHORITY_BYTES + TRANSFER.len() + 168)?;
    let mut r = wire::Reader::new(&plain);
    require(
        r.take(TRANSFER.len())? == TRANSFER
            && r.take(136)? == binding_bytes(&approval.binding)
            && r.take(32)? == approval.digest(),
    )?;
    SelectedSpending::decode_authority(r.remaining(), &approval.expected, checker)
}

/// Genuine original refusal witnesses use the already authenticated selected
/// body. No source operation or helper is admitted from the altered content.
#[cfg(test)]
pub(crate) fn check_changed_authority_refusals(
    original: &SelectedSpending,
    checker: &OfflineChecker,
) -> Result<()> {
    let raw = original.encode_authority()?;
    for change in 0..3 {
        let mut changed = wire::decode(&raw)?;
        match change {
            0 => changed.leaf[0] ^= 1,
            1 => changed.expected.genesis[0] ^= 1,
            _ => {
                // Preserve the closed kit framing and alter only an actual
                // historical locator. Never select a checker from this field.
                let field = b"\"history_helper_path\":\"";
                let start = changed
                    .kit
                    .windows(field.len())
                    .position(|p| p == field)
                    .ok_or(WalletError::Artifact)?
                    + field.len();
                let len = changed.kit[start..]
                    .iter()
                    .position(|b| *b == b'\"')
                    .ok_or(WalletError::Artifact)?;
                let path = changed
                    .kit
                    .get_mut(start..start + len)
                    .ok_or(WalletError::Artifact)?;
                require(path.len() >= 8)?;
                path.fill(b'x');
                path[..6].copy_from_slice(b"/.././");
            }
        }
        let modified = changed.encode_authority()?;
        let expected = SelectedSpendingExpected {
            identity: changed.identity(),
            authority_digest: hash(b"CEC-W06-SELECTED-SPENDING-AUTHORITY-v1\0", &modified),
            minimum_required_until: 0,
        };
        require(SelectedSpending::decode_authority(&modified, &expected, checker).is_err())?;
    }
    Ok(())
}
