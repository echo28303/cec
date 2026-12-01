//! Bounded public signed receiving history, without contact or payment authority.
//!
//! The native host supplies the independent intended root, full delivery context
//! and destination. A package cannot appoint any of these expectations. Import
//! authenticates a proposal only; S06 exact acceptance remains a separate act.

use crate::wallet_store::pndr_contact_store::{ContactData, MAX_CONTACT_RECORDS};
use crate::{Id, Result, WalletError, pndr_send_contact::CheckedReceivingPolicy};
use cec_crypto::pndr_contacts::{BUNDLE_BODY_LEN, ContactPublicKey};
use cec_crypto::pndr_nd1::{Context, Purpose};

const MAGIC: &[u8; 9] = b"CECRECVP\x01";
const RECORD_LEN: usize = BUNDLE_BODY_LEN + 64;
/// Same unchanged history cap as the protected contact owner.
pub const MAX_RECORDS: usize = MAX_CONTACT_RECORDS;
pub const MAX_PACKAGE_BYTES: usize = MAGIC.len() + 1 + MAX_RECORDS * RECORD_LEN;

/// Authenticated public DATA. No trust acceptance, bearer, private key, setup
/// handle, financial operation or installed-network capability is held here.
pub struct ReceivingPackage {
    records: Vec<Vec<u8>>,
    selected: CheckedReceivingPolicy,
    encoded: Vec<u8>,
}

impl std::fmt::Debug for ReceivingPackage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReceivingPackage(<public proposal; no authority>)")
    }
}

impl ReceivingPackage {
    /// Verify a current proposal against independently selected intended facts.
    /// This read-only call neither remembers acceptance nor changes any store.
    pub fn verify(
        bytes: &[u8],
        intended_contact: ContactPublicKey,
        expected_delivery: &Context,
        expected_destination: Id,
        trusted_now: u64,
    ) -> Result<Self> {
        let value = Self::authenticate_retained(
            bytes,
            intended_contact,
            expected_delivery,
            expected_destination,
            trusted_now,
        )?;
        value.selected.contact_valid_at(trusted_now)?;
        Ok(value)
    }

    /// The protected owner may retain an expired authentic original without
    /// advertising it as current. Future-issued history is still refused.
    pub(crate) fn authenticate_retained(
        bytes: &[u8],
        intended_contact: ContactPublicKey,
        expected_delivery: &Context,
        expected_destination: Id,
        trusted_now: u64,
    ) -> Result<Self> {
        if expected_delivery.purpose() != Purpose::Delivery || expected_delivery.role() != 1 {
            return Err(WalletError::Request);
        }
        let records = decode(bytes)?;
        let data = ContactData {
            root: intended_contact.contact_exchange_bytes(),
            context: [
                expected_delivery.network(),
                expected_delivery.config(),
                expected_delivery.profile(),
                expected_delivery.genesis(),
            ]
            .concat(),
            history: Vec::new(),
            highwater: trusted_now,
            conflict: None,
        };
        // One audit owns all signatures and the unchanged parent/key floors.
        let policies = crate::pndr_send_contact::audit_chain(&data, &records)?;
        if policies
            .windows(2)
            .any(|pair| pair[1].issued_at() < pair[0].issued_at())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = policies.into_iter().last().ok_or(WalletError::Request)?;
        if selected.context() != expected_delivery || selected.destination() != expected_destination
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Self {
            records,
            selected,
            encoded: bytes.to_vec(),
        })
    }

    /// The installed fixed-role renewal preserves every signed predecessor
    /// field apart from generation, parent and the reviewed interval.
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn check_exact_successor(&self, original: &[u8]) -> Result<()> {
        let [first, successor] = self.records.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let predecessor = CheckedReceivingPolicy::verify_archival_original(
            original,
            self.root(),
            self.context(),
        )?;
        let body = predecessor.s18_successor_body(self.issued_at(), self.valid_until())?;
        if first != original || successor.get(..BUNDLE_BODY_LEN) != Some(body.as_slice()) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    /// Exact canonical public bytes, prepared once at acquisition. Generation 1
    /// is the original unmodified PNDRS08B record. Later generations contain all
    /// fixed-length signed ancestors in ordinal order, never a bare latest row.
    pub fn export(&self) -> &[u8] {
        &self.encoded
    }
    pub fn records(&self) -> &[Vec<u8>] {
        &self.records
    }
    pub fn signed_bundle(&self) -> &[u8] {
        self.selected.signed_bundle()
    }
    pub(crate) fn checked_policy(&self) -> &CheckedReceivingPolicy {
        &self.selected
    }
    pub fn root(&self) -> Id {
        self.selected.root()
    }
    pub fn destination(&self) -> Id {
        self.selected.destination()
    }
    pub fn context(&self) -> &Context {
        self.selected.context()
    }
    pub fn bundle_id(&self) -> Id {
        self.selected.bundle_id()
    }
    pub fn generation(&self) -> u64 {
        self.selected.generation()
    }
    pub fn parent(&self) -> Id {
        self.selected.parent()
    }
    pub fn issued_at(&self) -> u64 {
        self.selected.issued_at()
    }
    pub fn valid_until(&self) -> u64 {
        self.selected.valid_until()
    }
    pub fn delivery_generation(&self) -> u64 {
        self.selected.context().generation()
    }
    pub fn recovery_generation(&self) -> u64 {
        self.selected.recovery_generation()
    }
    pub fn directory_root(&self) -> Id {
        self.selected.directory_root()
    }
    pub fn arrangement_root(&self) -> Id {
        self.selected.arrangement_root()
    }
    pub fn policy_commitment(&self) -> Id {
        self.selected.policy_commitment()
    }
    pub fn recovery_locator(&self) -> Id {
        self.selected.locator()
    }
}

/// Fixed records need no second length grammar. Requiring count >= 2 gives each
/// history exactly one encoding and leaves old initial-generation bytes intact.
fn decode(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.len() == RECORD_LEN && bytes.starts_with(b"PNDRS08B\x02") {
        return Ok(vec![bytes.to_vec()]);
    }
    if bytes.len() > MAX_PACKAGE_BYTES || !bytes.starts_with(MAGIC) {
        return Err(WalletError::Request);
    }
    let count = *bytes.get(MAGIC.len()).ok_or(WalletError::Request)? as usize;
    if !(2..=MAX_RECORDS).contains(&count) || bytes.len() != MAGIC.len() + 1 + count * RECORD_LEN {
        return Err(WalletError::Limit);
    }
    Ok(bytes[MAGIC.len() + 1..]
        .chunks_exact(RECORD_LEN)
        .map(<[u8]>::to_vec)
        .collect())
}

/// Encode borrowed original public records without altering their signatures.
/// Verification against independent expectations is still required afterwards.
pub fn encode_history(records: &[Vec<u8>]) -> Result<Vec<u8>> {
    if records.is_empty() || records.len() > MAX_RECORDS {
        return Err(WalletError::Limit);
    }
    if records.iter().any(|record| record.len() != RECORD_LEN) {
        return Err(WalletError::Request);
    }
    if records.len() == 1 {
        return Ok(records[0].clone());
    }
    let mut bytes = Vec::with_capacity(MAGIC.len() + 1 + records.len() * RECORD_LEN);
    bytes.extend_from_slice(MAGIC);
    bytes.push(records.len() as u8);
    for record in records {
        bytes.extend_from_slice(record);
    }
    Ok(bytes)
}
