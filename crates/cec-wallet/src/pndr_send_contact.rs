//! Checked original S08 receiving enrollment for the default-off S17 sender.
//! This adapter authenticates the exact existing S08 bytes. Rotations require
//! the retained S08 contact-history path and are deliberately not reconstructed
//! from a bare latest bundle. No recipient secret enters this module.
use crate::{Id, Result, WalletError};
use cec_crypto::pndr_contacts::{BUNDLE_BODY_LEN, ContactPublicKey};
use cec_crypto::pndr_nd1::{Context, Purpose};
use orchard::Address;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_LIFETIME: u64 = 2_592_000;

pub(crate) struct CheckedReceivingPolicy {
    bundle: Zeroizing<Vec<u8>>,
    context: Context,
    destination: [u8; 43],
    delivery_key: [u8; 1216],
    recovery_generation: u64,
    recovery_key: [u8; 1216],
    directory: Id,
    arrangement: Id,
    policy: Id,
    locator: Id,
    bundle_id: Id,
    issued_at: u64,
    until: u64,
    checked_at: u64,
}

impl CheckedReceivingPolicy {
    pub(crate) fn verify(
        signed_s08_bundle: &[u8],
        independent_contact_root: Id,
        expected_context: &Context,
        trusted_now: u64,
    ) -> Result<Self> {
        if signed_s08_bundle.len() != BUNDLE_BODY_LEN + 64
            || expected_context.purpose() != Purpose::Note
        {
            return Err(WalletError::Request);
        }
        let mut r = Reader { bytes: signed_s08_bundle, position: 0 };
        if r.take(9)? != b"PNDRS08B\x01" || r.u16()? != 1 {
            return Err(WalletError::Request);
        }
        let root = r.array()?;
        if root != independent_contact_root {
            return Err(WalletError::Request);
        }
        let contact = ContactPublicKey::parse(root).map_err(|_| WalletError::Request)?;
        for expected in [expected_context.network(), expected_context.config(),
            expected_context.profile(), expected_context.genesis()] {
            if r.array::<32>()? != expected { return Err(WalletError::Network); }
        }
        // The S17 arrangement is the originally enrolled A/B pair. Supporting
        // a later generation here without the intervening chain would erase the
        // S08 anti-rollback/conflict boundary.
        if r.u64()? != 1 || r.array::<32>()? != [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        let issued_at = r.u64()?;
        let until = r.u64()?;
        if until.checked_sub(issued_at).filter(|n| *n > 0 && *n <= MAX_LIFETIME).is_none()
            || trusted_now < issued_at || trusted_now >= until || r.byte()? != 3 {
            return Err(WalletError::Request);
        }
        let destination = r.array()?;
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&destination))
            .ok_or(WalletError::Address)?;
        if address.to_raw_address_bytes() != destination { return Err(WalletError::Address); }
        let generation = r.u64()?;
        if generation == 0 || generation != expected_context.generation() {
            return Err(WalletError::Request);
        }
        // The isolated product sealer performs selected-library X-Wing parsing.
        // These fixed-size public bytes are authenticated here, not interpreted
        // as proof that a protected recovery/key record exists.
        let delivery_key = r.array()?;
        let recovery_generation = r.u64()?;
        let recovery_key = r.array()?;
        if recovery_generation == 0 || delivery_key == [0; 1216] || recovery_key == [0; 1216]
            || (r.byte()?, r.u16()?, r.u16()?, r.u16()?) != (0, 0x647a, 1, 3) {
            return Err(WalletError::Request);
        }
        let directory = r.array()?;
        let arrangement = r.array()?;
        let policy = r.array()?;
        let locator = r.array()?;
        if [directory, arrangement, policy, locator].contains(&[0; 32]) || r.byte()? != 1 {
            return Err(WalletError::Request);
        }
        let signature = r.array()?;
        if r.position != signed_s08_bundle.len() { return Err(WalletError::Request); }
        contact.verify_bundle(&signed_s08_bundle[..BUNDLE_BODY_LEN], &signature)
            .map_err(|_| WalletError::Request)?;
        let mut digest = Sha256::new();
        digest.update(b"CEC-PNDR-S08-BUNDLE-ID\x01");
        digest.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
        digest.update(&signed_s08_bundle[..BUNDLE_BODY_LEN]);
        Ok(Self {
            bundle: Zeroizing::new(signed_s08_bundle.to_vec()), context: expected_context.clone(),
            destination, delivery_key, recovery_generation, recovery_key, directory, arrangement,
            policy, locator, bundle_id: digest.finalize().into(), issued_at, until, checked_at: trusted_now,
        })
    }
    pub(crate) fn signed_bundle(&self) -> &[u8] { &self.bundle }
    pub(crate) fn destination(&self) -> [u8; 43] { self.destination }
    pub(crate) fn delivery_key(&self) -> &[u8; 1216] { &self.delivery_key }
    pub(crate) fn context(&self) -> &Context { &self.context }
    pub(crate) fn recovery_generation(&self) -> u64 { self.recovery_generation }
    pub(crate) fn recovery_key(&self) -> &[u8; 1216] { &self.recovery_key }
    pub(crate) fn policy_commitment(&self) -> Id { self.policy }
    pub(crate) fn directory_root(&self) -> Id { self.directory }
    pub(crate) fn arrangement_root(&self) -> Id { self.arrangement }
    pub(crate) fn locator(&self) -> Id { self.locator }
    pub(crate) fn bundle_id(&self) -> Id { self.bundle_id }
    pub(crate) fn trusted_now(&self) -> u64 { self.checked_at }
    pub(crate) fn valid_until(&self) -> u64 { self.until }
    pub(crate) fn valid_at(&self, trusted_now: u64) -> Result<()> {
        if trusted_now < self.checked_at || trusted_now < self.issued_at || trusted_now >= self.until {
            Err(WalletError::RecoveryGuarded)
        } else { Ok(()) }
    }
}

struct Reader<'a> { bytes: &'a [u8], position: usize }
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(count).ok_or(WalletError::Request)?;
        let value = self.bytes.get(self.position..end).ok_or(WalletError::Request)?;
        self.position = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Request)
    }
    fn byte(&mut self) -> Result<u8> { Ok(self.array::<1>()?[0]) }
    fn u16(&mut self) -> Result<u16> { Ok(u16::from_be_bytes(self.array()?)) }
    fn u64(&mut self) -> Result<u64> { Ok(u64::from_be_bytes(self.array()?)) }
}

#[cfg(test)]
#[path = "pndr_send_contact_tests.rs"]
mod tests;
