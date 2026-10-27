//! Checked original S08 receiving enrollment for the default-off S17 sender.
//! This adapter authenticates the exact existing S08 bytes. Rotations require
//! the retained S08 contact-history path and are deliberately not reconstructed
//! from a bare latest bundle. No recipient secret enters this module.
use crate::{Id, Result, WalletError, wallet_v2::WalletV2};
use cec_crypto::pndr_contacts::{
    BUNDLE_BODY_LEN, BUNDLE_DELIVERY_GENERATION_OFFSET, ContactPublicKey,
};
use cec_crypto::pndr_nd1::{Context, Purpose};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_LIFETIME: u64 = 2_592_000;

pub(crate) struct CheckedReceivingPolicy {
    bundle: Zeroizing<Vec<u8>>,
    root: Id,
    bundle_generation: u64,
    parent: Id,
    context: Context,
    destination: [u8; 32],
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
    pub(crate) fn root(&self) -> Id {
        self.root
    }
    pub(crate) fn generation(&self) -> u64 {
        self.bundle_generation
    }
    pub(crate) fn verify(
        signed_s08_bundle: &[u8],
        independent_contact_root: Id,
        expected_context: &Context,
        trusted_now: u64,
    ) -> Result<Self> {
        Self::verify_inner(
            signed_s08_bundle,
            independent_contact_root,
            expected_context,
            trusted_now,
            true,
            true,
        )
    }
    fn verify_inner(
        signed_s08_bundle: &[u8],
        independent_contact_root: Id,
        expected_context: &Context,
        trusted_now: u64,
        initial: bool,
        current: bool,
    ) -> Result<Self> {
        if signed_s08_bundle.len() != BUNDLE_BODY_LEN + 64
            || expected_context.purpose() != Purpose::Delivery
        {
            return Err(WalletError::Request);
        }
        let mut r = Reader {
            bytes: signed_s08_bundle,
            position: 0,
        };
        if r.take(9)? != b"PNDRS08B\x02" || r.u16()? != 1 {
            return Err(WalletError::Request);
        }
        let root = r.array()?;
        if root != independent_contact_root {
            return Err(WalletError::Request);
        }
        let contact = ContactPublicKey::parse(root).map_err(|_| WalletError::Request)?;
        for expected in [
            expected_context.network(),
            expected_context.config(),
            expected_context.profile(),
            expected_context.genesis(),
        ] {
            if r.array::<32>()? != expected {
                return Err(WalletError::Network);
            }
        }
        // The S17 arrangement is the originally enrolled A/B pair. Supporting
        // a later generation here without the intervening chain would erase the
        // S08 anti-rollback/conflict boundary.
        let bundle_generation = r.u64()?;
        let parent = r.array::<32>()?;
        if (initial && (bundle_generation != 1 || parent != [0; 32]))
            || bundle_generation == 0
            || ((bundle_generation == 1) != (parent == [0; 32]))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let issued_at = r.u64()?;
        let until = r.u64()?;
        if until
            .checked_sub(issued_at)
            .filter(|n| *n > 0 && *n <= MAX_LIFETIME)
            .is_none()
            || (current && (trusted_now < issued_at || trusted_now >= until))
            || r.byte()? != 4
        {
            return Err(WalletError::Request);
        }
        let destination = r.array()?;
        let owner =
            cec_nam::note::FieldBytes::new(destination).map_err(|_| WalletError::Address)?;
        if owner.is_zero() {
            return Err(WalletError::Address);
        }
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
        if recovery_generation == 0
            || delivery_key == [0; 1216]
            || recovery_key == [0; 1216]
            || (r.byte()?, r.u16()?, r.u16()?, r.u16()?) != (0, 0x647a, 1, 3)
        {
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
        if r.position != signed_s08_bundle.len() {
            return Err(WalletError::Request);
        }
        contact
            .verify_bundle(&signed_s08_bundle[..BUNDLE_BODY_LEN], &signature)
            .map_err(|_| WalletError::Request)?;
        let mut digest = Sha256::new();
        digest.update(b"CEC-PNDR-S08-BUNDLE-ID\x02");
        digest.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
        digest.update(&signed_s08_bundle[..BUNDLE_BODY_LEN]);
        Ok(Self {
            bundle: Zeroizing::new(signed_s08_bundle.to_vec()),
            root,
            bundle_generation,
            parent,
            context: expected_context.clone(),
            destination,
            delivery_key,
            recovery_generation,
            recovery_key,
            directory,
            arrangement,
            policy,
            locator,
            bundle_id: digest.finalize().into(),
            issued_at,
            until,
            checked_at: trusted_now,
        })
    }
    pub(crate) fn signed_bundle(&self) -> &[u8] {
        &self.bundle
    }
    pub(crate) fn destination(&self) -> [u8; 32] {
        self.destination
    }
    pub(crate) fn delivery_key(&self) -> &[u8; 1216] {
        &self.delivery_key
    }
    pub(crate) fn context(&self) -> &Context {
        &self.context
    }
    pub(crate) fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }
    pub(crate) fn recovery_key(&self) -> &[u8; 1216] {
        &self.recovery_key
    }
    pub(crate) fn policy_commitment(&self) -> Id {
        self.policy
    }
    pub(crate) fn directory_root(&self) -> Id {
        self.directory
    }
    pub(crate) fn arrangement_root(&self) -> Id {
        self.arrangement
    }
    pub(crate) fn locator(&self) -> Id {
        self.locator
    }
    pub(crate) fn bundle_id(&self) -> Id {
        self.bundle_id
    }
    pub(crate) fn trusted_now(&self) -> u64 {
        self.checked_at
    }
    pub(crate) fn valid_until(&self) -> u64 {
        self.until
    }
    pub(crate) fn valid_at(&self, trusted_now: u64) -> Result<()> {
        if trusted_now < self.checked_at
            || trusted_now < self.issued_at
            || trusted_now >= self.until
        {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(WalletError::Request)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(WalletError::Request)?;
        self.position = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Request)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
#[path = "pndr_send_contact_tests.rs"]
mod tests;

use crate::pndr_seal::{PinnedSealWorker, exchange_bounded};
use crate::wallet_store::pndr_contact_store::{ContactData, MAX_CONTACT_RECORDS};
use rand_core::{OsRng, RngCore};
use std::{path::Path, time::Duration};

/// A distinct source-bound role. No raw verified/proposed-state deserializer is
/// accepted as native authorization; exact request bytes bind every response.
pub(crate) struct PinnedContactWorker(PinnedSealWorker);
impl PinnedContactWorker {
    pub(crate) fn pin(path: &Path, expected_sha256: Id) -> Result<Self> {
        PinnedSealWorker::pin(path, expected_sha256)
            .map(Self)
            .map_err(|_| WalletError::Request)
    }
}
fn base_context(context: &Context) -> Vec<u8> {
    [
        context.network(),
        context.config(),
        context.profile(),
        context.genesis(),
    ]
    .concat()
}
fn selected_context(base: &Context, bundle: &[u8]) -> Result<Context> {
    let generation = u64::from_be_bytes(
        bundle
            .get(BUNDLE_DELIVERY_GENERATION_OFFSET..BUNDLE_DELIVERY_GENERATION_OFFSET + 8)
            .ok_or(WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?,
    );
    Context::new(
        base.network(),
        base.config(),
        base.profile(),
        base.genesis(),
        Purpose::Delivery,
        base.role(),
        generation,
    )
    .map_err(|_| WalletError::Request)
}
fn data_context(data: &ContactData) -> Result<Context> {
    if data.context.len() != 128 {
        return Err(WalletError::Artifact);
    }
    let mut r = Reader {
        bytes: &data.context,
        position: 0,
    };
    Context::new(
        r.array()?,
        r.array()?,
        r.array()?,
        r.array()?,
        Purpose::Delivery,
        1,
        1,
    )
    .map_err(|_| WalletError::Artifact)
}
fn audit_chain(data: &ContactData, records: &[Vec<u8>]) -> Result<Vec<CheckedReceivingPolicy>> {
    if records.is_empty() || records.len() > MAX_CONTACT_RECORDS {
        return Err(WalletError::Limit);
    }
    let base = data_context(data)?;
    let mut parsed: Vec<CheckedReceivingPolicy> = Vec::new();
    for (index, raw) in records.iter().enumerate() {
        let context = selected_context(&base, raw)?;
        let value = CheckedReceivingPolicy::verify_inner(
            raw,
            data.root,
            &context,
            data.highwater,
            false,
            false,
        )?;
        if value.bundle_generation != index as u64 + 1 || value.issued_at > data.highwater {
            return Err(WalletError::Artifact);
        }
        if let Some(old) = parsed.last() {
            if value.parent != old.bundle_id
                || value.context.generation() < old.context.generation()
                || value.recovery_generation < old.recovery_generation
                || (value.context.generation() == old.context.generation()
                    && value.delivery_key != old.delivery_key)
                || (value.recovery_generation == old.recovery_generation
                    && value.recovery_key != old.recovery_key)
            {
                return Err(WalletError::Artifact);
            }
        }
        parsed.push(value);
    }
    Ok(parsed)
}
pub(crate) fn audit_contact_data(data: &ContactData) -> Result<()> {
    audit_chain(data, &data.history)?;
    if let Some(conflict) = &data.conflict {
        // A conflict may terminate in the equivocating record before a suffix
        // links; retain only that authenticated conflicting prefix.
        let common = data
            .history
            .iter()
            .zip(conflict)
            .take_while(|(a, b)| a.get(..BUNDLE_BODY_LEN) == b.get(..BUNDLE_BODY_LEN))
            .count();
        if conflict.is_empty()
            || conflict.len() > MAX_CONTACT_RECORDS
            || common == data.history.len().min(conflict.len())
            || conflict.len() != common + 1
        {
            return Err(WalletError::Artifact);
        }
        let raw = &conflict[common];
        let context = selected_context(&data_context(data)?, raw)?;
        let alternative = CheckedReceivingPolicy::verify_inner(
            raw,
            data.root,
            &context,
            data.highwater,
            false,
            false,
        )?;
        if alternative.bundle_generation != common as u64 + 1 {
            return Err(WalletError::Artifact);
        }
    }
    Ok(())
}
fn authenticate_history(
    worker: &PinnedContactWorker,
    data: &ContactData,
    records: &[Vec<u8>],
    now: u64,
    delivery_seed: Option<&[u8; 32]>,
) -> Result<bool> {
    if records.is_empty()
        || records.len() > MAX_CONTACT_RECORDS
        || data.history.len() > MAX_CONTACT_RECORDS
        || now < data.highwater
        || data.context.len() != 128
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut request = Zeroizing::new(b"CEC-S21-CONTACTQ\x01".to_vec());
    let mut association = [0; 32];
    OsRng
        .try_fill_bytes(&mut association)
        .map_err(|_| WalletError::Entropy)?;
    request.extend(association);
    request.extend(data.root);
    request.extend(&data.context);
    request.extend(now.to_be_bytes());
    request.extend(data.highwater.to_be_bytes());
    for chain in [data.history.as_slice(), records] {
        request.push(chain.len() as u8);
        for raw in chain {
            if raw.len() != BUNDLE_BODY_LEN + 64 {
                return Err(WalletError::Request);
            }
            request.extend(raw);
        }
    }
    match delivery_seed {
        None => request.push(0),
        Some(seed) => {
            request.push(1);
            request.extend(seed);
        }
    }
    let response = exchange_bounded(&worker.0, &request, Duration::from_secs(10))
        .map_err(|_| WalletError::RecoveryGuarded)?;
    let mut r = Reader {
        bytes: &response,
        position: 0,
    };
    if r.take(b"CEC-S21-CONTACTR\x01".len())? != b"CEC-S21-CONTACTR\x01"
        || r.array::<32>()? != <Id>::from(Sha256::digest(request.as_slice()))
    {
        return Err(WalletError::Request);
    }
    let conflict = match r.byte()? {
        0 => false,
        1 => true,
        _ => return Err(WalletError::Request),
    };
    if r.position != response.len() {
        return Err(WalletError::Request);
    }
    Ok(conflict)
}
impl CheckedReceivingPolicy {
    pub(crate) fn pndr_rotation_preserves_original(&self, raw: &[u8]) -> Result<()> {
        let context = selected_context(&self.context, raw)?;
        let initial = Self::verify_inner(raw, self.root, &context, self.checked_at, true, false)?;
        if initial.context.generation() != 1
            || self.context.generation() != 2
            || initial.destination != self.destination
            || initial.recovery_generation != self.recovery_generation
            || initial.recovery_key != self.recovery_key
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
impl WalletV2 {
    pub(crate) fn pndr_contact_roots(&mut self) -> Result<Vec<Id>> {
        self.store.pndr_contact_roots()
    }
    pub(crate) fn pndr_contact_history(&mut self, root: Id) -> Result<Vec<Vec<u8>>> {
        self.store
            .pndr_contact(&root)?
            .map(|d| d.history)
            .ok_or(WalletError::RecoveryGuarded)
    }
    /// Plan only after genuine history authentication and optional actual
    /// delivery seed/public-key matching inside the separate crypto graph.
    pub(crate) fn pndr_prepare_contact_history(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        expected_context: &Context,
        records: &[Vec<u8>],
        trusted_now: u64,
        delivery_seed: Option<&[u8; 32]>,
    ) -> Result<(ContactData, CheckedReceivingPolicy)> {
        if expected_context.purpose() != Purpose::Delivery {
            return Err(WalletError::Request);
        }
        let mut data = self.store.pndr_contact(&root)?.unwrap_or(ContactData {
            root,
            context: base_context(expected_context),
            history: Vec::new(),
            highwater: 0,
            conflict: None,
        });
        if data.context != base_context(expected_context) || data.conflict.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let conflict = authenticate_history(worker, &data, records, trusted_now, delivery_seed)?;
        data.highwater = trusted_now;
        if conflict {
            let common = data
                .history
                .iter()
                .zip(records)
                .take_while(|(a, b)| a.get(..BUNDLE_BODY_LEN) == b.get(..BUNDLE_BODY_LEN))
                .count();
            let mut evidence = data.history[..common].to_vec();
            evidence.push(records[common].clone());
            data.conflict = Some(evidence);
            self.store.pndr_save_contact(&data)?;
            return Err(WalletError::RecoveryGuarded);
        }
        let mut history = records.to_vec();
        for (retained, supplied) in data.history.iter().zip(&mut history) {
            if retained.get(..BUNDLE_BODY_LEN) == supplied.get(..BUNDLE_BODY_LEN) {
                *supplied = retained.clone();
            }
        }
        data.history = history;
        let selected = data.history.last().ok_or(WalletError::RecoveryGuarded)?;
        let context = selected_context(expected_context, selected)?;
        let policy = CheckedReceivingPolicy::verify_inner(
            selected,
            root,
            &context,
            trusted_now,
            false,
            false,
        )?;
        Ok((data, policy))
    }
    /// Authenticate and protect the chain, even when its selected record is
    /// historical. Only a currently valid selected record returns a permit.
    pub(crate) fn pndr_check_contact_history(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        expected_context: &Context,
        records: &[Vec<u8>],
        trusted_now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        let (data, policy) = self.pndr_prepare_contact_history(
            worker,
            root,
            expected_context,
            records,
            trusted_now,
            None,
        )?;
        self.store.pndr_save_contact(&data)?;
        policy.valid_at(trusted_now)?;
        Ok(policy)
    }
    /// Recovery supplies its original root/base context only. The selected
    /// generation/history comes entirely from normal recovered private rows.
    pub(crate) fn pndr_current_contact(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        expected_context: &Context,
        trusted_now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        let data = self
            .store
            .pndr_contact(&root)?
            .ok_or(WalletError::RecoveryGuarded)?;
        // Reading a persisted selection is not a new floor publication. Actual
        // fresh creation below rechecks and persists its current-time observation.
        let (_, policy) = self.pndr_prepare_contact_history(
            worker,
            root,
            expected_context,
            &data.history,
            trusted_now,
            None,
        )?;
        policy.valid_at(trusted_now)?;
        Ok(policy)
    }
    pub(crate) fn pndr_contact_generation(&mut self, root: Id) -> Result<u64> {
        let data = self
            .store
            .pndr_contact(&root)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if data.conflict.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(data.history.len() as u64)
    }
    /// Reconstruct the saved signed policies at the actual signing/sealing
    /// boundary. Raw request DTOs alone cannot carry current creation authority.
    pub(crate) fn pndr_validate_saved_creation(
        &mut self,
        request: &crate::wallet_store::pndr_send_store::SendRequestData,
        now: u64,
    ) -> Result<()> {
        if now < request.checked_at {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut policies = Vec::new();
        for (raw, context) in [
            (&request.recipient_policy, &request.recipient_context),
            (&request.sender_policy, &request.change_context),
        ] {
            let root: Id = raw
                .get(11..43)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let context = Context::decode(context).map_err(|_| WalletError::Artifact)?;
            let policy =
                CheckedReceivingPolicy::verify_inner(raw, root, &context, now, false, true)?;
            policies.push(policy);
        }
        self.pndr_validate_current_pair(&policies[0], &policies[1], now)
    }
    /// Fresh creation re-reads both protected floors at the same supplied time.
    /// An old CheckedReceivingPolicy cannot lower either observation.
    pub(crate) fn pndr_validate_current_pair(
        &mut self,
        recipient: &CheckedReceivingPolicy,
        sender: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<()> {
        let floors = [
            self.pndr_prepare_current_creation(recipient, now)?,
            self.pndr_prepare_current_creation(sender, now)?,
        ];
        self.store.pndr_save_contacts(&floors)
    }
    fn pndr_prepare_current_creation(
        &mut self,
        policy: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<ContactData> {
        policy.valid_at(now)?;
        let mut data = match self.store.pndr_contact(&policy.root)? {
            Some(data) => data,
            None => {
                CheckedReceivingPolicy::verify(
                    policy.signed_bundle(),
                    policy.root,
                    policy.context(),
                    now,
                )?;
                ContactData {
                    root: policy.root,
                    context: base_context(policy.context()),
                    history: vec![policy.signed_bundle().to_vec()],
                    highwater: now,
                    conflict: None,
                }
            }
        };
        if data.conflict.is_some()
            || now < data.highwater
            || data.context != base_context(policy.context())
            || data.history.last().and_then(|b| b.get(..BUNDLE_BODY_LEN))
                != policy.signed_bundle().get(..BUNDLE_BODY_LEN)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        data.highwater = now;
        Ok(data)
    }
}
