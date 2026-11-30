//! Checked original S08 receiving enrollment for the default-off S17 sender.
//! This adapter authenticates the exact existing S08 bytes. Rotations require
//! the retained S08 contact-history path and are deliberately not reconstructed
//! from a bare latest bundle. No recipient secret enters this module.
use crate::{Id, Result, WalletError, wallet_v2::WalletV2};
use crate::{pndr_api::RepeatReceiving, wallet_store::pndr_workflow_store::TrustedContact};
use cec_crypto::pndr_contacts::{
    BUNDLE_BODY_LEN, BUNDLE_DELIVERY_GENERATION_OFFSET, ContactPublicKey,
};
use cec_crypto::pndr_nd1::{Context, Purpose};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_LIFETIME: u64 = 2_592_000;

#[derive(Clone)]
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
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn s18_successor_body(&self, issued_at: u64, until: u64) -> Result<Vec<u8>> {
        if self.bundle_generation != 1
            || self.parent != [0; 32]
            || issued_at < self.until
            || until
                .checked_sub(issued_at)
                .is_none_or(|length| length == 0 || length > MAX_LIFETIME)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        const GENERATION_OFFSET: usize = 9 + 2 + 32 + 4 * 32;
        const TERM_END: usize = GENERATION_OFFSET + 8 + 32 + 8 + 8;
        let mut body = self.bundle[..GENERATION_OFFSET].to_vec();
        body.extend(2u64.to_be_bytes());
        body.extend(self.bundle_id);
        body.extend(issued_at.to_be_bytes());
        body.extend(until.to_be_bytes());
        body.extend(&self.bundle[TERM_END..BUNDLE_BODY_LEN]);
        Ok(body)
    }

    pub(crate) fn root(&self) -> Id {
        self.root
    }
    pub(crate) fn generation(&self) -> u64 {
        self.bundle_generation
    }
    pub(crate) fn parent(&self) -> Id {
        self.parent
    }
    pub(crate) fn issued_at(&self) -> u64 {
        self.issued_at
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
    /// Authenticate the immutable originally enrolled bundle without claiming
    /// that its historical send-validity window is current.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn verify_archival_original(
        signed_s08_bundle: &[u8],
        independent_contact_root: Id,
        expected_context: &Context,
    ) -> Result<Self> {
        Self::verify_inner(
            signed_s08_bundle,
            independent_contact_root,
            expected_context,
            0,
            true,
            false,
        )
    }

    /// Read the installed owner's exact retained change successor at the time
    /// recorded by the existing send. This does not refresh contact authority.
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn verify_s18_archived_change(
        retained: &ContactData,
        signed: &[u8],
        root: Id,
        context: &Context,
        owner: Id,
        checked_at: u64,
    ) -> Result<Self> {
        if context.role() != 2
            || retained.root != root
            || retained.context != base_context(context)
            || retained.conflict.is_some()
            || retained.highwater < checked_at
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let [original, successor] = retained.history.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        if successor.as_slice() != signed {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = Self::verify_archival_original(original, root, context)?;
        let successor = Self::verify_inner(signed, root, context, checked_at, false, true)?;
        let expected =
            original.s18_successor_body(successor.issued_at(), successor.valid_until())?;
        if original.destination() != owner
            || signed.get(..BUNDLE_BODY_LEN) != Some(expected.as_slice())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(successor)
    }

    pub(crate) fn verify_inner(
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
    /// Presentation-specific reason over an already authenticated policy. This
    /// never changes the financial permit's existing guarded validity contract.
    pub(crate) fn contact_valid_at(&self, trusted_now: u64) -> Result<()> {
        if trusted_now < self.checked_at || trusted_now < self.issued_at {
            return Err(WalletError::RecoveryGuarded);
        }
        if trusted_now >= self.until {
            return Err(WalletError::ContactExpired);
        }
        Ok(())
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

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
#[test]
fn s18_archived_change_requires_exact_authenticated_two_record_history() {
    use crate::{
        pndr_owner_setup::receiving_bundle, pndr_send_protection::EnrolledContactReferences,
        wallet_store::pndr_recovery::Original,
    };
    use cec_crypto::pndr_contacts::ContactIssuer;

    let issuer = ContactIssuer::generate().unwrap();
    let root = issuer.public_key().contact_exchange_bytes();
    let context =
        Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 2, 1).unwrap();
    let mut enrollment = [9; 160];
    enrollment[..128].copy_from_slice(&base_context(&context));
    let seed = [7; 32];
    let owner = crate::nam_owner_from_seed(&seed).unwrap();
    let original = receiving_bundle(
        &Original(enrollment),
        &seed,
        &issuer,
        2,
        &[5; 1216],
        &[6; 1216],
        [7; 32],
        EnrolledContactReferences {
            directory: [8; 32],
            arrangement: [9; 32],
            policy: [10; 32],
        },
        100,
        200,
    )
    .unwrap();
    let prior =
        CheckedReceivingPolicy::verify_archival_original(&original, root, &context).unwrap();
    let sign = |mut body: Vec<u8>| {
        let signature = issuer.sign_bundle(&body).unwrap();
        body.extend(signature);
        body
    };
    let body = prior.s18_successor_body(200, 300).unwrap();
    let signed = sign(body.clone());
    let retained = ContactData {
        root,
        context: base_context(&context),
        history: vec![original.clone(), signed.clone()],
        // Reading the archive may occur after the selected policy expires.
        highwater: 350,
        conflict: None,
    };
    let verify = |data: &ContactData, bytes: &[u8], checked_at| {
        CheckedReceivingPolicy::verify_s18_archived_change(
            data, bytes, root, &context, owner, checked_at,
        )
    };
    audit_contact_data(&retained).unwrap();
    for time in [200, 250, 299] {
        let checked = verify(&retained, &signed, time).unwrap();
        assert_eq!(checked.generation(), 2);
        assert_eq!(checked.recovery_key(), prior.recovery_key());
        assert!(checked.valid_at(retained.highwater).is_err());
    }
    assert!(matches!(
        CheckedReceivingPolicy::verify(&signed, root, &context, 250),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(verify(&retained, &signed, 199).is_err());
    assert!(verify(&retained, &signed, 300).is_err());
    assert!(verify(&retained, &original, 250).is_err());

    let alternate = sign(prior.s18_successor_body(200, 301).unwrap());
    let mut wrong = retained.clone();
    wrong.conflict = Some(vec![original.clone(), alternate.clone()]);
    audit_contact_data(&wrong).unwrap();
    assert!(verify(&wrong, &signed, 250).is_err());
    assert!(verify(&retained, &alternate, 250).is_err());

    let mut wrong = retained.clone();
    wrong.history.remove(0);
    assert!(verify(&wrong, &signed, 250).is_err());
    let mut wrong = retained.clone();
    wrong.history[0][BUNDLE_BODY_LEN] ^= 1;
    assert!(verify(&wrong, &signed, 250).is_err());

    let mut body = body;
    body[BUNDLE_BODY_LEN - 2] ^= 1; // A changed recovery locator under the same issuer.
    let changed = sign(body);
    let mut wrong = retained.clone();
    wrong.history[1] = changed.clone();
    audit_contact_data(&wrong).unwrap();
    assert!(verify(&wrong, &changed, 250).is_err());
    assert!(
        CheckedReceivingPolicy::verify_s18_archived_change(
            &retained, &signed, root, &context, [22; 32], 250,
        )
        .is_err()
    );
    let receiving_context =
        Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap();
    assert!(
        CheckedReceivingPolicy::verify_s18_archived_change(
            &retained,
            &signed,
            root,
            &receiving_context,
            owner,
            250,
        )
        .is_err()
    );
    let mut wrong = retained;
    wrong.context[0] ^= 1;
    assert!(verify(&wrong, &signed, 250).is_err());
}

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
pub(crate) fn selected_context(base: &Context, bundle: &[u8]) -> Result<Context> {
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
pub(crate) fn audit_chain(
    data: &ContactData,
    records: &[Vec<u8>],
) -> Result<Vec<CheckedReceivingPolicy>> {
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
/// Exact offered signed history identity. This is an association, never an
/// authority constructor: acceptance still requires the authenticated worker.
pub(crate) fn contact_history_id(records: &[Vec<u8>]) -> Result<Id> {
    if records.is_empty() || records.len() > MAX_CONTACT_RECORDS {
        return Err(WalletError::Limit);
    }
    let mut hash = Sha256::new();
    hash.update(b"CEC-W11-W15-S06-OFFERED-CONTACT-HISTORY\x01");
    hash.update((records.len() as u32).to_be_bytes());
    for raw in records {
        if raw.len() != BUNDLE_BODY_LEN + 64 {
            return Err(WalletError::Request);
        }
        hash.update((raw.len() as u32).to_be_bytes());
        hash.update(raw);
    }
    Ok(hash.finalize().into())
}
pub(crate) fn accepted_policy(
    root: Id,
    exact: &crate::wallet_store::pndr_workflow_store::ExactContactAcceptance,
) -> Result<CheckedReceivingPolicy> {
    let data = ContactData {
        root,
        context: exact.context.clone(),
        history: Vec::new(),
        highwater: exact.accepted_at,
        conflict: None,
    };
    let context = selected_context(&data_context(&data)?, &exact.signed_bundle)?;
    let policy = CheckedReceivingPolicy::verify_inner(
        &exact.signed_bundle,
        root,
        &context,
        exact.accepted_at,
        false,
        true,
    )?;
    if policy.destination() != exact.destination
        || policy.bundle_id() != exact.bundle_id
        || policy.generation() != exact.bundle_generation
        || policy.policy_commitment() != exact.policy_commitment
        || exact.request_id == [0; 32]
        || exact.request_hash == [0; 32]
    {
        return Err(WalletError::Artifact);
    }
    Ok(policy)
}
pub(crate) fn audit_contact_acceptance(
    root: Id,
    exact: &crate::wallet_store::pndr_workflow_store::ExactContactAcceptance,
    current: &ContactData,
) -> Result<()> {
    let policy = accepted_policy(root, exact)?;
    if current.root != root
        || current.context != exact.context
        || current.highwater < exact.accepted_at
        || exact.history.len() as u64 != exact.bundle_generation
        || contact_history_id(&exact.history)? != exact.history_id
        || exact.history.last().and_then(|b| b.get(..BUNDLE_BODY_LEN))
            != policy.signed_bundle().get(..BUNDLE_BODY_LEN)
        || exact.history.len() > current.history.len()
        || exact
            .history
            .iter()
            .zip(&current.history)
            .any(|(a, b)| a.get(..BUNDLE_BODY_LEN) != b.get(..BUNDLE_BODY_LEN))
    {
        return Err(WalletError::Artifact);
    }
    // History admission at the accepted clock is a distinct fact from today's
    // later highwater. Reuse signatures, but retain that original time check.
    let issued_offset = 9 + 2 + 32 + 4 * 32 + 8 + 32;
    for raw in &exact.history {
        let issued = u64::from_be_bytes(
            raw[issued_offset..issued_offset + 8]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        if issued > exact.accepted_at {
            return Err(WalletError::Artifact);
        }
    }
    // The owning reader already authenticated identical current-prefix bytes.
    // Distinct original signature bytes still own an independent verification.
    if !current.history.starts_with(&exact.history) {
        let original = ContactData {
            root,
            context: exact.context.clone(),
            history: exact.history.clone(),
            highwater: exact.accepted_at,
            conflict: None,
        };
        audit_chain(&original, &original.history)?;
    }
    Ok(())
}
fn matches_accepted_destination(
    root: Id,
    exact: &crate::wallet_store::pndr_workflow_store::ExactContactAcceptance,
    policy: &CheckedReceivingPolicy,
) -> Result<()> {
    if policy.root() != root
        || base_context(policy.context()) != exact.context
        || policy.destination() != exact.destination
        || policy.generation() < exact.bundle_generation
        || (policy.generation() == exact.bundle_generation && policy.bundle_id() != exact.bundle_id)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn repeat_receiving(
    data: &ContactData,
    context: &Context,
    now: u64,
    trusted: Option<&TrustedContact>,
    own_destination: Option<Id>,
) -> Result<RepeatReceiving> {
    let Some(raw) = data.history.last() else {
        return Ok(RepeatReceiving::NeedsCurrentRecipient);
    };
    if data.conflict.is_some() || now < data.highwater {
        return Ok(RepeatReceiving::NeedsCurrentRecipient);
    }
    let delivery = selected_context(context, raw)?;
    let Ok(policy) =
        CheckedReceivingPolicy::verify_inner(raw, data.root, &delivery, now, false, true)
    else {
        return Ok(RepeatReceiving::NeedsCurrentRecipient);
    };
    match trusted {
        Some(trusted) => {
            let Some(exact) = trusted.exact.as_ref() else {
                return Ok(RepeatReceiving::NeedsCurrentRecipient);
            };
            if exact.destination != policy.destination() {
                return Ok(RepeatReceiving::NeedsCurrentRecipient);
            }
            matches_accepted_destination(trusted.root, exact, &policy)?;
        }
        None if own_destination == Some(policy.destination()) => (),
        None => return Ok(RepeatReceiving::NeedsCurrentRecipient),
    }
    Ok(RepeatReceiving::Current {
        receiving_package_b64: cec_api::encode(&crate::receiving_package::encode_history(
            &data.history,
        )?),
        destination: policy.destination(),
        delivery_generation: delivery.generation(),
        checked_at: now,
        valid_until: policy.valid_until(),
    })
}

fn contact_worker_error(error: crate::pndr_seal::SealError) -> WalletError {
    use crate::pndr_seal::ErrorKind;
    match error.kind() {
        ErrorKind::Worker | ErrorKind::Spawn | ErrorKind::Io | ErrorKind::Timeout => {
            WalletError::ContactUnavailable
        }
        // The pinned contact role exits 1 when signed history is refused. Its
        // current wire format does not distinguish the particular refusal; do
        // not turn a bad signature/lineage into an availability observation.
        ErrorKind::Child if error.exit_code() == Some(1) => WalletError::RecoveryGuarded,
        ErrorKind::Child => WalletError::ContactUnavailable,
        ErrorKind::Input | ErrorKind::Random | ErrorKind::Output => WalletError::Request,
    }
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
        .map_err(contact_worker_error)?;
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
/// Unforgeable within the crate outside this signed-history owner. A signature
/// parser alone cannot supply the worker's full key/history authentication.
pub(crate) struct AuthenticatedContactHistory {
    data: ContactData,
    policy: CheckedReceivingPolicy,
}
impl AuthenticatedContactHistory {
    pub(crate) fn data(&self) -> &ContactData {
        &self.data
    }
    pub(crate) fn policy(&self) -> &CheckedReceivingPolicy {
        &self.policy
    }
}
impl WalletV2 {
    /// Select one same-owner successor under the existing protected writer.
    /// The signed predecessor remains byte-exact in the full contact history.
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn pndr_retain_s18_owned_contact_successor(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        context: &Context,
        original: &[u8],
        issued_at: u64,
        until: u64,
        trusted_now: u64,
        issuer: impl FnOnce() -> Result<cec_crypto::pndr_contacts::ContactIssuer>,
        admit: impl Fn() -> Result<()>,
    ) -> Result<()> {
        if context.role() != 2 || trusted_now < issued_at || trusted_now >= until {
            return Err(WalletError::RecoveryGuarded);
        }
        let prior = CheckedReceivingPolicy::verify_archival_original(original, root, context)?;
        if prior.destination() != self.nam_owner()?.bytes() {
            return Err(WalletError::RecoveryGuarded);
        }
        let body = prior.s18_successor_body(issued_at, until)?;
        let retained = self
            .store
            .pndr_contact(&root)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if retained.context != base_context(context)
            || retained.conflict.is_some()
            || retained.highwater > trusted_now
            || retained
                .history
                .first()
                .is_none_or(|first| first.as_slice() != original)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        match retained.history.as_slice() {
            [_] => {}
            [_, successor] if successor.get(..BUNDLE_BODY_LEN) == Some(body.as_slice()) => {
                let checked = CheckedReceivingPolicy::verify_inner(
                    successor,
                    root,
                    context,
                    trusted_now,
                    false,
                    true,
                )?;
                if checked.parent() != prior.bundle_id() {
                    return Err(WalletError::RecoveryGuarded);
                }
                return admit();
            }
            _ => return Err(WalletError::RecoveryGuarded),
        }
        self.store.check_native_writable()?;
        let selection = self
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        admit()?;
        let signer = issuer()?;
        if signer.public_key().contact_exchange_bytes() != root {
            return Err(WalletError::RecoveryGuarded);
        }
        admit()?;
        let mut successor = body;
        let signature = signer
            .sign_bundle(&successor)
            .map_err(|_| WalletError::Crypto)?;
        successor.extend(signature);
        let history = vec![original.to_vec(), successor];
        let (data, policy) =
            self.pndr_prepare_contact_history(worker, root, context, &history, trusted_now, None)?;
        policy.contact_valid_at(trusted_now)?;
        self.store.check_joint_selection(selection)?;
        admit()?;
        self.store.pndr_save_contact(&data)
    }

    /// Select the already enrolled local change policy while original
    /// protection owns the protected writer. This creates no payee consent.
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn pndr_retain_native_change(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        context: &Context,
        signed: &[u8],
        now: u64,
    ) -> Result<()> {
        let (new, policy) = if self.store.pndr_contact(&root)?.is_some() {
            (None, self.pndr_current_contact(worker, root, context, now)?)
        } else {
            let (data, policy) = self.pndr_prepare_contact_history(
                worker,
                root,
                context,
                &[signed.to_vec()],
                now,
                None,
            )?;
            (Some(data), policy)
        };
        policy.contact_valid_at(now)?;
        if policy.signed_bundle() != signed
            || policy.generation() != 1
            || policy.destination() != self.nam_owner()?.bytes()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(data) = new {
            self.store.pndr_save_contact(&data)?;
        }
        Ok(())
    }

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
        if data.context != base_context(expected_context) {
            return Err(WalletError::RecoveryGuarded);
        }
        if data.conflict.is_some() {
            return Err(WalletError::ContactConflicted);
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
            return Err(WalletError::ContactConflicted);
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
    /// Explicit native owner approval. Preparation never grants acceptance;
    /// policy selection and the exact original are committed together.
    pub(crate) fn pndr_accept_contact_history(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        expected_context: &Context,
        records: &[Vec<u8>],
        trusted_now: u64,
        label: String,
        request_id: Id,
        request_hash: Id,
        check_review: impl FnOnce(&CheckedReceivingPolicy) -> Result<()>,
    ) -> Result<CheckedReceivingPolicy> {
        self.pndr_accept_contact_history_guarded(
            worker,
            root,
            expected_context,
            records,
            trusted_now,
            label,
            request_id,
            request_hash,
            check_review,
            |commit| commit(),
        )
    }
    pub(crate) fn pndr_accept_contact_history_guarded(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        expected_context: &Context,
        records: &[Vec<u8>],
        trusted_now: u64,
        label: String,
        request_id: Id,
        request_hash: Id,
        check_review: impl FnOnce(&CheckedReceivingPolicy) -> Result<()>,
        publish: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<CheckedReceivingPolicy> {
        // Lost-reply reconciliation is independent of later current policy.
        // Return the original fact without rewinding history or consent.
        if let Some(original) = self.store.pndr_workflow_acceptance(&request_id)? {
            let exact = original.exact.as_ref().ok_or(WalletError::Artifact)?;
            if original.root != root
                || original.label != label
                || exact.request_hash != request_hash
                || exact.context != base_context(expected_context)
                || exact.history_id != contact_history_id(records)?
                || expected_context.purpose() != Purpose::Delivery
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let policy = accepted_policy(root, exact)?;
            check_review(&policy)?;
            return Ok(policy);
        }
        let (data, policy) = self.pndr_prepare_contact_history(
            worker,
            root,
            expected_context,
            records,
            trusted_now,
            None,
        )?;
        policy.contact_valid_at(trusted_now)?;
        check_review(&policy)?;
        let checked = AuthenticatedContactHistory { data, policy };
        let mut committed = false;
        let mut commit = || {
            if committed {
                return Err(WalletError::RecoveryGuarded);
            }
            self.store.pndr_workflow_accept(
                &checked,
                label.clone(),
                request_id,
                request_hash,
                records,
            )?;
            committed = true;
            Ok(())
        };
        publish(&mut commit)?;
        if !committed {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(checked.policy)
    }
    /// Every financial boundary owns this check. An observation without consent
    /// can only target the actual protected account's own NAM destination.
    fn pndr_require_exact_contact(&mut self, policy: &CheckedReceivingPolicy) -> Result<()> {
        match self.store.pndr_workflow_contact(&policy.root())? {
            Some(trusted) => {
                let exact = trusted.exact.as_ref().ok_or(WalletError::RecoveryGuarded)?;
                matches_accepted_destination(trusted.root, exact, policy)
            }
            None if policy.destination() == self.nam_owner()?.bytes() => Ok(()),
            None => Err(WalletError::RecoveryGuarded),
        }
    }
    /// Read current, previously accepted receiving history for a Repeat draft.
    /// The authenticated store audits the selected history and worker-validated
    /// acceptance original. This read neither advances the contact clock floor
    /// nor invokes the worker that owns full Send policy validation.
    pub(crate) fn pndr_repeat_recipient(
        &mut self,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        own_root: Id,
        leg: &crate::pndr_api::PaymentLeg,
        now: u64,
    ) -> Result<crate::pndr_api::RepeatRecipient> {
        use crate::pndr_api::RepeatRecipient;

        if !leg.valid() || now == 0 {
            return Err(WalletError::Request);
        }
        let selected = self.pndr_context(view)?;
        let private_selection = view.selection_hash();
        let output = |receiving| RepeatRecipient {
            leg: leg.clone(),
            private_selection,
            receiving,
        };
        let asset = hex::decode(&leg.asset_hex)
            .map_err(|_| WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?;
        let registry = view.nam_registry().map_err(|_| WalletError::History)?;
        match crate::native_amounts::Denomination::select(
            &registry,
            view.network_descriptor().nam_context(),
            asset,
        ) {
            Ok(_) => (),
            Err(crate::native_amounts::AmountError::AssetUnavailable) => {
                return Ok(output(RepeatReceiving::AssetUnavailable));
            }
            Err(_) => return Err(WalletError::Network),
        }

        let root = hex::decode(&leg.root_hex)
            .map_err(|_| WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?;
        let Some(data) = self.store.pndr_contact(&root)? else {
            return Ok(output(RepeatReceiving::NeedsCurrentRecipient));
        };
        let context = Context::new(
            selected.network_id,
            selected.config_hash,
            selected.profile_id,
            view.genesis_hash(),
            Purpose::Delivery,
            1,
            1,
        )
        .map_err(|_| WalletError::Network)?;
        let trusted = self.store.pndr_workflow_contact(&root)?;
        let own_destination = if trusted.is_none() && root == own_root {
            Some(self.nam_owner()?.bytes())
        } else {
            None
        };
        let receiving = repeat_receiving(&data, &context, now, trusted.as_ref(), own_destination)?;
        self.store.check_joint_selection(private_selection)?;
        Ok(output(receiving))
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
        self.pndr_check_contact_history_guarded(
            worker,
            root,
            expected_context,
            records,
            trusted_now,
            |_, commit| commit(),
        )
    }
    pub(crate) fn pndr_check_contact_history_guarded(
        &mut self,
        worker: &PinnedContactWorker,
        root: Id,
        expected_context: &Context,
        records: &[Vec<u8>],
        trusted_now: u64,
        publish: impl FnOnce(u64, &mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<CheckedReceivingPolicy> {
        let (data, policy) = self.pndr_prepare_contact_history(
            worker,
            root,
            expected_context,
            records,
            trusted_now,
            None,
        )?;
        // A signed observation may be enrolled before first-use consent. Once
        // a trust original exists, ordinary history maintenance cannot retarget
        // or upgrade a legacy root-only choice.
        if self.store.pndr_workflow_contact(&root)?.is_some() {
            self.pndr_require_exact_contact(&policy)?;
        }
        let mut committed = false;
        let mut commit = || {
            if committed {
                return Err(WalletError::RecoveryGuarded);
            }
            self.store.pndr_save_contact(&data)?;
            committed = true;
            Ok(())
        };
        publish(policy.valid_until(), &mut commit)?;
        if !committed {
            return Err(WalletError::RecoveryGuarded);
        }
        policy.contact_valid_at(trusted_now)?;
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
        policy.contact_valid_at(trusted_now)?;
        self.pndr_require_exact_contact(&policy)?;
        Ok(policy)
    }
    pub(crate) fn pndr_contact_generation(&mut self, root: Id) -> Result<u64> {
        let data = self
            .store
            .pndr_contact(&root)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if data.conflict.is_some() {
            return Err(WalletError::ContactConflicted);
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
        let floors = self.pndr_prepare_saved_creation(request, now)?;
        self.store.pndr_save_contacts(&floors)
    }
    /// Observe the same complete signed policies and current anti-rewind
    /// floors without selecting a new private head or advancing highwater.
    pub(crate) fn pndr_check_saved_creation(
        &mut self,
        request: &crate::wallet_store::pndr_send_store::SendRequestData,
        now: u64,
    ) -> Result<()> {
        self.pndr_prepare_saved_creation(request, now).map(|_| ())
    }
    fn pndr_prepare_saved_creation(
        &mut self,
        request: &crate::wallet_store::pndr_send_store::SendRequestData,
        now: u64,
    ) -> Result<Vec<ContactData>> {
        if now < request.checked_at {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut policies = Vec::new();
        let mut selected = std::collections::BTreeMap::<(Id, u8), CheckedReceivingPolicy>::new();
        for (raw, context) in request
            .legs
            .iter()
            .map(|l| (&l.recipient.policy, &l.recipient.context))
            .chain(std::iter::once((
                &request.sender_policy,
                &request.change_context,
            )))
        {
            let root: Id = raw
                .get(11..43)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let context = Context::decode(context).map_err(|_| WalletError::Artifact)?;
            let policy = if let Some(previous) = selected.get(&(root, context.role())) {
                if previous.signed_bundle() != raw.as_slice()
                    || previous.context().encode() != context.encode()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                previous.clone()
            } else {
                let policy =
                    CheckedReceivingPolicy::verify_inner(raw, root, &context, now, false, true)?;
                selected.insert((root, context.role()), policy.clone());
                policy
            };
            policies.push(policy);
        }
        for (leg, policy) in request.legs.iter().zip(&policies) {
            let retained = &leg.recipient;
            if retained.context.as_slice() != policy.context().encode().as_slice()
                || retained.key.as_slice() != policy.delivery_key().as_slice()
                || retained.recovery_key.as_slice() != policy.recovery_key().as_slice()
                || retained.until != policy.valid_until()
                || retained.directory != policy.directory_root()
                || retained.arrangement != policy.arrangement_root()
                || retained.receiving_policy != policy.policy_commitment()
                || retained.recovery_locator != policy.locator()
                || policy.context().role() != 1
            {
                return Err(WalletError::Artifact);
            }
        }
        let sender = policies.pop().ok_or(WalletError::Artifact)?;
        if request.change_context.as_slice() != sender.context().encode().as_slice()
            || request.sender_key.as_slice() != sender.delivery_key().as_slice()
            || request.sender_recovery_key.as_slice() != sender.recovery_key().as_slice()
            || request.sender_until != sender.valid_until()
            || request.sender_directory != sender.directory_root()
            || request.sender_arrangement != sender.arrangement_root()
            || request.sender_receiving_policy != sender.policy_commitment()
            || request.sender_recovery_locator != sender.locator()
            || sender.context().role() != 2
        {
            return Err(WalletError::Artifact);
        }
        self.pndr_prepare_current_set(&policies, &sender, now)
    }
    /// Prepare all distinct contact floors at one captured boundary time before
    /// the existing atomic update. A bad later policy cannot advance an earlier
    /// floor; repeated legs reuse the same root observation.
    pub(crate) fn pndr_validate_current_set(
        &mut self,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<()> {
        let floors = self.pndr_prepare_current_set(recipients, sender, now)?;
        self.store.pndr_save_contacts(&floors)
    }
    fn pndr_prepare_current_set(
        &mut self,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<Vec<ContactData>> {
        if recipients.len() > cec_nam::note::OUTPUTS {
            return Err(WalletError::Request);
        }
        let mut unique = std::collections::BTreeMap::<Id, &CheckedReceivingPolicy>::new();
        for policy in recipients.iter().chain(std::iter::once(sender)) {
            policy.valid_at(now)?;
            if let Some(previous) = unique.get(&policy.root) {
                // Same root must select the same authenticated bundle; the
                // Delivery role can differ for self-payment versus change.
                if previous.signed_bundle() != policy.signed_bundle() {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else {
                unique.insert(policy.root, policy);
            }
        }
        let floors = unique
            .values()
            .map(|p| self.pndr_prepare_current_creation(p, now))
            .collect::<Result<Vec<_>>>()?;
        Ok(floors)
    }
    /// Controlled enforcing-boundary injection against retained real contact
    /// rows. No signed policy or floor is mutated in durable state.
    #[cfg(test)]
    pub(crate) fn pndr_test_late_invalid_creation(
        &mut self,
        request: &crate::wallet_store::pndr_send_store::SendRequestData,
    ) -> Result<()> {
        let mut policies = Vec::new();
        for (raw, context) in request
            .legs
            .iter()
            .map(|l| (&l.recipient.policy, &l.recipient.context))
            .chain(std::iter::once((
                &request.sender_policy,
                &request.change_context,
            )))
        {
            let root: Id = raw
                .get(11..43)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let context = Context::decode(context).map_err(|_| WalletError::Artifact)?;
            policies.push(CheckedReceivingPolicy::verify_inner(
                raw,
                root,
                &context,
                request.checked_at,
                false,
                true,
            )?);
        }
        let mut roots = policies.iter().map(|p| p.root).collect::<Vec<_>>();
        roots.sort();
        roots.dedup();
        if roots.len() < 3 {
            return Err(WalletError::Request);
        }
        let before = roots
            .iter()
            .map(|root| self.store.pndr_contact(root)?.ok_or(WalletError::Artifact))
            .collect::<Result<Vec<_>>>()?;
        let now = before
            .iter()
            .map(|d| d.highwater)
            .max()
            .ok_or(WalletError::Artifact)?
            .checked_add(1)
            .ok_or(WalletError::Arithmetic)?;
        // Prove the first contact really has a prospective floor update.
        let first = policies
            .iter()
            .find(|p| p.root == roots[0])
            .ok_or(WalletError::Artifact)?;
        let prospective = self.pndr_prepare_current_creation(first, now)?;
        if prospective.highwater <= before[0].highwater {
            return Err(WalletError::Artifact);
        }
        // A late opaque-policy mismatch reaches floor preparation only after
        // earlier valid rows have prepared their prospective updates.
        let last = *roots.last().ok_or(WalletError::Artifact)?;
        for p in policies.iter_mut().filter(|p| p.root == last) {
            p.bundle[BUNDLE_BODY_LEN - 1] ^= 1;
        }
        let sender = policies.pop().ok_or(WalletError::Artifact)?;
        if !matches!(
            self.pndr_validate_current_set(&policies, &sender, now),
            Err(WalletError::RecoveryGuarded)
        ) {
            return Err(WalletError::Artifact);
        }
        let after = roots
            .iter()
            .map(|root| self.store.pndr_contact(root)?.ok_or(WalletError::Artifact))
            .collect::<Result<Vec<_>>>()?;
        if after != before {
            return Err(WalletError::Artifact);
        }
        // Exercise the atomic store boundary separately: a valid first floor
        // followed by a bad final rewind cannot commit the prepared prefix.
        let mut floors = before.clone();
        for floor in &mut floors {
            floor.highwater = now;
        }
        floors.last_mut().ok_or(WalletError::Artifact)?.highwater = before
            .last()
            .ok_or(WalletError::Artifact)?
            .highwater
            .saturating_sub(1);
        if self.store.pndr_save_contacts(&floors).is_ok() {
            return Err(WalletError::Artifact);
        }
        let after = roots
            .iter()
            .map(|root| self.store.pndr_contact(root)?.ok_or(WalletError::Artifact))
            .collect::<Result<Vec<_>>>()?;
        if after != before {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    fn pndr_prepare_current_creation(
        &mut self,
        policy: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<ContactData> {
        policy.valid_at(now)?;
        self.pndr_require_exact_contact(policy)?;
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
        if data.conflict.is_some() {
            return Err(WalletError::ContactConflicted);
        }
        if now < data.highwater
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
