//! Offline projection of one authenticated original account arrangement.
//!
//! Catalog lease ownership stays with the caller, followed by the retained
//! setup lease. This module never opens a wallet, recovery worker or provider.
use crate::{
    Result, WalletError,
    pndr_owner_runtime::ServiceSettings,
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment},
    pndr_send_contact::CheckedReceivingPolicy,
    pndr_send_protection::{self as protection, EnrolledContactReferences},
    wallet_accounts::{AccountBinding, AllocatedAccount},
    wallet_store::pndr_recovery::Original,
};
use age::x25519::Recipient;
use cec_crypto::pndr_nd1::{Context, Purpose};
use cec_disclosure::{account_view as portable, account_view_wire as wire};
use cec_wallet_catalog::Catalog;
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

/// Preview only after complete local identity, original association, native
/// signature and actual delivery-key validation. Its fields contain no seeds.
pub fn preview(
    account: &AllocatedAccount,
    catalog: &Catalog,
    binding: &AccountBinding,
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    history_trust: &Path,
    recipient: &Recipient,
    helpers: &portable::PinnedHelpers,
) -> Result<portable::Preview> {
    let content = project(
        account,
        catalog,
        binding,
        request,
        env,
        settings,
        history_trust,
        helpers,
    )?;
    portable::preview(&content, recipient).map_err(|_| WalletError::Artifact)
}

/// Reauthenticate and reproject the exact selected source before approving the
/// recipient/content pair. Only protected bytes are published; no plaintext file
/// or recipient key is created. Existing destinations always refuse.
pub fn export(
    account: &AllocatedAccount,
    catalog: &Catalog,
    binding: &AccountBinding,
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    history_trust: &Path,
    recipient: &Recipient,
    approval: &portable::Preview,
    helpers: &portable::PinnedHelpers,
    destination: &Path,
) -> Result<()> {
    // Keep the setup lease through content approval and protected publication.
    account.check_binding(catalog, binding, env)?;
    account.require_backend(catalog, binding)?;
    let identity = account.identity(binding, request, env)?;
    let _lease = setup::account_view_setup_lease(request, env, &identity)?;
    let content = project_locked(account, request, env, settings, history_trust, helpers)?;
    let protected = portable::protect(&content, recipient, approval, helpers)
        .map_err(|_| WalletError::Artifact)?;
    portable::publish_private(destination, &protected).map_err(|_| WalletError::Io)
}

fn project(
    account: &AllocatedAccount,
    catalog: &Catalog,
    binding: &AccountBinding,
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    history_trust: &Path,
    helpers: &portable::PinnedHelpers,
) -> Result<wire::Content> {
    account.check_binding(catalog, binding, env)?;
    account.require_backend(catalog, binding)?;
    let identity = account.identity(binding, request, env)?;
    let _lease = setup::account_view_setup_lease(request, env, &identity)?;
    let content = project_locked(account, request, env, settings, history_trust, helpers)?;
    // Validation is part of projection, while the setup lease is still held.
    helpers
        .validate_content(&content)
        .map_err(|_| WalletError::Artifact)?;
    Ok(content)
}

fn project_locked(
    account: &AllocatedAccount,
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    history_trust: &Path,
    helpers: &portable::PinnedHelpers,
) -> Result<wire::Content> {
    let mut read = |path: &Path, maximum| setup::read(path, maximum);
    project_records(
        account.owner()?,
        request,
        env,
        settings,
        history_trust,
        helpers,
        &mut ProjectionReader {
            read: &mut read,
            supplied: false,
        },
    )
}

type RecordReader<'a> = dyn FnMut(&Path, usize) -> Result<Zeroizing<Vec<u8>>> + 'a;
struct ProjectionReader<'a, 'record> {
    read: &'a mut RecordReader<'record>,
    supplied: bool,
}
impl ProjectionReader<'_, '_> {
    fn bytes(&mut self, path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = (self.read)(path, maximum)?;
        if bytes.len() > maximum {
            return Err(WalletError::Limit);
        }
        Ok(bytes)
    }
    fn pin(
        &mut self,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        maximum: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !self.supplied {
            return pin
                .private_bytes(maximum)
                .map_err(|_| WalletError::Artifact);
        }
        let bytes = self.bytes(&pin.path, maximum)?;
        if bytes.len() > maximum || hex::encode(Sha256::digest(bytes.as_slice())) != pin.sha256_hex
        {
            return Err(WalletError::Artifact);
        }
        Ok(bytes)
    }
}

/// Trusted selected-account adapter only. The caller holds the actual selected
/// vault/Catalog/setup custody and supplies exact authenticated logical records.
/// The returned projection contains original delivery material and READ scopes;
/// it cannot represent financial seeds, root authority or writable credentials.
pub(crate) fn protected_project(
    owner: crate::Id,
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    history_trust: &Path,
    helpers: &portable::PinnedHelpers,
    records: &mut RecordReader<'_>,
) -> Result<wire::Content> {
    let content = project_records(
        owner,
        request,
        env,
        settings,
        history_trust,
        helpers,
        &mut ProjectionReader {
            read: records,
            supplied: true,
        },
    )?;
    helpers
        .validate_content(&content)
        .map_err(|_| WalletError::Artifact)?;
    Ok(content)
}

/// Preserve the exact interoperable package, recipient and approved content.
/// Publication stays under the caller's selected setup lease.
pub(crate) fn protected_export(
    content: &wire::Content,
    recipient: &Recipient,
    approval: &portable::Preview,
    helpers: &portable::PinnedHelpers,
    destination: &Path,
) -> Result<()> {
    let package = portable::protect(content, recipient, approval, helpers)
        .map_err(|_| WalletError::Artifact)?;
    portable::publish_private(destination, &package).map_err(|_| WalletError::Io)
}

fn project_records(
    owner: crate::Id,
    request: &CreateWallet,
    env: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    history_trust: &Path,
    helpers: &portable::PinnedHelpers,
    reader: &mut ProjectionReader<'_, '_>,
) -> Result<wire::Content> {
    let root = &request.directory;
    if settings.original.path != root.join("original")
        || settings.sender_key_cipher.path != root.join("change-key.cipher")
        || settings.discovery_key_cipher.path != root.join("receive-key.cipher")
        || settings.enrollment.path != settings.endpoint_root.join("enrollment")
        || settings.receive_enrollment.path != settings.endpoint_root.join("own-receive-enrollment")
        || settings.discovery_original.path != settings.endpoint_root.join("own-receive-original")
        || settings.recipients.len() > cec_nam::note::OUTPUTS
    {
        return Err(WalletError::Request);
    }
    setup::private_directory(&settings.endpoint_root)?;
    let original_raw = reader.pin(&settings.original, 160)?;
    let original = Original(
        original_raw
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    let native = env.genesis.ledger().context();
    if original.0[..128]
        != [
            native.network,
            native.config,
            native.profile,
            env.genesis.ledger().genesis_hash(),
        ]
        .concat()
        || reader.bytes(&root.join("identity-ready"), 32)?.as_slice()
            != Sha256::digest(original.0).as_slice()
    {
        return Err(WalletError::Network);
    }
    let enrollment = reader.pin(&settings.enrollment, 16384)?;
    let own_enrollment = reader.pin(&settings.receive_enrollment, 16384)?;
    let (sender, outgoing_refs, change_refs) =
        protection::enrollment_context(&enrollment).map_err(|_| WalletError::Artifact)?;
    let (own_sender, receive_refs, own_change_refs) =
        protection::enrollment_context(&own_enrollment).map_err(|_| WalletError::Artifact)?;
    if sender != own_sender || sender.original != original.0 || change_refs != own_change_refs {
        return Err(WalletError::Network);
    }
    let expected_capacity = match settings.archive_codec {
        crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1 => {
            cec_core::pndr_publication::Capacity::S28LocalV1
        }
        crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1 => {
            cec_core::pndr_publication::Capacity::DposI5LocalV1
        }
    };
    if sender.capacity != expected_capacity {
        return Err(WalletError::Network);
    }
    // Recheck the retained original outward route, without projecting it.
    let mut found_outgoing = false;
    for (route, recipient) in &settings.recipients {
        let key = reader.pin(&recipient.key_cipher, 65536)?;
        let raw = reader.pin(&recipient.enrollment, 16384)?;
        let (pair, refs, sender_refs) =
            protection::enrollment_context(&raw).map_err(|_| WalletError::Artifact)?;
        if hex::encode(Sha256::digest(key.as_slice())) != *route
            || pair != sender
            || sender_refs != change_refs
        {
            return Err(WalletError::RecoveryGuarded);
        }
        found_outgoing |= refs == outgoing_refs;
    }
    if !found_outgoing {
        return Err(WalletError::RecoveryGuarded);
    }
    let protection_context = setup::protection_context(
        request,
        env,
        settings,
        history_trust,
        &original,
        &enrollment,
    )?;
    if reader
        .bytes(&root.join("protection-context"), 32)?
        .as_slice()
        != protection_context
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let secrets = reader.bytes(&root.join("setup-secrets"), 224)?;
    let seeds_and_roots = original_delivery_factors(&secrets)?;
    drop(secrets);
    let mut deliveries = Vec::with_capacity(2);
    for (index, (cipher_pin, refs, name)) in [
        (
            &settings.discovery_key_cipher,
            receive_refs,
            "receive-bundle",
        ),
        (&settings.sender_key_cipher, change_refs, "change-bundle"),
    ]
    .into_iter()
    .enumerate()
    {
        let role = index as u8 + 1;
        let context = Context::new(
            native.network,
            native.config,
            native.profile,
            env.genesis.ledger().genesis_hash(),
            Purpose::Delivery,
            role,
            1,
        )
        .map_err(|_| WalletError::Artifact)?;
        let cipher = reader.pin(cipher_pin, 65536)?;
        let bundle = reader.bytes(
            &root.join(name),
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )?;
        let (seed, contact_root) = &seeds_and_roots[index];
        validate_original_delivery(
            &bundle,
            *contact_root,
            &context,
            owner,
            &cipher,
            refs,
            settings.required_until,
        )?;
        deliveries.push(wire::Delivery {
            role,
            generation: 1,
            seed: Zeroizing::new(**seed),
            contact_root: *contact_root,
            bundle: bundle.to_vec(),
        });
    }
    let receive_rk = reader.pin(&settings.discovery_original, 8192)?;
    let change_rk = reader.bytes(&settings.endpoint_root.join("sender-original"), 8192)?;
    let endpoints =
        ["ra", "rb", "sa", "sb"].map(|name| settings.endpoint_root.join(name).join("m.sock"));
    let scopes = helpers
        .project_original_scopes(
            &original.0,
            &enrollment,
            &own_enrollment,
            &receive_rk,
            &change_rk,
            endpoints
                .each_ref()
                .map(|path| path.as_os_str().as_encoded_bytes()),
        )
        .map_err(|_| WalletError::Artifact)?;
    Ok(wire::Content {
        owner,
        context: wire::NativeContext {
            network: native.network,
            configuration: native.config,
            profile: native.profile,
            genesis: env.genesis.ledger().genesis_hash(),
        },
        deliveries,
        scopes,
    })
}

/// Actual observer cache creation using the independently retained selected key.
/// The existing observer validates the encrypted interoperable package before
/// publication; these checks bind it to the authenticated selected account.
pub(crate) fn observer_create(
    owner: crate::Id,
    context: wire::NativeContext,
    path: &Path,
    key: cec_disclosure::observation_cache::CacheKey,
    ciphertext: &[u8],
    recipient: &portable::Identity,
    expected: &portable::ImportExpectations,
    helpers: &portable::PinnedHelpers,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<cec_disclosure::account_observer::Observer> {
    if expected.owner != owner || expected.context != context {
        return Err(WalletError::Network);
    }
    cec_disclosure::account_observer::Observer::create(
        path, key, ciphertext, recipient, expected, helpers, genesis,
    )
    .map_err(|_| WalletError::Artifact)
}

/// Reopen authenticates actual selected ciphertext and reconstructs every
/// cached observation through the maintained native/history verifier. Opaque
/// cache bytes are never returned as trusted observation results.
pub(crate) fn observer_reopen(
    owner: crate::Id,
    context: wire::NativeContext,
    path: &Path,
    key: cec_disclosure::observation_cache::CacheKey,
    recipient: &portable::Identity,
    expected: &portable::ImportExpectations,
    helpers: &portable::PinnedHelpers,
    reader: &cec_disclosure::account_reader::PinnedReader,
    histories: &cec_disclosure::account_observer::Histories,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    deadline: std::time::Instant,
) -> Result<cec_disclosure::account_observer::Observer> {
    if expected.owner != owner || expected.context != context {
        return Err(WalletError::Network);
    }
    let cache = cec_disclosure::observation_cache::ObservationCache::reopen(
        path,
        key,
        cec_disclosure::account_observer::cache_identity(expected, genesis),
    )
    .map_err(|_| WalletError::Artifact)?;
    cec_disclosure::account_observer::Observer::reopen(
        cache, recipient, expected, helpers, reader, histories, genesis, deadline,
    )
    .map_err(|_| WalletError::Artifact)
}

fn original_delivery_factors(secrets: &[u8]) -> Result<[(Zeroizing<[u8; 32]>, [u8; 32]); 2]> {
    if secrets.len() != 224 {
        return Err(WalletError::Artifact);
    }
    Ok([
        (
            Zeroizing::new(
                secrets[32..64]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ),
            secrets[128..160]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ),
        (
            Zeroizing::new(
                secrets[64..96]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ),
            secrets[192..224]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ),
    ])
}

fn validate_original_delivery(
    bundle: &[u8],
    contact_root: cec_core::Id,
    context: &Context,
    owner: cec_core::Id,
    cipher: &[u8],
    refs: EnrolledContactReferences,
    required_until: u64,
) -> Result<()> {
    let policy = CheckedReceivingPolicy::verify_archival_original(bundle, contact_root, context)?;
    if context.generation() != 1
        || !matches!(context.role(), 1 | 2)
        || policy.destination() != owner
        || policy.recovery_generation() != 1
        || policy.delivery_key() == policy.recovery_key()
        || policy.directory_root() != refs.directory
        || policy.arrangement_root() != refs.arrangement
        || policy.policy_commitment() != refs.policy
        || policy.valid_until() != required_until
        || policy.locator() != <cec_core::Id>::from(Sha256::digest(cipher))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_crypto::pndr_contacts::ContactIssuer;

    #[test]
    fn original_projection_checks_independent_roots_roles_cipher_refs_and_partial_input() {
        let financial = [7; 32];
        let owner = crate::nam_owner_from_seed(&financial).expect("OWNER");
        let context = Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1)
            .expect("CONTEXT");
        let mut original = [0; 160];
        for (i, id) in [[1; 32], [2; 32], [3; 32], [4; 32]].iter().enumerate() {
            original[i * 32..(i + 1) * 32].copy_from_slice(id);
        }
        original[128..].fill(5);
        let issuer = ContactIssuer::generate().expect("ISSUER");
        let other_issuer = ContactIssuer::generate().expect("ISSUER");
        let root = issuer.public_key().contact_exchange_bytes();
        let refs = EnrolledContactReferences {
            directory: [8; 32],
            arrangement: [9; 32],
            policy: [10; 32],
        };
        let cipher = b"original protected delivery key";
        let bundle = setup::receiving_bundle(
            &Original(original),
            &financial,
            &issuer,
            1,
            &[11; 1216],
            &[12; 1216],
            Sha256::digest(cipher).into(),
            refs,
            100,
            200,
        )
        .expect("BUNDLE");
        // Historical decryption authority remains valid after the old send window.
        assert!(
            validate_original_delivery(&bundle, root, &context, owner, cipher, refs, 200).is_ok()
        );
        assert!(CheckedReceivingPolicy::verify(&bundle, root, &context, 200).is_err());
        assert!(
            validate_original_delivery(
                &bundle,
                other_issuer.public_key().contact_exchange_bytes(),
                &context,
                owner,
                cipher,
                refs,
                200
            )
            .is_err()
        );
        let change_refs = EnrolledContactReferences {
            directory: [18; 32],
            arrangement: [19; 32],
            policy: [20; 32],
        };
        let change_bundle = setup::receiving_bundle(
            &Original(original),
            &financial,
            &other_issuer,
            2,
            &[13; 1216],
            &[12; 1216],
            Sha256::digest(b"change cipher").into(),
            change_refs,
            100,
            200,
        )
        .expect("CHANGE");
        assert!(
            validate_original_delivery(&change_bundle, root, &context, owner, cipher, refs, 200)
                .is_err()
        );
        assert!(
            validate_original_delivery(
                &bundle,
                root,
                &context,
                owner,
                b"swapped cipher",
                refs,
                200
            )
            .is_err()
        );
        assert!(
            validate_original_delivery(&bundle, root, &context, owner, cipher, change_refs, 200)
                .is_err()
        );
        assert!(
            validate_original_delivery(&bundle, root, &context, [0; 32], cipher, refs, 200)
                .is_err()
        );
        assert!(
            validate_original_delivery(&bundle, root, &context, owner, cipher, refs, 201).is_err()
        );
        assert!(
            validate_original_delivery(
                &bundle[..bundle.len() - 1],
                root,
                &context,
                owner,
                cipher,
                refs,
                200
            )
            .is_err()
        );
        let wrong_context =
            Context::new([21; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1)
                .expect("CONTEXT");
        assert!(
            validate_original_delivery(&bundle, root, &wrong_context, owner, cipher, refs, 200)
                .is_err()
        );
    }

    #[test]
    fn only_original_delivery_factors_are_projected_from_complete_container() {
        let mut secrets = Zeroizing::new(vec![0; 224]);
        secrets[..32].fill(1);
        secrets[32..64].fill(2);
        secrets[64..96].fill(3);
        secrets[96..128].fill(4);
        secrets[128..160].fill(5);
        secrets[160..192].fill(6);
        secrets[192..224].fill(7);
        let factors = original_delivery_factors(&secrets).expect("FACTORS");
        assert!(factors[0].0.as_slice() == [2; 32] && factors[1].0.as_slice() == [3; 32]);
        assert!(factors[0].1 == [5; 32] && factors[1].1 == [7; 32]);
        for length in [0, 96, 223] {
            assert!(original_delivery_factors(&secrets[..length]).is_err());
        }
    }
}
