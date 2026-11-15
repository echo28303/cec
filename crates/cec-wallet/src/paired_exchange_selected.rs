//! Native selected-account exchange over the existing spending and viewing packages.
use super::*;
use crate::{
    protected_setup::ImportedAccountApproval,
    selected_spending::{
        self as spending, SelectedSpendingExpected, SpendingFactorInventory,
        SpendingTransferApproval, SpendingTransferBinding,
    },
    wallet_recovery_package::OfflineChecker,
};
use age::x25519::Recipient;
use cec_disclosure::account_view::{
    DeliveryPreview, ImportExpectations, NativeContext, PinnedHelpers, Preview, ScopePreview,
};
use cec_wallet_catalog::{ImportedIdentity, ImportedOrigin};

const SPENDING_TAG: &[u8; 8] = b"CECEXSP1";
const VIEWING_TAG: &[u8; 8] = b"CECEXVW1";
const BINDING_BYTES: usize = 4 * 32 + 8;
const IDENTITY_BYTES: usize = 5 * 32;
const DELIVERY_BYTES: usize = 1 + 8 + 2 * 32;
const SCOPE_BYTES: usize = 2 + 13 * 32 + 3 * 8 + 2 * 4 + 4;
// S06 spending fixes one original, one floor, and its five-field binding.
pub(crate) const SPENDING_EXPECTATION_BYTES: usize = 8 + BINDING_BYTES + IDENTITY_BYTES + 32 + 8;
// S04/S06 view content supports exactly two delivery roles and four signed scopes.
pub(crate) const VIEWING_EXPECTATION_BYTES: usize =
    8 + BINDING_BYTES + IDENTITY_BYTES + 2 * 32 + 2 * DELIVERY_BYTES + 4 * SCOPE_BYTES;

#[derive(PartialEq, Eq)]
pub(crate) enum SelectedExchangeExpectation {
    Spending(SpendingTransferApproval),
    Viewing {
        binding: SpendingTransferBinding,
        preview: Preview,
    },
}

/// Exact offered scope from native custody or the independently scanned source.
/// An incoming offer still needs the existing inner validation and import.
pub enum SelectedExchangePreview {
    Spending {
        identity: ImportedIdentity,
        authority_digest: Id,
        minimum_required_until: u64,
        inventory: SpendingFactorInventory,
    },
    Viewing(Preview),
}

impl SelectedExchangeExpectation {
    fn binding(&self) -> &SpendingTransferBinding {
        match self {
            Self::Spending(transfer) => &transfer.binding,
            Self::Viewing { binding, .. } => binding,
        }
    }
    pub(crate) fn source(&self) -> (Id, u64) {
        let binding = self.binding();
        (binding.source, binding.source_generation)
    }
    pub(crate) fn check_request(
        &self,
        request_id: Id,
        destination: Id,
        recipient: &Recipient,
    ) -> Result<()> {
        let binding = self.binding();
        if binding.request_id != request_id
            || binding.destination != destination
            || binding.recipient != spending::recipient_digest(recipient)
            || [binding.request_id, binding.destination, binding.source].contains(&[0; 32])
            || matches!(self, Self::Viewing { preview, .. } if !preview.matches_recipient(recipient))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn import_approval(&self) -> ImportedAccountApproval {
        let binding = self.binding();
        let (identity, origin, authority_digest) = match self {
            Self::Spending(transfer) => (
                transfer.expected.identity,
                ImportedOrigin::Spending,
                transfer.expected.authority_digest,
            ),
            Self::Viewing { preview, .. } => (
                view_identity(preview),
                ImportedOrigin::Viewing,
                preview.content_digest,
            ),
        };
        ImportedAccountApproval {
            request_id: binding.request_id,
            destination: binding.destination,
            recipient: binding.recipient,
            identity,
            origin,
            authority_digest,
        }
    }
    pub(crate) fn preview(&self) -> SelectedExchangePreview {
        match self {
            Self::Spending(transfer) => SelectedExchangePreview::Spending {
                identity: transfer.expected.identity,
                authority_digest: transfer.expected.authority_digest,
                minimum_required_until: transfer.expected.minimum_required_until,
                inventory: SpendingFactorInventory::SUPPORTED_ORIGINAL,
            },
            Self::Viewing { preview, .. } => SelectedExchangePreview::Viewing(preview.clone()),
        }
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(match self {
            Self::Spending(_) => SPENDING_EXPECTATION_BYTES,
            Self::Viewing { .. } => VIEWING_EXPECTATION_BYTES,
        });
        out.extend(match self {
            Self::Spending(_) => SPENDING_TAG,
            Self::Viewing { .. } => VIEWING_TAG,
        });
        let binding = self.binding();
        out.extend(binding.request_id);
        out.extend(binding.source);
        out.extend(binding.source_generation.to_be_bytes());
        out.extend(binding.recipient);
        out.extend(binding.destination);
        let approval = self.import_approval();
        let identity = approval.identity;
        for value in [
            identity.owner,
            identity.network,
            identity.configuration,
            identity.profile,
            identity.genesis,
            approval.authority_digest,
        ] {
            if value == [0; 32] {
                return Err(WalletError::RecoveryGuarded);
            }
            out.extend(value);
        }
        match self {
            Self::Spending(transfer) => {
                out.extend(transfer.expected.minimum_required_until.to_be_bytes())
            }
            Self::Viewing { preview, .. } => {
                if preview.deliveries.len() != 2 || preview.scopes.len() != 4 {
                    return Err(WalletError::RecoveryGuarded);
                }
                out.extend(preview.recipient_commitment);
                for (index, d) in preview.deliveries.iter().enumerate() {
                    if d.role != (index + 1) as u8 || d.generation != 1 {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    out.push(d.role);
                    out.extend(d.generation.to_be_bytes());
                    out.extend(d.contact_root);
                    out.extend(d.bundle_digest);
                }
                for (index, s) in preview.scopes.iter().enumerate() {
                    if (s.role, s.domain) != ((index / 2 + 1) as u8, (index % 2) as u8)
                        || s.network != identity.network
                        || s.generation == 0
                        || s.max_events == 0
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    out.extend([s.role, s.domain]);
                    for id in [
                        s.network,
                        s.service,
                        s.public_key,
                        s.failure_domain,
                        s.namespace,
                        s.account,
                        s.policy,
                        s.catalog,
                        s.configuration,
                        s.discover_digest,
                        s.read_digest,
                        s.object_grant,
                        s.discover_grant,
                    ] {
                        out.extend(id);
                    }
                    out.extend(s.max_events.to_be_bytes());
                    out.extend(s.generation.to_be_bytes());
                    out.extend(s.max_bytes.to_be_bytes());
                    out.extend(s.max_object.to_be_bytes());
                    out.extend(s.max_objects.to_be_bytes());
                    out.extend([
                        s.object_right,
                        s.capacity_version,
                        s.discover_right,
                        s.max_page,
                    ]);
                }
            }
        }
        Ok(out)
    }
    pub(crate) fn decode_spending(raw: &[u8]) -> Result<Self> {
        let (mut bytes, binding, identity, authority_digest) =
            decode_header(raw, SPENDING_TAG, SPENDING_EXPECTATION_BYTES)?;
        Ok(Self::Spending(SpendingTransferApproval {
            expected: SelectedSpendingExpected {
                identity,
                authority_digest,
                minimum_required_until: u64::from_be_bytes(bytes.take()?),
            },
            binding,
        }))
    }
    pub(crate) fn decode_viewing(raw: &[u8]) -> Result<Self> {
        let (mut bytes, binding, identity, content_digest) =
            decode_header(raw, VIEWING_TAG, VIEWING_EXPECTATION_BYTES)?;
        let recipient_commitment = bytes.take()?;
        let mut deliveries = Vec::with_capacity(2);
        for _ in 0..2 {
            deliveries.push(DeliveryPreview {
                role: bytes.take::<1>()?[0],
                generation: u64::from_be_bytes(bytes.take()?),
                contact_root: bytes.take()?,
                bundle_digest: bytes.take()?,
            });
        }
        let mut scopes = Vec::with_capacity(4);
        for _ in 0..4 {
            let [role, domain] = bytes.take()?;
            let network = bytes.take()?;
            let service = bytes.take()?;
            let public_key = bytes.take()?;
            let failure_domain = bytes.take()?;
            let namespace = bytes.take()?;
            let account = bytes.take()?;
            let policy = bytes.take()?;
            let catalog = bytes.take()?;
            let configuration = bytes.take()?;
            let discover_digest = bytes.take()?;
            let read_digest = bytes.take()?;
            let object_grant = bytes.take()?;
            let discover_grant = bytes.take()?;
            let max_events = u64::from_be_bytes(bytes.take()?);
            let generation = u64::from_be_bytes(bytes.take()?);
            let max_bytes = u64::from_be_bytes(bytes.take()?);
            let max_object = u32::from_be_bytes(bytes.take()?);
            let max_objects = u32::from_be_bytes(bytes.take()?);
            let [object_right, capacity_version, discover_right, max_page] = bytes.take()?;
            scopes.push(ScopePreview {
                role,
                domain,
                network,
                service,
                public_key,
                failure_domain,
                namespace,
                account,
                policy,
                catalog,
                configuration,
                max_events,
                generation,
                discover_digest,
                read_digest,
                object_grant,
                object_right,
                capacity_version,
                max_object,
                max_bytes,
                max_objects,
                discover_grant,
                discover_right,
                max_page,
            });
        }
        let result = Self::Viewing {
            binding,
            preview: Preview {
                owner: identity.owner,
                context: identity_context(identity),
                content_digest,
                recipient_commitment,
                deliveries,
                scopes,
            },
        };
        if result.encode()?.as_slice() != raw {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(result)
    }
}

pub(crate) fn view_expectations(preview: &Preview) -> ImportExpectations {
    ImportExpectations {
        owner: preview.owner,
        context: preview.context,
        content_digest: preview.content_digest,
    }
}

fn view_identity(preview: &Preview) -> ImportedIdentity {
    ImportedIdentity {
        owner: preview.owner,
        network: preview.context.network,
        configuration: preview.context.configuration,
        profile: preview.context.profile,
        genesis: preview.context.genesis,
    }
}
fn identity_context(identity: ImportedIdentity) -> NativeContext {
    NativeContext {
        network: identity.network,
        configuration: identity.configuration,
        profile: identity.profile,
        genesis: identity.genesis,
    }
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(WalletError::Artifact)?;
        self.0 = tail;
        Ok(*head)
    }
}
fn decode_header<'a>(
    raw: &'a [u8],
    tag: &[u8; 8],
    length: usize,
) -> Result<(Reader<'a>, SpendingTransferBinding, ImportedIdentity, Id)> {
    if raw.len() != length || !raw.starts_with(tag) {
        return Err(WalletError::Artifact);
    }
    let mut bytes = Reader(&raw[tag.len()..]);
    let binding = SpendingTransferBinding {
        request_id: bytes.take()?,
        source: bytes.take()?,
        source_generation: u64::from_be_bytes(bytes.take()?),
        recipient: bytes.take()?,
        destination: bytes.take()?,
    };
    let identity = ImportedIdentity {
        owner: bytes.take()?,
        network: bytes.take()?,
        configuration: bytes.take()?,
        profile: bytes.take()?,
        genesis: bytes.take()?,
    };
    let digest = bytes.take()?;
    if [
        binding.request_id,
        binding.source,
        binding.recipient,
        binding.destination,
        identity.owner,
        identity.network,
        identity.configuration,
        identity.profile,
        identity.genesis,
        digest,
    ]
    .contains(&[0; 32])
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok((bytes, binding, identity, digest))
}

fn exchange_binding(
    request_id: Id,
    source: Id,
    source_generation: u64,
    destination: Id,
    recipient: &Recipient,
) -> SpendingTransferBinding {
    SpendingTransferBinding {
        request_id,
        source,
        source_generation,
        recipient: spending::recipient_digest(recipient),
        destination,
    }
}

impl NativeWallet {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn capture_exchange_spending(
        &self,
        session: &Session,
        custody: &ProtectedSetup,
        request: &setup::CreateWallet,
        request_id: Id,
        destination: Id,
        recipient: &Recipient,
        minimum_required_until: u64,
        checker: &OfflineChecker,
    ) -> Result<SelectedExchangeExpectation> {
        self.authority.check_session(session).map_err(refused)?;
        if custody.generation() != self.configuration_generation {
            return Err(WalletError::JournalRollback);
        }
        let capture = custody.capture_selected_spending(request, checker)?;
        let transfer = SpendingTransferApproval {
            expected: capture.authority().expectation(minimum_required_until),
            binding: exchange_binding(
                request_id,
                capture.source_binding(),
                custody.generation(),
                destination,
                recipient,
            ),
        };
        spending::check_transfer(capture.authority(), recipient, &transfer)?;
        capture.recheck()?;
        Ok(SelectedExchangeExpectation::Spending(transfer))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_exchange_spending<T>(
        &self,
        session: &Session,
        custody: &ProtectedSetup,
        request: &setup::CreateWallet,
        recipient: &Recipient,
        approved: &SelectedExchangeExpectation,
        checker: &OfflineChecker,
        admit: impl FnOnce() -> Result<()>,
        retain: impl FnOnce(Vec<u8>) -> Result<T>,
    ) -> Result<T> {
        self.with_exchange_spending(
            session,
            custody,
            request,
            recipient,
            approved,
            checker,
            |authority, transfer| {
                admit()?;
                retain(spending::seal(authority, recipient, transfer)?)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn reconcile_exchange_spending<T>(
        &self,
        session: &Session,
        custody: &ProtectedSetup,
        request: &setup::CreateWallet,
        recipient: &Recipient,
        approved: &SelectedExchangeExpectation,
        checker: &OfflineChecker,
        publish: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.with_exchange_spending(
            session,
            custody,
            request,
            recipient,
            approved,
            checker,
            |_, _| publish(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_exchange_spending<T>(
        &self,
        session: &Session,
        custody: &ProtectedSetup,
        request: &setup::CreateWallet,
        recipient: &Recipient,
        approved: &SelectedExchangeExpectation,
        checker: &OfflineChecker,
        work: impl FnOnce(&spending::SelectedSpending, &SpendingTransferApproval) -> Result<T>,
    ) -> Result<T> {
        self.authority.check_session(session).map_err(refused)?;
        let SelectedExchangeExpectation::Spending(transfer) = approved else {
            return Err(WalletError::RecoveryGuarded);
        };
        if custody.generation() != self.configuration_generation
            || custody.generation() != transfer.binding.source_generation
        {
            return Err(WalletError::JournalRollback);
        }
        let capture = custody.capture_selected_spending(request, checker)?;
        if capture.source_binding() != transfer.binding.source
            || capture
                .authority()
                .expectation(transfer.expected.minimum_required_until)
                != transfer.expected
        {
            return Err(WalletError::RecoveryGuarded);
        }
        spending::check_transfer(capture.authority(), recipient, transfer)?;
        capture.recheck()?;
        let result = work(capture.authority(), transfer)?;
        capture.recheck()?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn capture_exchange_viewing(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history: &Path,
        request_id: Id,
        destination: Id,
        recipient: &Recipient,
        helpers: &PinnedHelpers,
    ) -> Result<SelectedExchangeExpectation> {
        let selected = self.selected(session)?;
        let generation = self.configuration_generation;
        let source =
            views::source_binding(request, env, history, generation, selected.public_owner()?)?;
        let preview =
            selected.account_view_preview(request, env, settings, history, recipient, helpers)?;
        self.authority.check_session(session).map_err(refused)?;
        Ok(SelectedExchangeExpectation::Viewing {
            binding: exchange_binding(request_id, source, generation, destination, recipient),
            preview,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_exchange_viewing<T>(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history: &Path,
        recipient: &Recipient,
        approved: &SelectedExchangeExpectation,
        helpers: &PinnedHelpers,
        admit: impl FnOnce() -> Result<()>,
        retain: impl FnOnce(Vec<u8>) -> Result<T>,
    ) -> Result<T> {
        self.with_exchange_viewing(
            session,
            request,
            env,
            settings,
            history,
            recipient,
            approved,
            helpers,
            |content, preview| {
                admit()?;
                let package =
                    cec_disclosure::account_view::protect(content, recipient, preview, helpers)
                        .map_err(|_| WalletError::Artifact)?;
                retain(package.ciphertext().to_vec())
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn reconcile_exchange_viewing<T>(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history: &Path,
        recipient: &Recipient,
        approved: &SelectedExchangeExpectation,
        helpers: &PinnedHelpers,
        publish: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.with_exchange_viewing(
            session,
            request,
            env,
            settings,
            history,
            recipient,
            approved,
            helpers,
            |_, _| publish(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_exchange_viewing<T>(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history: &Path,
        recipient: &Recipient,
        approved: &SelectedExchangeExpectation,
        helpers: &PinnedHelpers,
        work: impl FnOnce(&cec_disclosure::account_view::Content, &Preview) -> Result<T>,
    ) -> Result<T> {
        let SelectedExchangeExpectation::Viewing { binding, preview } = approved else {
            return Err(WalletError::RecoveryGuarded);
        };
        let selected = self.selected(session)?;
        let generation = self.configuration_generation;
        if generation != binding.source_generation
            || views::source_binding(request, env, history, generation, selected.public_owner()?)?
                != binding.source
            || spending::recipient_digest(recipient) != binding.recipient
        {
            return Err(WalletError::RecoveryGuarded);
        }
        selected.with_exchange_view(
            request,
            env,
            settings,
            history,
            recipient,
            preview,
            helpers,
            |content| work(content, preview),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original_identity() -> ImportedIdentity {
        ImportedIdentity {
            owner: [1; 32],
            network: [2; 32],
            configuration: [3; 32],
            profile: [4; 32],
            genesis: [5; 32],
        }
    }

    #[test]
    fn selected_expectations_commit_exact_scope_and_request() {
        let recipient = age::x25519::Identity::generate().to_public();
        let request_id = [6; 32];
        let token = [7; 32];
        let binding = exchange_binding(request_id, [8; 32], 12, token, &recipient);
        let identity = original_identity();
        let spending = SelectedExchangeExpectation::Spending(SpendingTransferApproval {
            binding: binding.clone(),
            expected: SelectedSpendingExpected {
                identity,
                authority_digest: [9; 32],
                minimum_required_until: 42,
            },
        });
        let raw = spending.encode().unwrap();
        assert_eq!(raw.len(), SPENDING_EXPECTATION_BYTES);
        let decoded = SelectedExchangeExpectation::decode_spending(&raw).unwrap();
        assert!(decoded == spending);
        assert!(decoded.check_request(request_id, token, &recipient).is_ok());
        assert!(decoded.check_request([0; 32], token, &recipient).is_err());
        assert!(
            decoded
                .check_request(request_id, [0; 32], &recipient)
                .is_err()
        );
        assert!(
            decoded
                .check_request(
                    request_id,
                    token,
                    &age::x25519::Identity::generate().to_public()
                )
                .is_err()
        );
        assert!(SelectedExchangeExpectation::decode_viewing(&raw).is_err());
        assert!(SelectedExchangeExpectation::decode_spending(&raw[1..]).is_err());

        let preview = Preview {
            owner: identity.owner,
            context: identity_context(identity),
            content_digest: [10; 32],
            recipient_commitment: [11; 32],
            deliveries: (1..=2)
                .map(|role| DeliveryPreview {
                    role,
                    generation: 1,
                    contact_root: [12; 32],
                    bundle_digest: [13; 32],
                })
                .collect(),
            scopes: (0..4)
                .map(|index| ScopePreview {
                    role: index / 2 + 1,
                    domain: index % 2,
                    network: identity.network,
                    service: [14; 32],
                    public_key: [15; 32],
                    failure_domain: [16; 32],
                    namespace: [17; 32],
                    account: [18; 32],
                    policy: [19; 32],
                    catalog: [20; 32],
                    configuration: [21; 32],
                    max_events: 17,
                    generation: 18,
                    discover_digest: [22; 32],
                    read_digest: [23; 32],
                    object_grant: [24; 32],
                    object_right: 19,
                    capacity_version: 20,
                    max_object: 21,
                    max_bytes: 22,
                    max_objects: 23,
                    discover_grant: [25; 32],
                    discover_right: 24,
                    max_page: 25,
                })
                .collect(),
        };
        let viewing = SelectedExchangeExpectation::Viewing { binding, preview };
        let mut raw = viewing.encode().unwrap();
        assert_eq!(raw.len(), VIEWING_EXPECTATION_BYTES);
        let decoded = SelectedExchangeExpectation::decode_viewing(&raw).unwrap();
        assert!(decoded == viewing);
        assert!(
            decoded
                .check_request(request_id, token, &recipient)
                .is_err()
        );
        assert!(SelectedExchangeExpectation::decode_spending(&raw).is_err());
        let first_role = VIEWING_EXPECTATION_BYTES - 4 * SCOPE_BYTES;
        raw[first_role] = 2;
        assert!(SelectedExchangeExpectation::decode_viewing(&raw).is_err());
        raw[first_role] = 1;
        raw.push(0);
        assert!(SelectedExchangeExpectation::decode_viewing(&raw).is_err());
    }
}
