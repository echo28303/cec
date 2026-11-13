//! Independently retained nonsecret S06-format trust records for S07.
use super::*;
use cec_wallet_keys::{DerivationVersion, Purpose};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathRecord {
    version: u16,
    namespace: [u8; 32],
    index: u32,
    purpose: u16,
}
impl From<DerivationPath> for PathRecord {
    fn from(p: DerivationPath) -> Self {
        Self {
            version: p.version.as_u16(),
            namespace: p.network_namespace,
            index: p.account_index,
            purpose: p.purpose.as_u16(),
        }
    }
}
impl PathRecord {
    fn path(self) -> Result<DerivationPath> {
        require(self.purpose == 1)?;
        Ok(DerivationPath {
            version: DerivationVersion::try_from(self.version)
                .map_err(|_| WalletError::Artifact)?,
            network_namespace: self.namespace,
            account_index: self.index,
            purpose: Purpose::FinancialSeed,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IntendedRecord {
    schema: u16,
    catalog: Expectation,
    accounts: Vec<AccountRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current: Option<CurrentInventoryExpectation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    personal: Option<PersonalCaptureSummary>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRecord {
    allocation: Receipt,
    account: Account,
    owner: [u8; 32],
    network: [u8; 32],
    config: [u8; 32],
    profile: [u8; 32],
    genesis: [u8; 32],
    association: [u8; 32],
    original: String,
    receive_root: [u8; 32],
    change_root: [u8; 32],
    required_until: u64,
    transport: TransportMode,
    kit_digest: [u8; 32],
    card_digest: [u8; 32],
}
impl IntendedRecord {
    pub(crate) fn new(value: &IntendedCapture) -> Self {
        Self {
            schema: if value.personal.is_some() { 3 } else { 1 },
            personal: value.personal.clone(),
            current: value.current.clone(),
            catalog: value.catalog.clone(),
            accounts: value
                .accounts
                .iter()
                .map(|a| AccountRecord {
                    allocation: a.allocation.clone(),
                    account: a.account.clone(),
                    owner: a.expected.owner,
                    network: a.expected.network,
                    config: a.expected.config,
                    profile: a.expected.profile,
                    genesis: a.expected.genesis,
                    association: a.expected.association,
                    original: hex::encode(a.trust.original),
                    receive_root: a.trust.receive_root,
                    change_root: a.trust.change_root,
                    required_until: a.trust.required_until,
                    transport: a.trust.transport,
                    kit_digest: a.kit_digest,
                    card_digest: a.card_digest,
                })
                .collect(),
        }
    }
    pub(crate) fn intended(self) -> Result<IntendedCapture> {
        require(
            ((self.schema == 1
                && self.current.is_none()
                && self.personal.is_none()
                && !self.accounts.is_empty())
                || (self.schema == 3
                    && valid_current_expectation(self.current.as_ref())
                    && valid_personal(self.personal.as_ref(), self.catalog.scope)
                    && (!self.accounts.is_empty()
                        || self.current.as_ref().is_some_and(|c| !c.imports.is_empty()))))
                && self.accounts.len() <= MAX_ACCOUNTS,
        )?;
        Ok(IntendedCapture {
            current: self.current,
            personal: self.personal,
            catalog: self.catalog,
            accounts: self
                .accounts
                .into_iter()
                .map(|a| {
                    Ok(AccountExpectation {
                        allocation: a.allocation,
                        account: a.account,
                        expected: ExpectedKitAccount {
                            owner: a.owner,
                            network: a.network,
                            config: a.config,
                            profile: a.profile,
                            genesis: a.genesis,
                            association: a.association,
                        },
                        trust: KitTrust {
                            original: hex_array(&a.original)?,
                            receive_root: a.receive_root,
                            change_root: a.change_root,
                            required_until: a.required_until,
                            transport: a.transport,
                        },
                        kit_digest: a.kit_digest,
                        card_digest: a.card_digest,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalRecord {
    schema: u16,
    content_digest: [u8; 32],
    recipient_commitment: [u8; 32],
    catalog: Expectation,
    accounts: Vec<SummaryRecord>,
    known_uncovered: Vec<PathRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current: Option<CurrentInventorySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    personal: Option<PersonalCaptureSummary>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SummaryRecord {
    path: PathRecord,
    owner: [u8; 32],
    association: [u8; 32],
    kit_digest: [u8; 32],
    card_digest: [u8; 32],
    native_context: [[u8; 32]; 4],
    original: String,
    receive_root: [u8; 32],
    change_root: [u8; 32],
    required_until: u64,
    transport: TransportMode,
    original_roles: Vec<u8>,
    included_material: Vec<Dependency>,
    excluded_audit_dependencies: Vec<Dependency>,
}
impl ApprovalRecord {
    pub(crate) fn new(p: &RecoveryPreview) -> Self {
        Self {
            schema: if p.personal.is_some() { 3 } else { 1 },
            personal: p.personal.clone(),
            current: p.current.clone(),
            content_digest: p.content_digest,
            recipient_commitment: p.recipient_commitment,
            catalog: p.catalog.clone(),
            accounts: p
                .accounts
                .iter()
                .map(|a| SummaryRecord {
                    path: a.path.into(),
                    owner: a.owner,
                    association: a.association,
                    kit_digest: a.kit_digest,
                    card_digest: a.card_digest,
                    native_context: a.native_context,
                    original: hex::encode(a.trust.original),
                    receive_root: a.trust.receive_root,
                    change_root: a.trust.change_root,
                    required_until: a.trust.required_until,
                    transport: a.trust.transport,
                    original_roles: a.original_roles.clone(),
                    included_material: a.included_material.clone(),
                    excluded_audit_dependencies: a.excluded_audit_dependencies.clone(),
                })
                .collect(),
            known_uncovered: p.known_uncovered.iter().map(|p| (*p).into()).collect(),
        }
    }
    pub(crate) fn approval(self) -> Result<RecoveryPreview> {
        require(
            ((self.schema == 1
                && self.current.is_none()
                && self.personal.is_none()
                && !self.accounts.is_empty())
                || (self.schema == 3
                    && valid_personal(self.personal.as_ref(), self.catalog.scope)
                    && (!self.accounts.is_empty()
                        || self.current.as_ref().is_some_and(|c| !c.imports.is_empty()))
                    && self.current.as_ref().is_some_and(|c| {
                        c.known_uncovered_imports.len() <= 4096
                            && valid_current_expectation(Some(&CurrentInventoryExpectation {
                                root_binding: c.root_binding,
                                imports: c.imports.clone(),
                            }))
                    })))
                && self.accounts.len() <= MAX_ACCOUNTS,
        )?;
        Ok(RecoveryPreview {
            current: self.current,
            personal: self.personal,
            content_digest: self.content_digest,
            recipient_commitment: self.recipient_commitment,
            catalog: self.catalog,
            accounts: self
                .accounts
                .into_iter()
                .map(|a| {
                    Ok(FactorSummary {
                        path: a.path.path()?,
                        owner: a.owner,
                        association: a.association,
                        kit_digest: a.kit_digest,
                        card_digest: a.card_digest,
                        native_context: a.native_context,
                        trust: KitTrust {
                            original: hex_array(&a.original)?,
                            receive_root: a.receive_root,
                            change_root: a.change_root,
                            required_until: a.required_until,
                            transport: a.transport,
                        },
                        original_roles: a.original_roles,
                        included_material: a.included_material,
                        excluded_audit_dependencies: a.excluded_audit_dependencies,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            known_uncovered: self
                .known_uncovered
                .into_iter()
                .map(PathRecord::path)
                .collect::<Result<Vec<_>>>()?,
        })
    }
}
fn hex_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    require(s.len() == N * 2)?;
    hex::decode(s)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)
}

fn valid_current_expectation(current: Option<&CurrentInventoryExpectation>) -> bool {
    current.is_some_and(|c| {
        c.root_binding != [0; 32]
            && c.imports.len() <= MAX_IMPORTED_FACTORS
            && c.imports.windows(2).all(|w| {
                w[0].receipt.command.metadata.identity.digest()
                    < w[1].receipt.command.metadata.identity.digest()
            })
    })
}

fn valid_personal(
    personal: Option<&PersonalCaptureSummary>,
    scope: cec_wallet_catalog::Scope,
) -> bool {
    personal.is_some_and(|p| {
        p.scope == scope
            && p.snapshot.version == crate::personal_records::PERSONAL_SNAPSHOT_VERSION
            && p.snapshot.digest != [0; 32]
    })
}
