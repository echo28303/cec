//! Typed administration for the explicitly enrolled S12 local operator.
//! Consensus and wallet spending custody cannot authorize this control.
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::Instant,
};

use cec_nam::{
    dpos::admin::{ControlAction, ControlRequest},
    note::FieldBytes,
    operation::{AdmissionPolicy, Body, Candidate, Kind},
};
use cec_node::operator::MetadataNodeCut;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::test_service::refused;
use crate::{
    Id, Result, WalletError,
    interactive_authority::{ActionPreview, LocalAction, Session, WireAuthorization},
    native_chain_trust::NativeChainTrust,
    native_network::{AccountRoute, NativeNetwork},
    native_session::NativeWallet,
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    secret_store::{open_private, private_dir, read_private, write_new_atomic},
    wallet_accounts::AccountContext,
};

pub use super::operator_registry::{
    OperatorMetadataReceipt, OperatorRegistry, OperatorRegistryCut,
};

const MAX_RECORD: usize = 16 * 1024;

/// An independently selected original administrator. The host never renders
/// the key, its path, or a generic signing operation.
pub struct Administrator {
    key: SigningKey,
    location: PathBuf,
}

impl Administrator {
    /// Open the original owner-only, raw 32-byte Ed25519 seed held separately
    /// from the selected wallet. The registered origin is authenticated later.
    pub fn read(path: &Path) -> Result<Self> {
        let path = path.canonicalize().map_err(|_| WalletError::Io)?;
        private_dir(path.parent().ok_or(WalletError::Permissions)?)?;
        let mut file = open_private(&path)?;
        let stat = file.metadata().map_err(|_| WalletError::Io)?;
        if stat.len() != 32 || stat.nlink() != 1 {
            return Err(WalletError::Permissions);
        }
        let mut seed = Zeroizing::new([0; 32]);
        file.read_exact(seed.as_mut())
            .map_err(|_| WalletError::Io)?;
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
            location: path,
        })
    }

    pub fn public_key(&self) -> Id {
        self.key.verifying_key().to_bytes()
    }

    fn check_separate(&self, wallet: &Path) -> Result<()> {
        let wallet = wallet.canonicalize().map_err(|_| WalletError::Io)?;
        if self.location.starts_with(wallet) {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
}

pub enum Intent {
    Register,
    Edit { pool: Id, edit: Edit },
}

pub enum Edit {
    Metadata { metadata: String },
    Pause,
    Return,
    HigherMinimum { minimum: u64 },
    Commission { current: u32, maximum: u32 },
    FinancialEnroll,
    Rotate,
    Retire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnavailableReason {
    EnrollmentRequiresIndependentPossessionAndFunding,
    EditOutsideSelectedMetadataScope,
    FeeOrProfileUnsupported,
}

pub enum IntentReview {
    Metadata(Box<MetadataReview>),
    Unavailable(UnavailableReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalId {
    pub pool: Id,
    pub sequence: u64,
    pub request: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetadataEffect {
    PoolMetadataOnAuthenticatedInclusion,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataFacts {
    pub original: OriginalId,
    pub cut: OperatorRegistryCut,
    pub account: Id,
    pub administrator: Id,
    pub previous_metadata: String,
    pub metadata: String,
    /// Fee denominated in native CEC atoms. This scoped control has no inputs.
    pub fee_atoms: u64,
    pub effect: MetadataEffect,
}

pub struct MetadataReview {
    facts: MetadataFacts,
    candidate: Candidate,
    route: Id,
    chain_epoch: u64,
    selection: Id,
    approval: ActionPreview,
}

impl MetadataReview {
    pub fn facts(&self) -> &MetadataFacts {
        &self.facts
    }

    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataStatus {
    Prepared,
    Submitted,
    Unknown,
    /// The receipt authenticates inclusion and same-block effect.
    Effective,
}

#[derive(Debug, Serialize)]
pub struct MetadataOriginal {
    pub facts: MetadataFacts,
    pub transaction: Option<Id>,
    pub candidate_sha256: Option<Id>,
    pub status: MetadataStatus,
    pub receipt: Option<OperatorMetadataReceipt>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    facts: MetadataFacts,
    unsigned_body: Vec<u8>,
    binding: Id,
}

struct OriginalRecords<'a> {
    key: &'a SelectedRecordKey,
    prefix: String,
}

impl<'a> OriginalRecords<'a> {
    fn new(key: &'a SelectedRecordKey, context: AccountContext, id: OriginalId) -> Self {
        // Reserve the exact pool and sequence before signing. A new request ID
        // or edited payload cannot create a second reservation at this sequence.
        let reservation = cec_nam::digest(
            b"CEC/S12/operator-metadata-reservation/v1",
            &[
                &context.network,
                &context.genesis,
                &context.configuration,
                &context.profile,
                &id.pool,
                &id.sequence.to_le_bytes(),
            ],
        );
        Self {
            key,
            prefix: format!("s12-admin-{}", hex::encode(reservation)),
        }
    }

    fn path(&self, stage: &str) -> PathBuf {
        self.key.root().join(format!("{}.{}", self.prefix, stage))
    }

    fn get(&self, stage: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path(stage);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let ciphertext = read_private(&path, MAX_RECORD + OVERHEAD)?;
                self.key
                    .open(
                        &path,
                        RecordPurpose::OperatorAction,
                        &ciphertext,
                        MAX_RECORD,
                    )
                    .map(Some)
                    .map_err(refused)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(WalletError::Io),
        }
    }

    fn put(&self, stage: &str, bytes: &[u8]) -> Result<()> {
        let path = self.path(stage);
        let ciphertext = self
            .key
            .seal(&path, RecordPurpose::OperatorAction, bytes, MAX_RECORD)
            .map_err(refused)?;
        write_new_atomic(&path, &ciphertext).map_err(|_| WalletError::PersistenceUncertain)
    }

    fn ensure_empty(&self) -> Result<()> {
        for stage in ["prepared", "signed", "dispatch", "submitted"] {
            if self.get(stage)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
}

fn cut_matches(context: AccountContext, cut: &OperatorRegistryCut) -> bool {
    context.network == cut.network
        && context.genesis == cut.genesis
        && context.profile == cut.profile
        && context.configuration == cut.configuration
}

fn node_cut(cut: &OperatorRegistryCut) -> MetadataNodeCut {
    MetadataNodeCut {
        height: cut.height,
        block: cut.block,
        state: cut.state,
        anchor_height: cut.anchor_height,
        anchor_block: cut.anchor_hash,
        anchor_state: cut.anchor_state,
        anchor_registry_unchanged: cut.anchor_registry_unchanged,
        engine_genesis: cut.engine_genesis_sha256,
    }
}

fn review_binding(
    facts: &MetadataFacts,
    candidate: &Candidate,
    selection: Id,
    route: Id,
    chain_epoch: u64,
) -> Result<Id> {
    let facts = serde_json::to_vec(facts).map_err(|_| WalletError::Artifact)?;
    let unsigned = candidate.authorization_message().map_err(refused)?;
    Ok(cec_nam::digest(
        b"CEC/S12/operator-metadata-approval/v1",
        &[
            &selection,
            &route,
            &chain_epoch.to_le_bytes(),
            &facts,
            &unsigned,
        ],
    ))
}

impl NativeWallet {
    fn operator_admin_trust(&self) -> Result<std::sync::Arc<NativeChainTrust>> {
        self.authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::History)
    }

    /// Read the public registry at the independent verified cut, through the
    /// selected protected account and installed S12 owner.
    pub fn local_operator_registry(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<OperatorRegistry> {
        self.check_account_capability_scope()?;
        let (selection, account_id, context) =
            network.local_node_selection(self, session, account)?;
        let trust = self.operator_admin_trust()?;
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                let slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
                let selected = slot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
                selected.check(true, selection, account_id, context)?;
                if !selected.owner.s12_operator() {
                    return Err(WalletError::RecoveryGuarded);
                }
                let registry = trust.operator_registry().map_err(refused)?;
                let native = selected.owner.preflight().map_err(refused)?;
                if !cut_matches(context, &registry.cut)
                    || cec_api::id(&native.native_genesis_sha256).map_err(refused)?
                        != registry.cut.engine_genesis_sha256
                {
                    return Err(WalletError::Network);
                }
                Ok(registry)
            })
            .map_err(refused)?
    }

    pub fn preview_local_operator_admin(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        administrator: &Administrator,
        intent: Intent,
    ) -> Result<IntentReview> {
        self.check_account_capability_scope()?;
        let (selection, account_id, context) =
            network.local_node_selection(self, session, account)?;
        let (pool, metadata) = match intent {
            Intent::Register => {
                return Ok(IntentReview::Unavailable(
                    UnavailableReason::EnrollmentRequiresIndependentPossessionAndFunding,
                ));
            }
            Intent::Edit {
                pool,
                edit: Edit::Metadata { metadata },
            } => (pool, metadata),
            Intent::Edit { .. } => {
                return Ok(IntentReview::Unavailable(
                    UnavailableReason::EditOutsideSelectedMetadataScope,
                ));
            }
        };
        administrator.check_separate(&self.directory)?;
        let chain_epoch = self.authority.chain_epoch().map_err(refused)?;
        let registry = self
            .operator_admin_trust()?
            .operator_registry()
            .map_err(refused)?;
        if !registry.zero_fee_admin {
            return Ok(IntentReview::Unavailable(
                UnavailableReason::FeeOrProfileUnsupported,
            ));
        }
        let cut = registry.cut;
        if !cut_matches(context, &cut) {
            return Err(WalletError::Network);
        }
        let row = registry
            .pools
            .iter()
            .find(|row| row.pool == pool)
            .ok_or(WalletError::Request)?;
        let public_key = administrator.public_key();
        if row.original_administrator != public_key || row.metadata == metadata {
            return Err(WalletError::Request);
        }
        let mut request_id = [0; 32];
        OsRng
            .try_fill_bytes(&mut request_id)
            .map_err(|_| WalletError::Entropy)?;
        let original = OriginalId {
            pool,
            sequence: row.sequence.checked_add(1).ok_or(WalletError::Arithmetic)?,
            request: request_id,
        };
        let statement = ControlRequest {
            context: registry.control_context,
            nam_context: registry.nam_context.identity(),
            pool,
            request_id,
            sequence: original.sequence,
            action: ControlAction::Metadata {
                metadata: metadata.clone(),
            },
        }
        .encode()
        .map_err(|_| WalletError::Request)?;
        let candidate = Candidate {
            body: Body {
                admission: AdmissionPolicy::NoExpiration,
                context: registry.nam_context,
                root: FieldBytes::new([0; 32]).map_err(refused)?,
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::DposAdmin { statement },
            },
            proof: vec![],
            signature: None,
        };
        let facts = MetadataFacts {
            original,
            cut,
            account: account_id,
            administrator: public_key,
            previous_metadata: row.metadata.clone(),
            metadata,
            fee_atoms: 0,
            effect: MetadataEffect::PoolMetadataOnAuthenticatedInclusion,
        };
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let _network = network.lease_local_node_selection()?;
        OriginalRecords::new(account.operator_record_key(), context, original).ensure_empty()?;
        let route = {
            let mut slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            let selected = slot.as_mut().ok_or(WalletError::RecoveryGuarded)?;
            selected.check(true, selection, account_id, context)?;
            let cut = &facts.cut;
            selected
                .owner
                .metadata_route(node_cut(cut))
                .map_err(refused)?
        };
        let binding = review_binding(&facts, &candidate, selection, route, chain_epoch)?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::LocalOperatorMetadata, &binding)
            .map_err(refused)?;
        Ok(IntentReview::Metadata(Box::new(MetadataReview {
            facts,
            candidate,
            route,
            chain_epoch,
            selection,
            approval,
        })))
    }

    pub fn apply_local_operator_metadata(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        administrator: &Administrator,
        review: MetadataReview,
        grant: &WireAuthorization,
    ) -> Result<MetadataOriginal> {
        self.apply_local_operator_metadata_guarded(
            session,
            network,
            account,
            administrator,
            review,
            grant,
            || true,
        )
    }

    /// A current desktop opening is required again before reserving, signing
    /// and sending the same original.
    pub fn apply_local_operator_metadata_guarded(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        administrator: &Administrator,
        review: MetadataReview,
        grant: &WireAuthorization,
        current: impl Fn() -> bool + Sync,
    ) -> Result<MetadataOriginal> {
        self.check_account_capability_scope()?;
        administrator.check_separate(&self.directory)?;
        let (selection, account_id, context) =
            network.local_node_selection(self, session, account)?;
        let approval_end = self
            .authority
            .approved_preview_deadline(session, &review.approval, grant)
            .map_err(refused)?;
        let records = OriginalRecords::new(
            account.operator_record_key(),
            context,
            review.facts.original,
        );
        let trust = self.operator_admin_trust()?;
        let cancelled = self.local_node_cancellation();
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let binding = review_binding(
            &review.facts,
            &review.candidate,
            review.selection,
            review.route,
            review.chain_epoch,
        )?;
        let mut outcome = Err(WalletError::RecoveryGuarded);
        self.authority
            .consume_local_if(grant, LocalAction::LocalOperatorMetadata, &binding, || {
                outcome = (|| {
                    let _network = network.lease_local_node_selection()?;
                    if self.authority.chain_epoch().map_err(refused)? != review.chain_epoch
                        || selection != review.selection
                        || account_id != review.facts.account
                        || administrator.public_key() != review.facts.administrator
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    let registry = trust.operator_registry().map_err(refused)?;
                    let cut = &review.facts.cut;
                    if !registry.zero_fee_admin
                        || registry.cut != *cut
                        || !cut_matches(context, cut)
                    {
                        return Err(WalletError::History);
                    }
                    let mut slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
                    let selected = slot.as_mut().ok_or(WalletError::RecoveryGuarded)?;
                    selected.check(true, selection, account_id, context)?;
                    if selected
                        .owner
                        .metadata_route(node_cut(cut))
                        .map_err(refused)?
                        != review.route
                        || self.local_node_cancelled()
                        || Instant::now() >= approval_end
                        || !current()
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    records.ensure_empty()?;
                    let mut candidate = review.candidate;
                    let prepared = Prepared {
                        facts: review.facts,
                        unsigned_body: candidate.body.encode().map_err(refused)?,
                        binding,
                    };
                    records.put(
                        "prepared",
                        &serde_json::to_vec(&prepared).map_err(|_| WalletError::Artifact)?,
                    )?;
                    if selected
                        .owner
                        .metadata_route(node_cut(&prepared.facts.cut))
                        .map_err(refused)?
                        != review.route
                        || Instant::now() >= approval_end
                        || self.local_node_cancelled()
                        || !current()
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    let message = candidate.authorization_message().map_err(refused)?;
                    candidate.signature = Some(administrator.key.sign(&message).to_bytes());
                    candidate
                        .check_signature(&registry.nam_context, prepared.facts.administrator)
                        .map_err(refused)?;
                    let signed = candidate.encode().map_err(refused)?;
                    let transaction = candidate.identity().map_err(refused)?;
                    records.put("signed", &signed)?;
                    // Persist uncertainty before the first possible socket write.
                    records.put("dispatch", &transaction)?;
                    let cut = &prepared.facts.cut;
                    let status = match selected.owner.submit_metadata(
                        &signed,
                        node_cut(cut),
                        review.route,
                        approval_end,
                        || cancelled.load(Ordering::Acquire) || !current(),
                    ) {
                        Ok(true) if records.put("submitted", &transaction).is_ok() => {
                            MetadataStatus::Submitted
                        }
                        _ => MetadataStatus::Unknown,
                    };
                    Ok(MetadataOriginal {
                        facts: prepared.facts,
                        transaction: Some(transaction),
                        candidate_sha256: Some(Sha256::digest(&signed).into()),
                        status,
                        receipt: None,
                    })
                })();
                Ok(())
            })
            .map_err(refused)?;
        self.authority
            .publish_session(session, || {
                if self.local_node_cancelled() || !current() {
                    return Err(WalletError::RecoveryGuarded);
                }
                outcome
            })
            .map_err(refused)?
    }

    /// Only observes the protected original and independently verified ledger.
    /// A missing reply or receipt retains the same original reservation.
    pub fn local_operator_metadata_original(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        original: OriginalId,
    ) -> Result<MetadataOriginal> {
        self.check_account_capability_scope()?;
        let (_, account_id, context) = network.local_node_selection(self, session, account)?;
        let records = OriginalRecords::new(account.operator_record_key(), context, original);
        let trust = self.authority.chain_trust().map_err(refused)?;
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                let prepared = records
                    .get("prepared")?
                    .ok_or(WalletError::UnknownOperation)?;
                let prepared: Prepared = serde_json::from_slice(&prepared).map_err(refused)?;
                if prepared.facts.original != original
                    || prepared.facts.account != account_id
                    || !cut_matches(context, &prepared.facts.cut)
                {
                    return Err(WalletError::UnknownOperation);
                }
                let signed = records.get("signed")?;
                let dispatch = records.get("dispatch")?;
                let submitted = records.get("submitted")?;
                let mut result = MetadataOriginal {
                    facts: prepared.facts,
                    transaction: None,
                    candidate_sha256: None,
                    status: MetadataStatus::Prepared,
                    receipt: None,
                };
                if let Some(signed) = signed {
                    let candidate = Candidate::decode(&signed).map_err(refused)?;
                    candidate
                        .check_signature(&candidate.body.context, result.facts.administrator)
                        .map_err(refused)?;
                    if candidate.body.encode().map_err(refused)? != prepared.unsigned_body {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    let transaction = candidate.identity().map_err(refused)?;
                    result.transaction = Some(transaction);
                    result.candidate_sha256 = Some(Sha256::digest(&signed).into());
                    if let Some(dispatch) = dispatch {
                        if dispatch.as_slice() != transaction
                            || submitted
                                .as_ref()
                                .is_some_and(|saved| saved.as_slice() != transaction)
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        result.status = if submitted.is_some() {
                            MetadataStatus::Submitted
                        } else {
                            MetadataStatus::Unknown
                        };
                        let observed = trust
                            .as_ref()
                            .map(|trust| trust.operator_metadata_receipt(&signed));
                        if let Some(Ok(Some(receipt))) = observed {
                            if !cut_matches(context, &receipt.cut)
                                || receipt.cut.engine_genesis_sha256
                                    != result.facts.cut.engine_genesis_sha256
                                || receipt.cut.local_profile != result.facts.cut.local_profile
                                || receipt.cut.proof_semantics != result.facts.cut.proof_semantics
                                || receipt.accepted_height <= result.facts.cut.height
                                || receipt.effective_height != receipt.accepted_height
                                || receipt.original_administrator != result.facts.administrator
                                || receipt.transaction != transaction
                                || Some(receipt.candidate_sha256) != result.candidate_sha256
                                || receipt.request_id != original.request
                                || receipt.pool != original.pool
                                || receipt.sequence != original.sequence
                                || receipt.metadata != result.facts.metadata
                                || receipt.fee != result.facts.fee_atoms
                            {
                                return Err(WalletError::RecoveryGuarded);
                            }
                            result.receipt = Some(receipt);
                            result.status = MetadataStatus::Effective;
                        } else if !matches!(observed, Some(Ok(None))) {
                            result.status = MetadataStatus::Unknown;
                        }
                    } else if submitted.is_some() {
                        return Err(WalletError::RecoveryGuarded);
                    }
                } else if dispatch.is_some() || submitted.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
                Ok(result)
            })
            .map_err(refused)?
    }
}
