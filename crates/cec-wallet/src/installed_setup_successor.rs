//! Authenticated successor to the isolated installed owner's first service term.

use super::*;

const TERM_TAG: &[u8] = b"CEC-ISOLATED-MANAGED-TERM-SUCCESSOR\x01";
const TERM_SCHEMA: &str = "cec-isolated-linux-managed-term-successor-v1";
pub(super) const PIN_TAG: &[u8] = b"CEC-ISOLATED-MANAGED-SUCCESSOR-HEADER-PIN\x01";
const PROPOSAL_FILE: &str = "managed-successor-01.json";
const SIGNATURE_FILE: &str = "managed-successor-01.sig";

/// Signed admission and provider facts for the first operational term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedInitialView {
    pub proposal_sha256: Id,
    pub not_before: u64,
    pub valid_until: u64,
    pub provider_funded_until: u64,
    pub provider_prepaid: [u64; 2],
}

/// Terms displayed by the native Start dialog. These values do not confer
/// authority and carry no path, key or provider capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedSuccessorView {
    pub proposal_sha256: Id,
    pub not_before: u64,
    pub valid_until: u64,
    pub settled_candidate: Id,
    pub settled_height: u64,
    pub provider_funded_until: Option<u64>,
    pub provider_prepaid: Option<[u64; 2]>,
    pub(crate) require_reviewed_change: bool,
}

/// Single-use native review, bound to the selected live session and route.
pub struct ManagedStartReview {
    pub(super) session: Session,
    pub(super) selection: Id,
    pub(super) account: Id,
    pub(super) route_revision: u64,
    pub(super) term: Option<TermSuccessor>,
    pub(super) initial_receiver: Option<InitialReceiverBinding>,
    pub(super) operational_initial: Option<ManagedInitialView>,
    pub(super) operational_admission: Option<AdmissionFiles>,
}

impl ManagedStartReview {
    pub fn operational_initial(&self) -> Option<&ManagedInitialView> {
        self.operational_initial.as_ref()
    }

    pub fn successor(&self) -> Option<&ManagedSuccessorView> {
        self.term.as_ref().map(|term| &term.view)
    }
}

/// Native review by the independent, stopped peer. It carries the same
/// authenticated term but cannot Start the installed wallet.
pub struct ManagedPeerTermReview {
    pub(super) session: Session,
    pub(super) term: TermSuccessor,
}
impl ManagedPeerTermReview {
    pub fn successor(&self) -> &ManagedSuccessorView {
        &self.term.view
    }
    pub(crate) fn deadline(&self) -> Result<Instant> {
        managed_deadline(self.term.view.valid_until, self.term.view.not_before)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    schema: String,
    version: u64,
    installation_sha256: String,
    predecessor_admission_sha256: String,
    owner_q: String,
    original_q_sha256: String,
    owner_p: String,
    original_p_sha256: String,
    funding_original_id: String,
    funding_request_sha256: String,
    funding_recipient_package_sha256: String,
    funding_observation_sha256: String,
    funding_audit_sha256: String,
    receiver_discovery_sha256: String,
    settled_candidate: String,
    settled_height: u64,
    settled_index: u32,
    settled_fee: u64,
    successor_hash: String,
    not_before: u64,
    valid_until: u64,
}

#[derive(PartialEq, Eq)]
pub(super) struct TermSuccessor {
    pub(super) view: ManagedSuccessorView,
    pub(super) signature_sha256: Id,
    pub(super) receiver_discovery_sha256: Id,
    receiver_evidence_sha256: Option<Id>,
    pub(super) predecessor_admission_sha256: Id,
    pub(super) owner_q: Id,
    pub(super) original_q_sha256: Id,
    pub(super) owner_p: Id,
    pub(super) original_p_sha256: Id,
    funding_recipient_package_sha256: Id,
    settled_index: u32,
    settled_fee: u64,
    pub(super) successor_height: u64,
    pub(super) successor_hash: Id,
}

impl TermSuccessor {
    pub(super) fn load(
        install: &InstalledSetup,
        selected: &SelectedOwner,
        admission: &OwnerAdmission,
    ) -> Result<Self> {
        let term = Self::read(install)?;
        term.check_bound_owner(
            admission.authority_sha256,
            || selected.public_owner(),
            || Ok(digest(&selected.original()?.0)),
        )?;
        // Rebuild the exact original public receiving envelope in the owning
        // session. Expiry does not make this retained policy a new offer.
        let path = selected.directory().join("receive-bundle");
        let bundle = selected.read(&path, cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64)?;
        term.check_receiving_original(&bundle)?;
        term.check_discovery_selection(install)?;
        Ok(term)
    }

    pub(super) fn check_receiving_original(&self, bundle: &[u8]) -> Result<()> {
        let share = crate::native_share::encode_complete_receiving(bundle)
            .map_err(|_| WalletError::Artifact)?;
        if digest(&share) != self.funding_recipient_package_sha256 {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn check_bound_owner(
        &self,
        admission_sha256: Id,
        public_owner: impl FnOnce() -> Result<Id>,
        original_sha256: impl FnOnce() -> Result<Id>,
    ) -> Result<()> {
        if self.predecessor_admission_sha256 != admission_sha256
            || self.owner_q != public_owner()?
            || self.original_q_sha256 != original_sha256()?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(super) fn read(install: &InstalledSetup) -> Result<Self> {
        let predecessor = install
            .managed
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let (proposal, proposal_sha256, signature_sha256) =
            Proposal::read(&install.run.join("admission"), &install.signer)?;
        proposal.check_installation(
            install.selection,
            install.binding.owners[0].owner_key,
            predecessor.funded_until,
        )?;
        // Authenticate the original provider policies before applying a new
        // action term. This reads their established public proof only. The
        // actual service connection still checks current authority and writer.
        let funding = install.provider_funding()?;
        proposal.check_term(install.clock_seconds, funding)?;
        let mut term = Self::from_proposal(proposal, proposal_sha256, signature_sha256)?;
        term.view.require_reviewed_change = predecessor.require_reviewed_change;
        if install.is_operational() {
            term.view.provider_funded_until = Some(funding.max_funded_until);
            term.view.provider_prepaid = Some(funding.prepaid);
            let admission = install.run.join("admission");
            let raw = setup::read(&admission.join(RECEIVER_DISCOVERY_FILE), 8192)?;
            if digest(&raw) != term.receiver_discovery_sha256 {
                return Err(WalletError::RecoveryGuarded);
            }
            let selected: ReceiverDiscovery =
                serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
            term.receiver_evidence_sha256 = Some(id(&selected.evidence_sha256)?);
            term.check_discovery_record(&admission)?;
        }
        Ok(term)
    }

    fn from_proposal(
        proposal: Proposal,
        proposal_sha256: Id,
        signature_sha256: Id,
    ) -> Result<Self> {
        // The issuer binds these exact stopped-owner evidence identities to
        // the signed ordinary-chain effect. The installed wallet never opens
        // that independent owner's protected custody or runtime.
        let original: [u8; 16] = hex::decode(&proposal.funding_original_id)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        if original == [0; 16] || hex::encode(original) != proposal.funding_original_id {
            return Err(WalletError::Artifact);
        }
        for evidence in [
            &proposal.funding_request_sha256,
            &proposal.funding_observation_sha256,
            &proposal.funding_audit_sha256,
        ] {
            id(evidence)?;
        }

        Ok(Self {
            view: ManagedSuccessorView {
                proposal_sha256,
                not_before: proposal.not_before,
                valid_until: proposal.valid_until,
                settled_candidate: id(&proposal.settled_candidate)?,
                settled_height: proposal.settled_height,
                provider_funded_until: None,
                provider_prepaid: None,
                require_reviewed_change: false,
            },
            signature_sha256,
            receiver_discovery_sha256: id(&proposal.receiver_discovery_sha256)?,
            receiver_evidence_sha256: None,
            predecessor_admission_sha256: id(&proposal.predecessor_admission_sha256)?,
            owner_q: id(&proposal.owner_q)?,
            original_q_sha256: id(&proposal.original_q_sha256)?,
            owner_p: id(&proposal.owner_p)?,
            original_p_sha256: id(&proposal.original_p_sha256)?,
            funding_recipient_package_sha256: id(&proposal.funding_recipient_package_sha256)?,
            settled_index: proposal.settled_index,
            settled_fee: proposal.settled_fee,
            successor_height: proposal
                .settled_height
                .checked_add(1)
                .ok_or(WalletError::Limit)?,
            successor_hash: id(&proposal.successor_hash)?,
        })
    }

    pub(super) fn check_current(&self, install: &InstalledSetup) -> Result<()> {
        self.check_current_record(&install.run.join("admission"))?;
        if install.is_operational() {
            let funding = install.provider_funding()?;
            if funding.origin != install.clock_seconds
                || Some(funding.max_funded_until) != self.view.provider_funded_until
                || Some(funding.prepaid) != self.view.provider_prepaid
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }

    fn check_current_record(&self, admission: &Path) -> Result<()> {
        let raw = setup::read(&admission.join(PROPOSAL_FILE), 8192)?;
        let signature = setup::read(&admission.join(SIGNATURE_FILE), 64)?;
        if digest(&raw) != self.view.proposal_sha256 || digest(&signature) != self.signature_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        managed_deadline(self.view.valid_until, self.view.not_before)?;
        Ok(())
    }

    pub(super) fn check_discovery_selection(&self, install: &InstalledSetup) -> Result<()> {
        self.check_discovery_record(&install.run.join("admission"))
    }

    fn check_discovery_record(&self, admission: &Path) -> Result<()> {
        let raw = setup::read(&admission.join(RECEIVER_DISCOVERY_FILE), 8192)?;
        if digest(&raw) != self.receiver_discovery_sha256 {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(expected) = self.receiver_evidence_sha256 {
            let evidence = setup::read(&admission.join(RECEIVER_EVIDENCE_FILE), MAX_PUBLIC)?;
            if digest(&evidence) != expected {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }

    /// Verify the selected H10 ancestor and the claimed confirmed transaction
    /// against the same signed ledger replay, through its exact signed H+1.
    /// Start must subsequently authenticate its fresh tip above that H+1.
    pub(super) fn check_settlement(
        &self,
        install: &InstalledSetup,
        genesis: &ApplicationGenesis,
        history: &Path,
        deadline: Instant,
    ) -> Result<()> {
        let replay = VerifiedReplay::replay_until(
            genesis,
            &install.helper,
            &install.engine,
            history,
            self.successor_height,
            deadline,
        )
        .map_err(|_| WalletError::History)?;
        if replay.ledger().height() != self.successor_height
            || replay
                .blocks()
                .iter()
                .find(|block| block.height == HISTORY_HEIGHT)
                .map(|block| block.block_hash)
                != Some(install.history_tip)
            || replay.blocks().last().map(|block| block.block_hash) != Some(self.successor_hash)
        {
            return Err(WalletError::History);
        }
        if !replay
            .ledger()
            .committed_payments()
            .iter()
            .any(|committed| {
                let payment = committed.payment();
                committed.height() == self.view.settled_height
                    && committed.index() == self.settled_index
                    && payment.tx_id() == &self.view.settled_candidate
                    && payment.fee() == self.settled_fee
                    && payment.nam_candidate().is_some_and(|candidate| {
                        matches!(&candidate.body.kind, cec_nam::operation::Kind::Transfer)
                    })
            })
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
}

impl Proposal {
    fn read(admission: &Path, signer: &VerifyingKey) -> Result<(Self, Id, Id)> {
        let proposal_path = admission.join(PROPOSAL_FILE);
        match fs::symlink_metadata(&proposal_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(WalletError::RecoveryGuarded);
            }
            Err(_) => return Err(WalletError::Io),
            Ok(_) => {}
        }
        let bytes = setup::read(&proposal_path, 8192)?;
        let signature: [u8; 64] = setup::read(&admission.join(SIGNATURE_FILE), 64)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let proposal_sha256 = digest(&bytes);
        let mut message = TERM_TAG.to_vec();
        message.extend(proposal_sha256);
        signer
            .verify_strict(&message, &Signature::from_bytes(&signature))
            .map_err(|_| WalletError::Network)?;
        let proposal: Self = serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        Ok((proposal, proposal_sha256, digest(&signature)))
    }

    fn check_installation(&self, selection: Id, owner_p: Id, prior_until: u64) -> Result<()> {
        if self.schema != TERM_SCHEMA
            || self.version != 1
            || id(&self.installation_sha256)? != selection
            || id(&self.owner_p)? != owner_p
            || self.owner_p == self.owner_q
            || self.settled_height <= HISTORY_HEIGHT
            || self.not_before < prior_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn check_term(
        &self,
        clock_seconds: u64,
        funding: cec_core::pndr_s28_grant::AuthoritySummary,
    ) -> Result<()> {
        if funding.origin != clock_seconds
            || !crate::pndr_owner_services::within_half_open_provider_term(
                self.valid_until,
                funding.max_funded_until,
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        managed_deadline(self.valid_until, self.not_before).map(|_| ())
    }
}

#[cfg(test)]
#[path = "installed_setup_successor_tests.rs"]
mod tests;
