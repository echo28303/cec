//! Exact Root06 owner continuation. The protected owner opener authenticates
//! existing custody; this module neither prepares an original nor runs a prover.
use super::*;
use crate::wallet_store::dpos_owner_store::{CandidateData, PlanData, StatusData};
use cec_core::pndr_dpos_b10_a6_binding as a6;
use cec_nam::dpos::{Action, Class, Metadata};
use cec_store::ArtifactKind;

struct Saved {
    plan: PlanData,
    status: StatusData,
    candidate: CandidateData,
}

pub(super) struct Continuation {
    pub(super) owner: CurrentWallet,
    pub(super) original: (FieldBytes, Metadata),
    pub(super) plan: String,
    pub(super) expired_plan: String,
    pub(super) target_atoms: u64,
    pub(super) raw: Vec<u8>,
    saved: Vec<Saved>,
    native_height: u64,
}

fn ensure(value: bool) -> crate::Result<()> {
    if value {
        Ok(())
    } else {
        Err(crate::WalletError::RecoveryGuarded)
    }
}

/// The normal protected selector/EOF opener is the only private-data reader.
/// Missing custody or a crossed context is an error, never a fresh enrollment.
pub(super) fn open(h: &A1History, api_address: SocketAddr) -> crate::Result<Continuation> {
    open_stopped(
        &h.inner.root,
        h.inner.genesis.clone(),
        &h.inner.helper,
        &h.inner.engine,
        &h.inner.writers,
        api_address,
        17,
        16,
    )
}

/// Three exact retained boundaries of the same Root06 originals. This opener
/// requires no producer or successor creation and does not advance either cut.
pub(super) fn open_stopped(
    root: &Path,
    genesis: Arc<ApplicationGenesis>,
    helper: &Path,
    engine: &Path,
    writers: &[Arc<DurableWriter>],
    api_address: SocketAddr,
    native_height: u64,
    owner_height: u64,
) -> crate::Result<Continuation> {
    ensure(matches!(
        (native_height, owner_height),
        (17, 16) | (18, 17) | (19, 17)
    ))?;
    ensure(writers.len() == 4)?;
    ensure(root == Path::new(a6::OWNER_HISTORY_RUN_ROOT))?;
    ensure(
        root.canonicalize()
            .map_err(|_| crate::WalletError::History)?
            .as_path()
            == root,
    )?;
    ensure(api_address.ip().is_loopback())?;
    let descriptor = genesis.ledger().descriptor();
    ensure(
        descriptor.dpos_b10_retained_frontier_local() && descriptor.network_admission_allowed(),
    )?;
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(crate::WalletError::Network)?;
    let (owner_key, owner_root) = permit.b10_owner().ok_or(crate::WalletError::Network)?;
    ensure(Path::new(owner_root) == root.join("owner"))?;
    let selected_api: SocketAddr = permit.manifest()["nodes"][0]["api_address"]
        .as_str()
        .ok_or(crate::WalletError::Network)?
        .parse()
        .map_err(|_| crate::WalletError::Network)?;
    ensure(selected_api == api_address)?;
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )?;
    let mut owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address,
            native_observer: helper.to_path_buf(),
            engine_genesis_file: engine.to_path_buf(),
            history_cache: root.join("public/blocks"),
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    // The saved owner cut remains exact. A stopped native head cannot appoint
    // a newer protected owner cut without that cut's genuine signed successor.
    ensure(owner.view.height() == owner_height && owner.wallet.nam_owner()?.bytes() == owner_key)?;
    owner
        .wallet
        .store
        .check_joint_selection(owner.view.selection_hash())?;
    owner.wallet.store.check_native_writable()?;
    owner.wallet.store.check_dpos_owner_format(&owner.genesis)?;
    let generation = owner.wallet.store.generation();
    owner.wallet.store.audit_dpos_owner()?;
    let page = owner.wallet.store.dpos_history_page(None, 4)?;
    ensure(page.next.is_none() && page.plans.len() == 3)?;
    let mut saved = Vec::new();
    let mut adopted = None;
    let mut target = None;
    let mut expired = None;
    for plan in page.plans {
        let status = owner.wallet.store.dpos_status(&plan.id)?;
        let candidate = owner
            .wallet
            .store
            .dpos_candidate(&plan.id)?
            .ok_or(crate::WalletError::RecoveryGuarded)?;
        let raw = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| crate::WalletError::Artifact)?;
        let parsed = Candidate::decode(&raw).map_err(|_| crate::WalletError::Artifact)?;
        plan.check_candidate(&parsed)?;
        ensure(parsed.body.context == *descriptor.nam_context())?;
        ensure(
            status.proof_started
                && status.tx == Some(candidate.id)
                && parsed
                    .identity()
                    .map_err(|_| crate::WalletError::Artifact)?
                    == candidate.id
                && plan.fee == 0
                && plan.funding.is_empty(),
        )?;
        let statement = plan.public()?;
        let operation: Command =
            serde_json::from_str(&plan.owner_command).map_err(|_| crate::WalletError::Artifact)?;
        let included = owner
            .view
            .applied(&candidate.id)
            .map_err(|_| crate::WalletError::History)?;
        match (&operation, statement.action, plan.admission) {
            (
                Command::Adopt {
                    admission: WalletAdmissionPolicy::NoExpiration,
                    fee: 0,
                    entitlement,
                },
                Action::Adopt,
                WalletAdmissionPolicy::NoExpiration,
            ) => {
                ensure(
                    adopted.is_none()
                        && status.confirmed == Some((12, 0))
                        && included == status.confirmed
                        && *entitlement == hex::encode(statement.entitlement)
                        && statement.outputs.len() == 1,
                )?;
                adopted = Some((plan.id, statement.clone()));
            }
            (
                Command::WithdrawAboveTarget {
                    admission: WalletAdmissionPolicy::ThroughHeight(18),
                    fee: 0,
                    target_atoms,
                    ..
                },
                Action::RequestTarget,
                WalletAdmissionPolicy::ThroughHeight(18),
            ) => {
                ensure(
                    target.is_none()
                        && status.confirmed.is_none()
                        && included.is_none()
                        && statement.target_atoms == Some(*target_atoms)
                        && statement.inputs.len() == 1,
                )?;
                target = Some((plan.id, *target_atoms, raw));
            }
            (
                Command::Adopt {
                    admission: WalletAdmissionPolicy::ThroughHeight(17),
                    fee: 0,
                    entitlement,
                },
                Action::Adopt,
                WalletAdmissionPolicy::ThroughHeight(17),
            ) => {
                ensure(
                    expired.is_none()
                        && status.confirmed.is_none()
                        && included.is_none()
                        && *entitlement == hex::encode(statement.entitlement),
                )?;
                expired = Some((plan.id, statement.entitlement));
            }
            _ => return Err(crate::WalletError::RecoveryGuarded),
        }
        saved.push(Saved {
            plan,
            status,
            candidate,
        });
    }
    let (adopt_id, adopted) = adopted.ok_or(crate::WalletError::RecoveryGuarded)?;
    let (target_id, target_atoms, raw) = target.ok_or(crate::WalletError::RecoveryGuarded)?;
    let (expired_id, expired_source) = expired.ok_or(crate::WalletError::RecoveryGuarded)?;
    let original = adopted.outputs[0].clone();
    ensure(original.1.class == Class::Active && expired_source != adopted.entitlement)?;
    let adopted_claim = owner.wallet.store.dpos_claim(&original.0.bytes())?;
    ensure(adopted_claim.plan == adopt_id)?;
    let target_plan = saved
        .iter()
        .find(|row| row.plan.id == target_id)
        .ok_or(crate::WalletError::RecoveryGuarded)?;
    ensure(
        target_plan.plan.inputs.as_slice() == std::slice::from_ref(&adopted_claim.claim)
            && target_plan.plan.public()?.inputs == vec![original.1.clone()],
    )?;
    ensure(owner.wallet.store.generation() == generation)?;
    let mut result = Continuation {
        owner,
        original,
        plan: hex::encode(target_id),
        expired_plan: hex::encode(expired_id),
        target_atoms,
        raw,
        saved,
        native_height,
    };
    result.check_unchanged()?;
    // All four original private histories are already opened by the caller.
    // At19 the same Target has already acquired its two ordinary signing
    // duties. Zero owner funding/fee never means absence of these CEC duties.
    // The expired Adopt has not acquired any duty at any admitted stop.
    let mut native_state = None;
    let mut signers = Vec::new();
    let mut retained_reserves = Vec::new();
    for writer in writers {
        let snapshot = writer.snapshot().map_err(|_| crate::WalletError::History)?;
        ensure(snapshot.height() == native_height)?;
        let state = snapshot.state_hash();
        if let Some(prior) = native_state {
            ensure(prior == state)?;
        } else {
            native_state = Some(state);
        }
        for row in result
            .saved
            .iter()
            .filter(|row| row.status.confirmed.is_none())
        {
            let duties = writer
                .historical_payment_duties(row.candidate.id)
                .map_err(|_| crate::WalletError::History)?;
            if native_height == 19 && row.plan.id == target_id {
                ensure(
                    duties.ordinary_intents == 2
                        && duties.ordinary_votes == 2
                        && duties.ordinary_unsigned_intents == 0
                        && duties.financial_continuations == 0
                        && duties.financial_unsigned_continuations == 0
                        && duties.financial_votes == 0
                        && duties.outbox_rows == 2
                        && duties.local_reservation
                        && duties.financial_dependency,
                )?;
                ensure(
                    writer
                        .artifacts(ArtifactKind::Payment, row.candidate.id, 1)
                        .map_err(|_| crate::WalletError::History)?
                        == vec![result.raw.clone()],
                )?;
                let roster = snapshot
                    .cec_roster_at(18)
                    .map_err(|_| crate::WalletError::History)?;
                ensure(
                    roster
                        .authority_tag()
                        .is_some_and(|tag| tag.effective_height == 17),
                )?;
                signers.push(
                    writer
                        .signer_index()
                        .map_err(|_| crate::WalletError::History)?,
                );
                let certificates = writer
                    .artifacts(ArtifactKind::ReservationCertificate, row.candidate.id, 64)
                    .map_err(|_| crate::WalletError::History)?;
                ensure(!certificates.is_empty())?;
                for bytes in &certificates {
                    let certificate = Certificate::decode(bytes, &roster)
                        .map_err(|_| crate::WalletError::Artifact)?;
                    let checked = certificate
                        .verify(&snapshot.context(), &roster)
                        .map_err(|_| crate::WalletError::Artifact)?;
                    ensure(
                        checked.phase() == Phase::Reserve && checked.tx_id() == row.candidate.id,
                    )?;
                }
                retained_reserves.push(certificates);
            } else {
                ensure(!duties.has_duty())?;
            }
        }
    }
    if native_height == 19 {
        let snapshot = writers[0]
            .snapshot()
            .map_err(|_| crate::WalletError::History)?;
        ensure(snapshot.height() == native_height && Some(snapshot.state_hash()) == native_state)?;
        let roster = snapshot
            .cec_roster_at(18)
            .map_err(|_| crate::WalletError::History)?;
        let target_tx = result
            .saved
            .iter()
            .find(|row| row.plan.id == target_id)
            .ok_or(crate::WalletError::RecoveryGuarded)?
            .candidate
            .id;
        signers.sort_unstable();
        ensure(roster.len() == 4 && signers == vec![0, 1, 2, 3])?;
        // This is the retained suppressed reply, not a current emission query.
        // A partially sealed F19 must not appoint renewed signing authority just
        // to inspect old signatures. Its authenticated Guard rows above own the
        // local duties; this receipt authenticates all four original signers.
        let max_receipt = cec_nam::operation::MAX_CANDIDATE
            .checked_add(
                Certificate::max_size(&roster)
                    .map_err(|_| crate::WalletError::Artifact)?
                    .checked_mul(2)
                    .ok_or(crate::WalletError::Artifact)?,
            )
            .and_then(|n| n.checked_add(12))
            .ok_or(crate::WalletError::Artifact)?;
        let file = fs::File::open(root.join("controls/held-target-publication.receipt"))
            .map_err(|_| crate::WalletError::History)?;
        let metadata = file.metadata().map_err(|_| crate::WalletError::History)?;
        ensure(metadata.is_file() && metadata.len() <= max_receipt as u64)?;
        let mut bytes = Vec::new();
        file.take(max_receipt as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| crate::WalletError::History)?;
        ensure(bytes.len() <= max_receipt)?;
        let receipt = Receipt::decode(
            &bytes,
            &snapshot.context(),
            &roster,
            cec_nam::operation::MAX_CANDIDATE,
        )
        .map_err(|_| crate::WalletError::Artifact)?;
        ensure(
            receipt.payment == result.raw
                && receipt.reserve.tx_id() == target_tx
                && receipt.publish.tx_id() == target_tx
                && receipt.reserve.certificate().signature_count() == 4
                && receipt.publish.certificate().signature_count() == 4,
        )?;
        let reserve = receipt
            .reserve
            .certificate()
            .encode()
            .map_err(|_| crate::WalletError::Artifact)?;
        ensure(retained_reserves.iter().all(|rows| rows.contains(&reserve)))?;
    }
    Ok(result)
}

impl Continuation {
    /// Owning readers establish exact retained objects and locks. No raw
    /// encrypted rows, key files or journal bytes are inspected or emitted.
    pub(super) fn check_unchanged(&mut self) -> crate::Result<()> {
        let generation = self.owner.wallet.store.generation();
        let page = self.owner.wallet.store.dpos_history_page(None, 4)?;
        ensure(page.next.is_none() && page.plans.len() == self.saved.len())?;
        for row in &self.saved {
            ensure(
                self.owner.wallet.store.dpos_plan(&row.plan.id)? == row.plan
                    && self.owner.wallet.store.dpos_status(&row.plan.id)? == row.status
                    && self.owner.wallet.store.dpos_candidate(&row.plan.id)?
                        == Some(row.candidate.clone()),
            )?;
            let statement = row.plan.public()?;
            ensure(
                self.owner
                    .wallet
                    .store
                    .dpos_original_plans(&row.plan.owner_command)?
                    == vec![row.plan.clone()],
            )?;
            if statement.action == Action::Adopt {
                ensure(
                    self.owner
                        .wallet
                        .store
                        .dpos_source_plans(statement.entitlement)?
                        == vec![row.plan.clone()],
                )?;
            }
            for nf in &statement.nullifiers {
                ensure(
                    self.owner.wallet.store.dpos_claim_successor(nf.bytes())?
                        == Some(row.plan.clone()),
                )?;
            }
            for nf in &row.plan.funding {
                ensure(
                    self.owner
                        .wallet
                        .store
                        .lock_data(nf)?
                        .is_some_and(|lock| lock.original == row.plan.id),
                )?;
            }
        }
        ensure(self.owner.wallet.store.generation() == generation)
    }
    /// Call only after the original driver has retained the exact marker18
    /// signed successor. The normal native verifier, not this assertion, owns
    /// authentication of18 before selecting protected owner F17.
    pub(super) fn advance_to_head(
        &mut self,
        h: &A1History,
        deadline: Instant,
    ) -> crate::Result<()> {
        ensure(self.native_height == 17 && h.height() == 17 && self.owner.view.height() == 16)?;
        self.owner
            .advance_to_until(&NativeCrypto::new(), 17, None, deadline)?;
        ensure(self.owner.view.height() == 17)?;
        self.check_unchanged()
    }
    pub(super) fn audit_record(&self) -> Value {
        json!({"schema":"cec-dpos-b10-a6-root06-owner-continuation-v1","native_height":self.native_height,"protected_owner_height":self.owner.view.height(),
            "retained_plans":3,"adopt_confirmed_height":12,"target_inclusive_deadline":18,"expired_adopt_inclusive_deadline":17,
            "target_reserved_and_published_at18":self.native_height==19,"all_proof_started":true,"original_candidate_sha256":self.saved.iter().map(|row|{
                let raw=cec_api::decode(&row.candidate.bytes,cec_nam::operation::MAX_CANDIDATE).expect("checked retained candidate");
                hex::encode(Sha256::digest(raw))
            }).collect::<Vec<_>>(),"private_input_and_source_locks_preserved":true,"new_plans":0,"proofs_generated":0,"original_terms_unchanged":true})
    }
}
