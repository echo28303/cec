use super::*;
use crate::{
    WalletAdmissionPolicy,
    interactive_authority::{InteractiveAuthority, Session, WireAuthorization},
    pndr_owner_backend::ChainDispatch,
    runtime_ipc::TypedRuntimeCommand,
};
use cec_ledger::staking::State;
use cec_nam::dpos::{Class, Metadata, Shares};

/// In-memory original built from the selected native owner and chain. No plan,
/// funding lock, proof or permission is retained by creating this value.
pub(crate) struct OwnerStakeQuote {
    command: Command,
    plan: PlanData,
    estimate: crate::fee_estimator::FeeEstimate,
    chain: ChainDispatch,
    pub(crate) height: u64,
    pub(crate) state_hash: Id,
    pub(crate) native_root: Id,
    pub(crate) selection: Id,
    pub(crate) plan_id: Id,
    pub(crate) pool: Id,
    pub(crate) claim: Option<Id>,
    pub(crate) units: u128,
    pub(crate) remainder_units: u128,
    pub(crate) estimated_quanta: u128,
    pub(crate) fee: u64,
    pub(crate) funding_atoms: u128,
    review: Id,
}

impl OwnerStakeQuote {
    pub(crate) fn command(&self) -> &Command {
        &self.command
    }

    pub(crate) fn funding_inputs(&self) -> &[Id] {
        &self.plan.funding
    }

    /// The plan statement was checked against the signed entry decision when
    /// constructing this quote. The Review needs only its output metadata.
    pub(crate) fn entry_outputs(&self) -> Result<Option<Vec<Metadata>>> {
        if !matches!(self.command, Command::RealizeEntry { .. }) {
            return Ok(None);
        }
        let outputs = self.plan.public()?.outputs;
        Ok(Some(
            outputs.into_iter().map(|(_, metadata)| metadata).collect(),
        ))
    }

    pub(crate) fn review(&self, association: Option<OwnerStakeAssociation>) -> Id {
        association.map_or(self.review, |association| {
            cec_nam::digest(
                b"CEC/DPoS/protected-guided-action-review/v1",
                &[
                    &self.review,
                    &association.group,
                    &(association.index as u64).to_le_bytes(),
                ],
            )
        })
    }
}

impl DposOwnerContext<'_> {
    fn action_claim(&mut self, state: &State, commitment: Id, class: Class) -> Result<Metadata> {
        let row = self.wallet.store.dpos_claim(&commitment)?;
        let claim = row.opening()?;
        let owner = self.wallet.nam_owner()?;
        if row.binding != state.binding()
            || row.profile != dpos::Artifacts::profile()
            || claim.owner() != owner
            || claim.metadata.role != DepositRole::Delegation.native()
            || claim.metadata.class != class
            || claim.metadata.effective_height > self.view.height()
            || !self
                .wallet
                .store
                .dpos_status(&row.plan)?
                .confirmed
                .is_some_and(|(height, _)| height <= self.view.height())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let secret = self.wallet.nam_secret()?;
        let nullifier = checked(claim.nullifier(row.binding, row.profile, secret.field()))?;
        let cm = checked(claim.commitment(row.binding, row.profile))?;
        if cm.bytes() != commitment
            || checked(state.claim_position(cm))?.is_none()
            || checked(state.claim_spent_checked(nullifier.bytes()))?
            || self.wallet.store.dpos_claim_locked(&nullifier.bytes())?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(claim.metadata.clone())
    }

    fn action_state(&mut self) -> Result<State> {
        self.view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)
    }

    fn action_quote(
        &mut self,
        chain: ChainDispatch,
        state: &State,
        command: &Command,
    ) -> Result<OwnerStakeQuote> {
        let height = self.view.height();
        let state_hash = self.view.state_hash();
        let native_root = self.view.root();
        let selection = self.view.selection_hash();
        if !command.valid() {
            return Err(WalletError::Request);
        }
        if height >= state.max_native_height() {
            return Err(WalletError::Limit);
        }
        if let Some(WalletAdmissionPolicy::ThroughHeight(cutoff)) = command.admission() {
            if cutoff <= height {
                return Err(WalletError::Request);
            }
            if state.admission_permission_count() >= state.config().admission_marker_limit() {
                return Err(WalletError::Limit);
            }
        }
        let (pool, claim, units, remainder_units, estimated_quanta) = match command {
            Command::Deposit {
                pool,
                role: DepositRole::Delegation,
                principal_atoms,
                ..
            } => {
                let quanta = u128::from(*principal_atoms) * u128::from(dpos::Q);
                (id(pool)?, None, 0, 0, quanta)
            }
            Command::Request { claim, units, .. } => {
                let claim = id(claim)?;
                let metadata = self.action_claim(state, claim, Class::Active)?;
                let remainder = metadata
                    .units
                    .get()
                    .checked_sub(*units)
                    .ok_or(WalletError::Request)?;
                let valuation = owned_exit_quanta(state, &metadata, *units)?;
                (metadata.pool, Some(claim), *units, remainder, valuation)
            }
            Command::RealizeEntry { claim, .. } | Command::Realize { claim, .. } => {
                let class = if matches!(command, Command::RealizeEntry { .. }) {
                    Class::PendingEntry
                } else {
                    Class::Reserved
                };
                let claim = id(claim)?;
                let metadata = self.action_claim(state, claim, class)?;
                let quanta = u128::from(checked(state.owned_assets(&metadata))?.get());
                let shares = if class == Class::Reserved {
                    metadata.units.get()
                } else {
                    0
                };
                (metadata.pool, Some(claim), shares, 0, quanta)
            }
            _ => return Err(WalletError::Request),
        };
        if matches!(command, Command::Deposit { .. }) {
            let registered = state.candidate(pool).ok_or(WalletError::Network)?;
            let active = checked(state.authority_at(height))?
                .iter()
                .any(|power| power.pool == pool && power.power > 0);
            if !active
                || registered.paused
                || registered.retired
                || state.is_disabled(pool)
                || state.is_tombstoned(pool)
                || checked(state.checked_consensus_key_tombstoned(registered.consensus))?
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let (plan, estimate, _) = self.build_dpos_plan(command.clone())?;
        let statement = plan.public()?;
        checked(state.check(&statement))?;
        let descriptor = self.view.network_descriptor();
        let bound = plan.resource_bound(descriptor)?;
        descriptor
            .resource_policy()
            .check_capacity(bound)
            .map_err(|_| WalletError::Limit)?;
        self.wallet.store.check_new_dpos_reservation(&plan)?;
        chain.check_selected_view(self.view)?;
        let principal = checked(statement.principal_atoms())?;
        let change = plan.fee_change_opening()?.map_or(0, |change| change.amount);
        let funding_atoms = u128::from(principal) + u128::from(plan.fee) + u128::from(change);
        let review = cec_nam::digest(
            b"CEC/DPoS/protected-action-review/v1",
            &[
                &plan.id,
                &selection,
                &height.to_le_bytes(),
                &state_hash,
                &native_root,
            ],
        );
        Ok(OwnerStakeQuote {
            command: command.clone(),
            height,
            state_hash,
            native_root,
            selection,
            plan_id: plan.id,
            pool,
            claim,
            units,
            remainder_units,
            estimated_quanta,
            fee: plan.fee,
            funding_atoms,
            review,
            plan,
            estimate,
            chain,
        })
    }
}

fn owned_exit_quanta(state: &State, metadata: &Metadata, units: u128) -> Result<u128> {
    let split;
    let selected = if units == metadata.units.get() {
        metadata
    } else {
        split = checked(dpos::split_metadata(metadata, Shares::new(units)))?;
        split.first().ok_or(WalletError::Artifact)?
    };
    Ok(u128::from(checked(state.owned_assets(selected))?.get()))
}

fn partial_exit_units(state: &State, metadata: &Metadata, atoms: u64) -> Result<u128> {
    fn gcd(mut a: u128, mut b: u128) -> u128 {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    }
    let owned = metadata.units.get();
    let target = u128::from(atoms) * u128::from(dpos::Q);
    let full = owned_exit_quanta(state, metadata, owned)?;
    if target == 0 || target >= full {
        return Err(WalletError::Request);
    }
    // Every exposure keeps an exact proportional basis when split. Search
    // only those units the native claim codec can represent.
    let steps = metadata
        .exposures
        .iter()
        .fold(owned, |steps, exposure| gcd(steps, exposure.basis.get()));
    let step_units = owned.checked_div(steps).ok_or(WalletError::Artifact)?;
    let mut low = 0;
    let mut high = steps;
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if owned_exit_quanta(state, metadata, mid * step_units)? <= target {
            low = mid;
        } else {
            high = mid;
        }
    }
    let units = low * step_units;
    if units == 0 || owned_exit_quanta(state, metadata, units)? != target {
        return Err(WalletError::Request);
    }
    Ok(units)
}

impl CurrentWallet {
    fn staking_action_context(&mut self, chain: ChainDispatch) -> Result<DposOwnerContext<'_>> {
        let descriptor = self.genesis.ledger().descriptor();
        if !descriptor.dpos_b10_retained_live_local()
            || !descriptor.dpos_b10_owner_caller()
            || !descriptor
                .staking_config()
                .is_some_and(full_p2_owner_config)
        {
            return Err(WalletError::Network);
        }
        chain.check_selected_view(&self.view)?;
        let mut owner = DposOwnerContext {
            retained_lookup: false,
            chain: Some(chain),
            wallet: &mut self.wallet,
            view: &mut self.view,
            config: &self.config,
            genesis: &self.genesis,
        };
        owner.dpos_gate()?;
        Ok(owner)
    }

    pub(crate) fn preview_staking_action(
        &mut self,
        command: &Command,
        chain: ChainDispatch,
    ) -> Result<OwnerStakeQuote> {
        let mut owner = self.staking_action_context(chain.clone())?;
        let state = owner.action_state()?;
        owner.action_quote(chain, &state, command)
    }

    pub(crate) fn preview_staking_exit(
        &mut self,
        claim: Id,
        amount_atoms: Option<u64>,
        fee: u64,
        admission: WalletAdmissionPolicy,
        chain: ChainDispatch,
    ) -> Result<OwnerStakeQuote> {
        let mut owner = self.staking_action_context(chain.clone())?;
        let state = owner.action_state()?;
        let metadata = owner.action_claim(&state, claim, Class::Active)?;
        let units = match amount_atoms {
            Some(atoms) => partial_exit_units(&state, &metadata, atoms)?,
            None => metadata.units.get(),
        };
        let command = Command::Request {
            admission,
            fee,
            claim: hex::encode(claim),
            units,
        };
        owner.action_quote(chain, &state, &command)
    }

    pub(crate) fn check_staking_quote(&mut self, quote: &OwnerStakeQuote) -> Result<()> {
        self.check_staking_action_quote(quote)?;
        let owner = self.staking_action_context(quote.chain.clone())?;
        owner.wallet.store.check_new_dpos_reservation(&quote.plan)?;
        quote.chain.check_selected_view(owner.view)
    }

    pub(crate) fn check_staking_action_quote(&self, quote: &OwnerStakeQuote) -> Result<()> {
        if self.view.selection_hash() != quote.selection
            || self.view.state_hash() != quote.state_hash
            || self.view.root() != quote.native_root
        {
            return Err(WalletError::RecoveryGuarded);
        }
        quote.chain.check_selected_view(&self.view)
    }

    pub(crate) fn commit_staking_action(
        &mut self,
        quote: &OwnerStakeQuote,
        authority: &InteractiveAuthority,
        authorization: &WireAuthorization,
        association: Option<OwnerStakeAssociation>,
    ) -> Result<Value> {
        self.check_staking_action_quote(quote)?;
        let owner = self.staking_action_context(quote.chain.clone())?;
        let response = serde_json::to_value(summary(
            &quote.plan,
            owner.view.network_descriptor().nam_context().policy,
            quote.estimate.clone(),
        )?)
        .map_err(|_| WalletError::Artifact)?;
        let selected_view = &*owner.view;
        owner
            .wallet
            .store
            .reserve_new_dpos_action(&quote.plan, association, || {
                let deadline = cec_abci::pndr_transport::current_request_deadline()
                    .ok_or(WalletError::RecoveryGuarded)?;
                quote.chain.check_selected_view(selected_view)?;
                authority
                    .consume_staking_action(authorization, &quote.review(association))
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                quote.chain.check_selected_view(selected_view)?;
                if std::time::Instant::now() >= deadline {
                    return Err(WalletError::RecoveryGuarded);
                }
                Ok(())
            })?;
        owner.wallet.refresh_view(owner.view)?;
        Ok(response)
    }

    pub(crate) fn retain_staking_group(
        &mut self,
        group: Id,
        manifest: &[u8],
        children: Vec<OwnerStakeGroupChild>,
        fee: u64,
        admission: WalletAdmissionPolicy,
        chain: ChainDispatch,
    ) -> Result<()> {
        let owner = self.staking_action_context(chain.clone())?;
        let selected_view = &*owner.view;
        owner.wallet.store.retain_staking_group(
            group,
            manifest,
            children,
            fee,
            admission,
            || chain.check_selected_view(selected_view),
        )?;
        owner.wallet.refresh_view(owner.view)
    }

    pub(crate) fn read_staking_group(
        &mut self,
        group: Id,
    ) -> Result<Option<crate::wallet_store::dpos_owner_store::OwnerStakeGroupRead>> {
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        self.wallet.store.read_staking_group(group)
    }

    pub(crate) fn read_staking_group_child(
        &mut self,
        association: OwnerStakeAssociation,
    ) -> Result<Option<Id>> {
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        self.wallet.store.read_staking_group_child(association)
    }

    pub(crate) fn lookup_staking_action(
        &mut self,
        original: Id,
        authority: &InteractiveAuthority,
        session: &Session,
    ) -> Result<Value> {
        if !self
            .genesis
            .ledger()
            .descriptor()
            .dpos_b10_retained_live_local()
        {
            return Err(WalletError::Network);
        }
        let wire = authority
            .session_wire(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let command = Command::LookupPlan {
            plan: hex::encode(original),
        };
        authority
            .admit_runtime(
                Some(&wire),
                &TypedRuntimeCommand::Staking {
                    operation: command.clone(),
                },
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let value = DposOwnerContext {
            retained_lookup: true,
            chain: None,
            wallet: &mut self.wallet,
            view: &mut self.view,
            config: &self.config,
            genesis: &self.genesis,
        }
        .dpos_command_inner(command, None)?;
        authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(value)
    }

    pub(crate) fn staking_confirmed_outputs(
        &mut self,
        plan: Id,
        chain: ChainDispatch,
    ) -> Result<OwnerStakeConfirmation> {
        let mut owner = self.staking_action_context(chain)?;
        if owner.wallet.store.dpos_status(&plan)?.confirmed.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let (_, confirmed) = owner.dpos_confirm_checked(plan, true)?;
        owner.check_chain()?;
        Ok(confirmed)
    }

    pub(crate) fn confirm_staking_action(
        &mut self,
        plan: Id,
        authority: &InteractiveAuthority,
        wire: &WireAuthorization,
        chain: ChainDispatch,
    ) -> Result<OwnerStakeConfirmation> {
        let mut owner = self.staking_action_context(chain)?;
        let command = Command::Confirm {
            plan: hex::encode(plan),
        };
        authority
            .admit_runtime(
                Some(wire),
                &TypedRuntimeCommand::Staking { operation: command },
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let (_, confirmed) = owner.dpos_confirm_checked(plan, false)?;
        Ok(confirmed)
    }
}
