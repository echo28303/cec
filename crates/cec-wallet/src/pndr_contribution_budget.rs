use super::*;
use crate::pndr_api::{ContributionLimits, ContributionLimitsSelection};
use cec_abci::incremental::VerifiedIncremental;

const LIMITS: &[u8] = b"s02-contribution-limits";
const LIMITS_HISTORY: &[u8] = b"p/s02-contribution-limits/";
const ORIGINAL: &[u8] = b"p/s02-contribution-admission/";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BudgetedContribution {
    command: [u8; 16],
    native_command: Id,
    approved_height: u64,
    policy_generation: u64,
    fee: u64,
}

#[derive(Default)]
struct Window {
    fee: u128,
    offers: u64,
    pending: u64,
}

impl Window {
    fn count(
        &mut self,
        original: &BudgetedContribution,
        first: u64,
        terminal: Terminal,
    ) -> Result<()> {
        self.offers = self
            .offers
            .checked_add(u64::from(original.approved_height >= first))
            .ok_or(WalletError::Arithmetic)?;
        let count_fee = match terminal {
            Terminal::Pending => {
                self.pending = self.pending.checked_add(1).ok_or(WalletError::Arithmetic)?;
                true
            }
            Terminal::Collected(height) => height >= first,
            Terminal::Uncollected => false,
        };
        if count_fee {
            self.fee = self
                .fee
                .checked_add(u128::from(original.fee))
                .ok_or(WalletError::Arithmetic)?;
        }
        Ok(())
    }

    fn admit(&self, limits: ContributionLimits, fee: u64) -> Result<()> {
        if self
            .fee
            .checked_add(u128::from(fee))
            .ok_or(WalletError::Arithmetic)?
            > u128::from(limits.max_fee_atoms)
            || self.offers >= u64::from(limits.max_offers)
            || self.pending >= u64::from(limits.max_pending)
        {
            return Err(WalletError::ContributionLimitExceeded);
        }
        Ok(())
    }
}

enum Terminal {
    Pending,
    Collected(u64),
    Uncollected,
}

fn limits_history_key(generation: u64) -> Vec<u8> {
    [LIMITS_HISTORY, generation.to_be_bytes().as_slice()].concat()
}

fn check_limits_selection(value: ContributionLimitsSelection) -> Result<()> {
    if value.generation == 0 || !value.limits.valid() {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

impl WalletStore {
    pub(crate) fn is_budgeted_contribution_profile(&self) -> Result<bool> {
        Ok(self.workflow_context()?.profile == cec_core::dpos_s02_candidate::profile())
    }

    pub(crate) fn check_contribution_writer(&mut self) -> Result<()> {
        if !self.is_budgeted_contribution_profile()? {
            return Err(WalletError::FeeAccelerationUnavailable);
        }
        self.check_native_writable()?;
        // An enrolled joint writer publishes the complete private generation
        // under the current provider epoch. A local flock, offline archive or
        // older generation cannot own a second copy of this payer's limits.
        if !self.joint_head()?.requires_publication_archive() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn pndr_contribution_limits(
        &mut self,
    ) -> Result<Option<ContributionLimitsSelection>> {
        self.ensure_committed()?;
        let current = CurrentIndexKey::new(LIMITS)?;
        let Some(selected) = self.optional(current.as_bytes())? else {
            return Ok(None);
        };
        check_limits_selection(selected)?;
        if self.required::<ContributionLimitsSelection>(&limits_history_key(selected.generation))?
            != selected
        {
            return Err(WalletError::History);
        }
        Ok(Some(selected))
    }

    pub(crate) fn pndr_set_contribution_limits(
        &mut self,
        expected_generation: u64,
        limits: ContributionLimits,
    ) -> Result<ContributionLimitsSelection> {
        self.check_contribution_writer()?;
        let selected = self.pndr_contribution_limits()?;
        let generation = expected_generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        let result = ContributionLimitsSelection { generation, limits };
        check_limits_selection(result)?;
        if selected == Some(result) {
            return Ok(result);
        }
        if selected.map_or(0, |old| old.generation) != expected_generation {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        batch.retained(limits_history_key(generation), &result)?;
        batch.current(CurrentIndexKey::new(LIMITS)?, &result)?;
        self.commit(batch)?;
        Ok(result)
    }

    pub(super) fn pndr_check_budgeted_original(
        &mut self,
        operation: &WorkflowOperation,
    ) -> Result<()> {
        if let Some(approval) = operation.contribution()
            && self.is_budgeted_contribution_profile()?
        {
            let original: BudgetedContribution =
                self.required(&key(ORIGINAL, &operation.native_command))?;
            let limits: ContributionLimitsSelection =
                self.required(&limits_history_key(original.policy_generation))?;
            check_limits_selection(limits)?;
            if original.command != operation.command
                || original.native_command != operation.native_command
                || original.fee != approval.request.fee
                || limits.generation != original.policy_generation
                || limits.limits.max_fee_atoms < original.fee
                || limits.limits.max_offers == 0
                || limits.limits.max_pending == 0
            {
                return Err(WalletError::History);
            }
        }
        Ok(())
    }

    pub(super) fn pndr_budget_original(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
    ) -> Result<BudgetedContribution> {
        self.check_contribution_writer()?;
        let context = view.context();
        self.check_workflow_audit_context(&cec_abci::joint_head::Context {
            network: context.network,
            config: context.config,
            genesis: view.genesis_hash(),
            profile: context.profile,
        })?;
        self.check_joint_selection(view.selection_hash())?;
        let limits = self
            .pndr_contribution_limits()?
            .ok_or(WalletError::ContributionLimitsRequired)?;
        let height = view.height();
        let first = height.saturating_sub(limits.limits.window_blocks - 1);
        let mut window = Window::default();
        let mut cursor = None;
        loop {
            let page = self.engine.prefix(
                ORIGINAL,
                cursor.as_ref(),
                PAGE,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (k, raw) in page.rows {
                let original: BudgetedContribution = decode(&raw)?;
                if k != key(ORIGINAL, &original.native_command) || original.approved_height > height
                {
                    return Err(WalletError::History);
                }
                let outbox = self.pndr_outbox(&original.native_command)?;
                let collected = outbox
                    .as_ref()
                    .map(|row| view.applied(&row.tx).map_err(|_| WalletError::History))
                    .transpose()?
                    .flatten();
                let retired = self.conditional_retirement(original.native_command)?;
                let terminal = match (collected, retired) {
                    (Some((included, _)), None) if included > original.approved_height => {
                        Terminal::Collected(included)
                    }
                    (None, Some(retired))
                        if retired.observed_height >= original.approved_height =>
                    {
                        Terminal::Uncollected
                    }
                    (None, None) => Terminal::Pending,
                    _ => return Err(WalletError::History),
                };
                window.count(&original, first, terminal)?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let fee = operation
            .contribution()
            .ok_or(WalletError::Artifact)?
            .request
            .fee;
        window.admit(limits.limits, fee)?;
        Ok(BudgetedContribution {
            command: operation.command,
            native_command: operation.native_command,
            approved_height: height,
            policy_generation: limits.generation,
            fee,
        })
    }

    pub(super) fn pndr_add_budgeted_original(
        batch: &mut Batch,
        value: &BudgetedContribution,
    ) -> Result<()> {
        batch.retained(key(ORIGINAL, &value.native_command), value)
    }

    pub(super) fn audit_contribution_budget(&mut self) -> Result<()> {
        let allowed = self.is_budgeted_contribution_profile()?;
        let limits = self.pndr_contribution_limits()?;
        if limits.is_some() && !allowed {
            return Err(WalletError::Network);
        }
        let mut cursor = None;
        let mut generation = 0u64;
        loop {
            let page = self.engine.prefix(
                LIMITS_HISTORY,
                cursor.as_ref(),
                PAGE,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (k, raw) in page.rows {
                let selected: ContributionLimitsSelection = decode(&raw)?;
                check_limits_selection(selected)?;
                generation = generation.checked_add(1).ok_or(WalletError::Limit)?;
                if k != limits_history_key(generation) || selected.generation != generation {
                    return Err(WalletError::History);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if generation != limits.map_or(0, |value| value.generation) {
            return Err(WalletError::History);
        }
        let mut cursor = None;
        loop {
            let page = self.engine.prefix(
                ORIGINAL,
                cursor.as_ref(),
                PAGE,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (k, raw) in page.rows {
                let original: BudgetedContribution = decode(&raw)?;
                if !allowed
                    || k != key(ORIGINAL, &original.native_command)
                    || self
                        .pndr_workflow_operation(&original.command)?
                        .is_none_or(|operation| {
                            operation.native_command != original.native_command
                                || operation.contribution().is_none()
                        })
                {
                    return Err(WalletError::History);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn conditional_duties_cross_windows_and_count_settlement_at_inclusion() {
    let limits = ContributionLimits {
        window_blocks: 5,
        max_fee_atoms: 10,
        max_offers: 3,
        max_pending: 2,
    };
    let original = |height, fee| BudgetedContribution {
        command: [1; 16],
        native_command: [2; 32],
        approved_height: height,
        policy_generation: 1,
        fee,
    };
    let mut window = Window::default();
    window
        .count(&original(3, 6), 10, Terminal::Pending)
        .unwrap();
    window
        .count(&original(7, 3), 10, Terminal::Collected(10))
        .unwrap();
    window
        .count(&original(11, 100), 10, Terminal::Uncollected)
        .unwrap();
    assert_eq!((window.fee, window.offers, window.pending), (9, 1, 1));
    assert!(window.admit(limits, 1).is_ok());
    assert!(matches!(
        window.admit(limits, 2),
        Err(WalletError::ContributionLimitExceeded)
    ));
    window
        .count(&original(12, 1), 10, Terminal::Pending)
        .unwrap();
    assert!(matches!(
        window.admit(
            ContributionLimits {
                max_fee_atoms: 20,
                ..limits
            },
            1
        ),
        Err(WalletError::ContributionLimitExceeded)
    ));
    window
        .count(&original(13, 3), 10, Terminal::Uncollected)
        .unwrap();
    assert!(matches!(
        window.admit(
            ContributionLimits {
                max_fee_atoms: 20,
                max_pending: 3,
                ..limits
            },
            1
        ),
        Err(WalletError::ContributionLimitExceeded)
    ));
}
