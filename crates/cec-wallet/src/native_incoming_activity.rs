//! Native recipient Activity. Publication joins the live native trust cut
//! to independently authenticated recipient import and eligibility DATA.
use super::*;
use crate::{
    native_amounts::Amount,
    native_privacy_display::DisplayValue,
    ordinary_balances::OrdinaryBalanceCut,
    pndr_api::{FeeCut, IncomingActivityFacts, IncomingAvailability, Response},
    runtime_client::ClientError,
};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeIncomingStatus {
    Received,
    Available,
}

#[derive(Debug, Serialize)]
pub struct NativeIncomingOutput {
    pub output_index: u16,
    pub received_height: u64,
    pub asset: Id,
    pub amount: DisplayValue<Amount>,
    pub status: NativeIncomingStatus,
}

/// Recipient-local DATA for the requested transaction. Rows are present only
/// for authenticated incoming imports at their exact output indexes.
#[derive(Debug, Serialize)]
pub struct NativeIncomingActivity {
    pub account: Id,
    pub transaction_id_hex: String,
    pub observation_height: u64,
    /// The signed public checkpoint joined to the recipient's owned imports.
    #[serde(skip)]
    pub observation: FeeCut,
    pub availability_cut: Option<OrdinaryBalanceCut>,
    pub outputs: Vec<NativeIncomingOutput>,
    #[serde(skip)]
    eligibility: Option<IncomingEligibilityLease>,
}

#[derive(Debug)]
struct IncomingEligibilityLease {
    chain_epoch: u64,
    service_valid_until_unix: u64,
}

fn local_unix_time() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

impl NativeIncomingActivity {
    fn project(
        account: Id,
        facts: IncomingActivityFacts,
        availability: Option<(IncomingAvailability, u64)>,
        hide: bool,
    ) -> Self {
        let (availability_cut, eligibility) = match availability {
            Some((available, chain_epoch)) => (
                Some(available.cut),
                Some(IncomingEligibilityLease {
                    chain_epoch,
                    service_valid_until_unix: available.service_valid_until_unix,
                }),
            ),
            None => (None, None),
        };
        let current = eligibility.is_some();
        Self {
            account,
            transaction_id_hex: facts.transaction_id_hex,
            observation_height: facts.observation.height,
            observation: facts.observation,
            availability_cut,
            outputs: facts
                .outputs
                .into_iter()
                .map(|output| NativeIncomingOutput {
                    output_index: output.output_index,
                    received_height: output.received_height,
                    asset: output.asset,
                    amount: DisplayValue::project(output.amount, hide),
                    status: if current && output.eligible_at_cut {
                        NativeIncomingStatus::Available
                    } else {
                        NativeIncomingStatus::Received
                    },
                })
                .collect(),
            eligibility,
        }
    }

    pub(super) fn refresh_availability(&mut self, current_chain_epoch: Option<u64>) {
        if self.eligibility.as_ref().is_some_and(|lease| {
            current_chain_epoch != Some(lease.chain_epoch)
                || local_unix_time().is_none_or(|now| now >= lease.service_valid_until_unix)
        }) {
            self.availability_cut = None;
            self.eligibility = None;
            for output in &mut self.outputs {
                output.status = NativeIncomingStatus::Received;
            }
        }
    }
}

impl NativeNetwork {
    /// Observe only the inspecting wallet's imports. Available describes a
    /// current eligibility observation and does not authorize a spend.
    pub fn observe_incoming_activity(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        tx_id_hex: &str,
    ) -> Result<NativeIncomingActivity> {
        self.observe_selected_incoming_activity(wallet, session, account, client, tx_id_hex, None)
    }

    pub(super) fn observe_selected_incoming_activity(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        tx_id_hex: &str,
        snapshot: Option<(Id, &FeeCut)>,
    ) -> Result<NativeIncomingActivity> {
        let (token, identity, owner, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        let response = client.contact_payment(Command::IncomingActivity {
            tx_id_hex: tx_id_hex.to_owned(),
        });
        let facts = match response {
            Ok(Response::IncomingActivity { facts }) => facts,
            Err(
                ClientError::Deferred
                | ClientError::UnknownQueryOriginal
                | ClientError::RuntimeRefused,
            ) if snapshot.is_some() => return Err(WalletError::UnknownOperation),
            Err(error) => return Err(refused(error)),
            _ => return Err(WalletError::Artifact),
        };
        require(snapshot.is_none_or(|(selection, cut)| {
            facts.private_selection == Some(selection) && facts.observation == *cut
        }))?;
        let selected = &facts.context.selection;
        require(
            facts.context.wallet_id == owner
                && selected.network == context.network
                && selected.config == context.configuration
                && selected.profile == context.profile
                && selected.genesis == context.genesis,
        )?;
        wallet.check_managed_client(session, client)?;
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let keyring = wallet.selected(session)?.financial_keyring();
        self.publish_activity(&token, |hide| {
            // Receipt stays historical if the joint writer is replacing its
            // private cut. Hold that exact head while publishing eligibility.
            let head_lease = facts.availability.as_ref().and_then(|_| {
                let selection = facts.private_selection?;
                cec_abci::joint_head::lease_retained_publication(&keyring, selection).ok()
            });
            let chain = wallet.authority.chain_trust().map_err(refused)?;
            let current = chain
                .as_ref()
                .map(|chain| chain.check_owner_payment_cut(&facts.context, &facts.observation))
                .transpose()
                .map_err(refused)?
                .unwrap_or(false)
                && head_lease.is_some()
                && !wallet.runtime_is_finished();
            let mut facts = facts;
            let checked = facts.availability.take().and_then(|available| {
                let now = local_unix_time()?;
                if current && now < available.service_valid_until_unix {
                    Some((available, wallet.authority.chain_epoch().ok()?))
                } else {
                    None
                }
            });
            Ok(NativeIncomingActivity::project(
                identity, facts, checked, hide,
            ))
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pndr_api::{IncomingActivityOutput, OwnerPaymentObservationContext};

    fn eligible_output(until: u64) -> NativeIncomingActivity {
        let observation = FeeCut {
            height: 42,
            state_hash_hex: hex::encode([1; 32]),
            block_hash_hex: Some(hex::encode([2; 32])),
        };
        let selection = cec_abci::joint_head::Context {
            network: [3; 32],
            config: [4; 32],
            profile: [5; 32],
            genesis: [6; 32],
        };
        let cut = OrdinaryBalanceCut {
            cut_id: [7; 32],
            network: selection.network,
            config: selection.config,
            profile: selection.profile,
            genesis: selection.genesis,
            verified_height: 42,
            private_scan_height: 42,
            private_generation: 1,
            public_scan_count: 1,
        };
        NativeIncomingActivity::project(
            [8; 32],
            IncomingActivityFacts {
                transaction_id_hex: hex::encode([9; 32]),
                context: OwnerPaymentObservationContext {
                    wallet_id: [10; 32],
                    selection,
                    nam_context_hex: hex::encode([11; 32]),
                    proof_hex: hex::encode([5; 32]),
                    policy_hex: hex::encode([12; 32]),
                },
                observation,
                private_selection: Some([13; 32]),
                availability: None,
                outputs: vec![IncomingActivityOutput {
                    output_index: 0,
                    received_height: 41,
                    asset: [0; 32],
                    amount: Amount::parse_canonical("500").unwrap(),
                    eligible_at_cut: true,
                }],
            },
            Some((
                IncomingAvailability {
                    cut,
                    service_valid_until_unix: until,
                },
                17,
            )),
            false,
        )
    }

    #[test]
    fn retiring_eligibility_keeps_the_authenticated_receipt() {
        let mut view = eligible_output(u64::MAX);
        view.refresh_availability(Some(17));
        assert!(view.availability_cut.is_some());
        assert_eq!(view.outputs[0].status, NativeIncomingStatus::Available);

        view.refresh_availability(Some(18));
        view.refresh_availability(Some(17));
        assert!(view.availability_cut.is_none());
        assert_eq!(view.outputs[0].status, NativeIncomingStatus::Received);
        assert_eq!(view.outputs[0].output_index, 0);
        assert_eq!(view.outputs[0].received_height, 41);
        assert_eq!(view.outputs[0].amount.exact().unwrap().atomic().0, 500);
        assert_eq!(view.observation.height, 42);
    }

    #[test]
    fn expired_service_retires_eligibility_at_the_same_chain_epoch() {
        let mut view = eligible_output(0);
        view.refresh_availability(Some(17));
        assert!(view.availability_cut.is_none());
        assert_eq!(view.outputs[0].status, NativeIncomingStatus::Received);
    }
}
