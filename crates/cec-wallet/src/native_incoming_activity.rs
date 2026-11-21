//! Native recipient Activity. Publication joins the live native trust cut
//! to independently authenticated recipient import and eligibility DATA.
use super::*;
use crate::{
    native_amounts::Amount,
    native_privacy_display::DisplayValue,
    ordinary_balances::OrdinaryBalanceCut,
    pndr_api::{FeeCut, IncomingActivityFacts, Response},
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
    pub availability_cut: Option<OrdinaryBalanceCut>,
    pub outputs: Vec<NativeIncomingOutput>,
}

impl NativeIncomingActivity {
    fn project(
        account: Id,
        facts: IncomingActivityFacts,
        availability_cut: Option<OrdinaryBalanceCut>,
        hide: bool,
    ) -> Self {
        let current = availability_cut.is_some();
        Self {
            account,
            transaction_id_hex: facts.transaction_id_hex,
            observation_height: facts.observation.height,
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
        let chain = wallet.authority.chain_trust().map_err(refused)?;
        self.publish_activity(&token, |hide| {
            let current = chain
                .as_ref()
                .map(|chain| chain.check_owner_payment_cut(&facts.context, &facts.observation))
                .transpose()
                .map_err(refused)?
                .unwrap_or(false);
            let checked = facts.availability.as_ref().and_then(|available| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
                (current && now < available.service_valid_until_unix).then(|| available.cut.clone())
            });
            Ok(NativeIncomingActivity::project(
                identity, facts, checked, hide,
            ))
        })?
    }
}
