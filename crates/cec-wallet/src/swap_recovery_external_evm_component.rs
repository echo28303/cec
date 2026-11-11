//! Explicit local EVM component, never authenticated native funding or a pair.
//! Independent fixture approval and private keys arrive on stdin, never argv.
use cec_swap_base::{
    Address, BaseRpc, Hash,
    local_rpc::LocalRpc,
    nam::{ExternalAction, FeeClass, LocalNamAdapter, SelectedLocalPolicy},
    transaction,
};
use cec_swap_core::{
    Error,
    nam_terms::{ExpectedTerms, Role, SignedOffer, Terms},
};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::json;
use std::{net::SocketAddr, path::PathBuf};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    endpoint: SocketAddr,
    #[serde(default)]
    relocated: bool,
    directory: PathBuf,
    keyring: PathBuf,
    selected: SelectedLocalPolicy,
    /// Independent fixture approval, NOT terms copied from a peer offer.
    approved_terms: Terms,
    native_negotiation_key: [u8; 32],
    external_negotiation_key: [u8; 32],
    evm_key: Option<[u8; 32]>,
    role: Role,
    emergency_reserve: u128,
    operation: Operation,
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Create,
    Prepare {
        action: ExternalAction,
        gas: u64,
        #[serde(with = "cec_swap_base::nam::wei")]
        max_fee: u128,
        #[serde(with = "cec_swap_base::nam::wei")]
        priority_fee: u128,
        secret: Option<[u8; 32]>,
    },
    Sign {
        attempt: Hash,
    },
    Submit {
        attempt: Hash,
    },
    Query {
        attempt: Hash,
    },
    Continue {
        attempt: Hash,
    },
    Refund {
        gas: u64,
        #[serde(with = "cec_swap_base::nam::wei")]
        max_fee: u128,
        #[serde(with = "cec_swap_base::nam::wei")]
        priority_fee: u128,
    },
    Observe,
    Credit,
    InspectRecord {
        swap: Hash,
    },
    Abort,
    VerifyDelivery {
        transaction: Hash,
        action: ExternalAction,
    },
    RefuseSubstitutedGenesis,
    Status,
    RetainedKnowledge,
}
fn run(r: Request) -> cec_swap_core::Result<serde_json::Value> {
    let native = SigningKey::from_bytes(&r.native_negotiation_key);
    let external = SigningKey::from_bytes(&r.external_negotiation_key);
    let n = ExpectedTerms::new(
        &r.approved_terms,
        Role::NativeContributor,
        native.verifying_key().to_bytes(),
    )?;
    let e = ExpectedTerms::new(
        &r.approved_terms,
        Role::ExternalContributor,
        external.verifying_key().to_bytes(),
    )?;
    // Synthetic component negotiation time is selected independently. Restoring
    // it never renews these original signed clocks for live external actions.
    let signed = SignedOffer::create(r.approved_terms.clone(), &native, &n, 1)?
        .countersign(&external, &e, 1)?;
    let own = match r.role {
        Role::NativeContributor => &n,
        Role::ExternalContributor => &e,
    };
    let signer: Address = match r.role {
        Role::NativeContributor => match r.approved_terms.beneficiaries.external_claim {
            cec_swap_core::nam_terms::ExternalDestination::EvmAddress(a) => a,
            _ => return Err(Error::Signer),
        },
        Role::ExternalContributor => match r.approved_terms.beneficiaries.external_refund {
            cec_swap_core::nam_terms::ExternalDestination::EvmAddress(a) => a,
            _ => return Err(Error::Signer),
        },
    };
    if r.evm_key
        .as_ref()
        .is_some_and(|key| transaction::address_for_key(key).ok() != Some(signer))
    {
        return Err(Error::Signer);
    }
    let rpc = LocalRpc::retained(r.endpoint).map_err(|_| Error::Adapter)?;
    // Read-only primitive component probe. This deliberately exercises the
    // actual canonical-block uint256 -> u128 decoder on deployed records.
    if let Operation::InspectRecord { swap } = &r.operation {
        let head = rpc.finalized().map_err(|_| Error::Adapter)?;
        cec_swap_base::verify_identity(&rpc, &r.selected.identity(), head.hash)
            .map_err(|_| Error::Adapter)?;
        let record = rpc
            .record(r.selected.escrow, *swap, head.hash)
            .map_err(|_| Error::Adapter)?;
        return Ok(
            json!({"scope":"EVM_COMPONENT_NO_NATIVE_FUNDS", "record_state":record.state, "record_amount":record.terms.amount.to_string()}),
        );
    }
    if matches!(r.operation, Operation::RefuseSubstitutedGenesis) {
        let mut changed = r.selected;
        changed.genesis[0] ^= 1;
        return if LocalNamAdapter::open_retained(
            rpc,
            &signed,
            own,
            &r.approved_terms.context,
            changed,
            signer,
            r.emergency_reserve,
            &r.directory,
            &r.keyring,
        )
        .is_err()
        {
            Ok(json!({"substituted_genesis":"REFUSED","scope":"EVM_COMPONENT_NO_NATIVE_FUNDS"}))
        } else {
            Err(Error::Terms)
        };
    }
    let mut adapter = if matches!(r.operation, Operation::Create) {
        LocalNamAdapter::create(
            rpc,
            &signed,
            own,
            &r.approved_terms.context,
            r.selected,
            signer,
            r.emergency_reserve,
            &r.directory,
            &r.keyring,
        )?
    } else if r.relocated {
        LocalNamAdapter::open_relocated(
            rpc,
            &signed,
            own,
            &r.approved_terms.context,
            r.selected,
            signer,
            r.emergency_reserve,
            &r.directory,
            &r.keyring,
        )?
    } else if r.evm_key.is_none() {
        LocalNamAdapter::open_observer(
            rpc,
            &signed,
            own,
            &r.approved_terms.context,
            r.selected,
            r.emergency_reserve,
            &r.directory,
            &r.keyring,
        )?
    } else {
        LocalNamAdapter::open_retained(
            rpc,
            &signed,
            own,
            &r.approved_terms.context,
            r.selected,
            signer,
            r.emergency_reserve,
            &r.directory,
            &r.keyring,
        )?
    };
    let mut result = json!({"scope":"EVM_COMPONENT_NO_NATIVE_FUNDS","terms_digest":hex::encode(adapter.terms_digest()),"escrow_id":hex::encode(adapter.id())});
    match r.operation {
        Operation::RetainedKnowledge => {
            result["public_preimage_known"] = adapter.observed_preimage().is_some().into();
            result["journal_checkpoint"] = json!(adapter.journal_checkpoint());
        }
        Operation::Create => {}
        Operation::Prepare {
            action,
            gas,
            max_fee,
            priority_fee,
            secret,
        } => {
            if action == ExternalAction::Claim {
                adapter.discover_funding()?;
            }
            result["attempt"] = hex::encode(adapter.prepare(
                action,
                gas,
                max_fee,
                priority_fee,
                None,
                secret.as_ref(),
            )?)
            .into();
        }
        Operation::Sign { attempt } => {
            result["transaction"] = hex::encode(adapter.sign_original(
                attempt,
                r.evm_key.as_ref().ok_or(Error::Signer)?,
                None,
            )?)
            .into();
        }
        Operation::Submit { attempt } => {
            result["transaction"] = hex::encode(adapter.submit_original(attempt, None)?).into();
        }
        Operation::Continue { attempt } => {
            result["transaction"] = hex::encode(adapter.continue_original(attempt, None)?).into();
        }
        Operation::Query { attempt } => {
            result["charge"] = serde_json::to_value(adapter.query_original(attempt)?)
                .map_err(|_| Error::Adapter)?;
        }
        Operation::Refund {
            gas,
            max_fee,
            priority_fee,
        } => {
            let attempt = adapter.prepare(
                ExternalAction::Refund,
                gas,
                max_fee,
                priority_fee,
                None,
                None,
            )?;
            let tx =
                adapter.sign_original(attempt, r.evm_key.as_ref().ok_or(Error::Signer)?, None)?;
            if adapter.submit_original(attempt, None)? != tx {
                return Err(Error::Adapter);
            }
            result["attempt"] = hex::encode(attempt).into();
            result["transaction"] = hex::encode(tx).into();
            result["charge"] = serde_json::to_value(adapter.query_original(attempt)?)
                .map_err(|_| Error::Adapter)?;
            result["delivery"] =
                serde_json::to_value(adapter.verify_delivery(tx, ExternalAction::Refund)?)
                    .map_err(|_| Error::Adapter)?;
        }
        Operation::Credit => {
            result["credit"] =
                serde_json::to_value(adapter.observe_eth_credit()?).map_err(|_| Error::Adapter)?;
        }
        Operation::Observe => {
            if let Some(preimage) = adapter.scan_preimages()? {
                result["public_preimage_transaction"] = hex::encode(preimage.transaction).into();
            }
        }
        Operation::VerifyDelivery {
            transaction,
            action,
        } => {
            result["delivery"] =
                serde_json::to_value(adapter.verify_delivery(transaction, action)?)
                    .map_err(|_| Error::Adapter)?;
        }
        Operation::Abort => {
            result["abort"] =
                serde_json::to_value(adapter.observe_abort()?).map_err(|_| Error::Adapter)?;
        }
        Operation::RefuseSubstitutedGenesis | Operation::InspectRecord { .. } => unreachable!(),
        Operation::Status => {
            adapter.reconcile()?;
            result["allowance"] = adapter.residual_allowance()?.to_string().into();
        }
    }
    result["possibly_exposed"] = adapter.possibly_exposed().into();
    result["attempts"] = json!(
        adapter
            .attempt_ids()
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>()
    );
    result["fees"] = json!([
        adapter.accounting(FeeClass::Funding)?,
        adapter.accounting(FeeClass::Claim)?,
        adapter.accounting(FeeClass::Refund)?,
        adapter.accounting(FeeClass::Withdrawal)?
    ]);
    Ok(result)
}
pub(super) fn execute(
    value: serde_json::Value,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    Ok(run(serde_json::from_value(value)?)?)
}
