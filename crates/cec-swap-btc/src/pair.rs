//! Concrete local BTC leg composed with the independently verifying native CEC leg.
use crate::{rpc::CoreRpc, *};
use bitcoin::{consensus, psbt::Psbt};
use cec_swap_core::{
    adapter::{
        self, Action, Assurance, ChainAdapter, ExposurePermit, FundedLeg, FundingPermit, LegState,
        NativeCecLeg, Observation, PreparedEffect, PublicDisclosure, Receipt, SignerRef,
    },
    store::EncryptedJournal,
    terms::{Agreement, ExternalNetwork},
};
use serde::{Deserialize, Serialize};
use std::{
    path::Path as FsPath,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};
fn engine_error(_: Error) -> cec_swap_core::Error {
    cec_swap_core::Error::Adapter
}
fn digest(v: &[u8]) -> [u8; 32] {
    Sha256::digest(v).into()
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfirmationPolicy {
    pub confirmations: u32,
    pub max_tip_lag_seconds: u64,
    pub mtp_uncertainty_seconds: u64,
}
impl ConfirmationPolicy {
    pub fn local(confirmations: u32) -> Self {
        Self {
            confirmations,
            max_tip_lag_seconds: 7200,
            mtp_uncertainty_seconds: 0,
        }
    }
    pub fn digest(&self) -> [u8; 32] {
        let mut bytes = b"CEC-BTC-CONFIRMATION-POLICY-v1\0".to_vec();
        bytes.extend(self.confirmations.to_be_bytes());
        bytes.extend(self.max_tip_lag_seconds.to_be_bytes());
        bytes.extend(self.mtp_uncertainty_seconds.to_be_bytes());
        digest(&bytes)
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Preparation {
    intent: [u8; 32],
    action: Action,
    signer: SignerRef,
    unsigned: Transaction,
    fee: u64,
    spend: Option<SpendIntent>,
    replacement: Option<[u8; 32]>,
    completed: Option<PreparedEffect>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Recovery {
    agreement: [u8; 32],
    escrow: Escrow,
    policy: ConfirmationPolicy,
    state: ObservationState,
    funding: Option<Transaction>,
    funding_fee: u64,
    #[serde(default)]
    prepared: Vec<(Action, [u8; 32])>,
    #[serde(default)]
    plans: Vec<Preparation>,
}
/// Each party provides only its own signer, plus a separate encrypted recovery
/// journal. Quote-bound script keys and destinations are independently checked.
pub struct PairAdapter<C: NativeCecLeg> {
    pub native: C,
    pub rpc: CoreRpc,
    pub escrow: Escrow,
    pub signer: Option<SoftwareSigner>,
    pub signer_ref: SignerRef,
    pub funding_wallet: String,
    pub policy: ConfirmationPolicy,
    pub selected_fee: u64,
    pub minimum_sat_vbyte: u64,
    journal: EncryptedJournal,
    recovery: Recovery,
}
impl<C: NativeCecLeg> PairAdapter<C> {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        native: C,
        rpc: CoreRpc,
        escrow: Escrow,
        signer: Option<SoftwareSigner>,
        signer_ref: SignerRef,
        funding_wallet: String,
        confirmations: u32,
        directory: &FsPath,
        keyring: &FsPath,
        agreement: [u8; 32],
    ) -> cec_swap_core::Result<Self> {
        if confirmations == 0 {
            return Err(cec_swap_core::Error::Terms);
        };
        let recovery = Recovery {
            agreement,
            escrow: escrow.clone(),
            policy: ConfirmationPolicy::local(confirmations),
            state: ObservationState::default(),
            funding: None,
            funding_fee: 0,
            prepared: vec![],
            plans: vec![],
        };
        let journal = EncryptedJournal::create(
            directory,
            keyring,
            &serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::Adapter)?,
        )?;
        Ok(Self {
            native,
            rpc,
            escrow,
            signer,
            signer_ref,
            funding_wallet,
            policy: ConfirmationPolicy::local(confirmations),
            selected_fee: 1000,
            minimum_sat_vbyte: 1,
            journal,
            recovery,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        native: C,
        rpc: CoreRpc,
        escrow: Escrow,
        signer: Option<SoftwareSigner>,
        signer_ref: SignerRef,
        funding_wallet: String,
        confirmations: u32,
        directory: &FsPath,
        keyring: &FsPath,
    ) -> cec_swap_core::Result<Self> {
        if confirmations == 0 {
            return Err(cec_swap_core::Error::Terms);
        };
        let (journal, bytes) = EncryptedJournal::open(directory, keyring)?;
        let recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
        if recovery.escrow != escrow || recovery.policy.confirmations != confirmations {
            return Err(cec_swap_core::Error::Terms);
        };
        let restored_policy = recovery.policy.clone();
        Ok(Self {
            native,
            rpc,
            escrow,
            signer,
            signer_ref,
            funding_wallet,
            policy: restored_policy,
            selected_fee: 1000,
            minimum_sat_vbyte: 1,
            journal,
            recovery,
        })
    }
    fn commit(&mut self) -> cec_swap_core::Result<()> {
        self.journal.append(
            self.journal.sequence(),
            &serde_json::to_vec(&self.recovery).map_err(|_| cec_swap_core::Error::Adapter)?,
        )
    }
    fn check_agreement(&self, a: &Agreement) -> cec_swap_core::Result<()> {
        a.validate()?;
        if self.escrow != self.recovery.escrow || self.policy != self.recovery.policy {
            return Err(cec_swap_core::Error::Terms);
        };
        if self.policy.confirmations == 0
            || self.policy.max_tip_lag_seconds == 0
            || a.confirmation_policy != self.policy.digest()
            || a.fees.cec_payer != cec_swap_core::terms::Role::CecContributor
            || a.fees.external_payer != cec_swap_core::terms::Role::ExternalContributor
        {
            return Err(cec_swap_core::Error::Terms);
        };
        if a.digest()? != self.recovery.agreement
            || a.hashlock != self.escrow.hash
            || a.external_expiry != u64::from(self.escrow.expiry)
            || a.adapter_version != 1
            || a.external_gross > u64::MAX as u128
        {
            return Err(cec_swap_core::Error::Terms);
        };
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest)
            .block_hash()
            .to_byte_array();
        let script = self.escrow.witness_script().map_err(engine_error)?;
        if a.external
            != (ExternalNetwork::Bitcoin {
                genesis,
                script_template: digest(script.as_bytes()),
            })
        {
            return Err(cec_swap_core::Error::Network);
        };
        self.rpc.verify_network().map_err(engine_error)
    }
    fn spend_intent(
        &self,
        a: &Agreement,
        path: Path,
        fee: u64,
    ) -> cec_swap_core::Result<SpendIntent> {
        let outpoint = *self
            .recovery
            .state
            .replacements
            .last()
            .ok_or(cec_swap_core::Error::State)?;
        let (dest, cap) = match path {
            Path::Claim => (&a.external_claim_destination, a.fees.external_claim_max),
            Path::Refund => (&a.external_refund_destination, a.fees.external_refund_max),
        };
        Ok(SpendIntent {
            escrow: self.escrow.clone(),
            outpoint,
            gross_sats: a
                .external_gross
                .try_into()
                .map_err(|_| cec_swap_core::Error::Terms)?,
            destination: ScriptBuf::from_bytes(dest.clone()),
            fee_sats: fee,
            policy: FeePolicy {
                maximum_sats: cap.try_into().map_err(|_| cec_swap_core::Error::Fee)?,
                minimum_net_sats: if path == Path::Claim {
                    a.external_min_receive
                        .try_into()
                        .map_err(|_| cec_swap_core::Error::Fee)?
                } else {
                    330
                },
                minimum_sat_vbyte: self.minimum_sat_vbyte,
            },
            path,
        })
    }
    /// Reconcile canonical blocks, including spends missed while offline. On a
    /// reorg, walk back by actual block hashes; never delete secret knowledge.
    fn scan(&mut self, tip: u32) -> cec_swap_core::Result<()> {
        if let Some(mut cursor) = self.recovery.state.cursor.clone() {
            loop {
                if cursor.height <= tip {
                    let hash = self
                        .rpc
                        .call("getblockhash", &[cursor.height.to_string()], None)
                        .map_err(engine_error)?;
                    if hash.as_str() == Some(&cursor.hash.to_string()) {
                        break;
                    }
                };
                if cursor.height == 0 {
                    return Err(cec_swap_core::Error::Observation);
                };
                let header = self
                    .rpc
                    .call("getblockheader", &[cursor.hash.to_string()], None)
                    .map_err(engine_error)?;
                cursor = Cursor {
                    height: cursor.height - 1,
                    hash: BlockHash::from_str(
                        header["previousblockhash"]
                            .as_str()
                            .ok_or(cec_swap_core::Error::Observation)?,
                    )
                    .map_err(|_| cec_swap_core::Error::Observation)?,
                };
            }
            self.recovery.state.rewind(cursor);
        }
        let start = self
            .recovery
            .state
            .cursor
            .as_ref()
            .map_or(0, |c| c.height + 1);
        // Fail closed rather than scan an unbounded stale journal in one UI call.
        if tip.saturating_sub(start) > 10000 {
            return Err(cec_swap_core::Error::Stale);
        };
        for height in start..=tip {
            let hash = self
                .rpc
                .call("getblockhash", &[height.to_string()], None)
                .map_err(engine_error)?;
            let raw = self
                .rpc
                .call(
                    "getblock",
                    &[
                        hash.as_str()
                            .ok_or(cec_swap_core::Error::Observation)?
                            .into(),
                        "0".into(),
                    ],
                    None,
                )
                .map_err(engine_error)?;
            let block: bitcoin::Block = consensus::deserialize(
                &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                    .map_err(|_| cec_swap_core::Error::Observation)?,
            )
            .map_err(|_| cec_swap_core::Error::Observation)?;
            let old_public = self
                .recovery
                .state
                .public_claim
                .as_ref()
                .map(Transaction::compute_txid);
            self.recovery
                .state
                .scan_block(height, &block, &self.escrow)
                .map_err(engine_error)?;
            if self
                .recovery
                .state
                .public_claim
                .as_ref()
                .map(Transaction::compute_txid)
                != old_public
            {
                self.commit()?;
            }
        }
        self.commit()
    }
    fn verify_ancestor(
        &self,
        tip: BlockHash,
        tip_height: u32,
        ancestor: BlockHash,
        ancestor_height: u32,
    ) -> cec_swap_core::Result<()> {
        let depth = tip_height
            .checked_sub(ancestor_height)
            .ok_or(cec_swap_core::Error::Observation)?;
        if depth > 10000 {
            return Err(cec_swap_core::Error::Stale);
        };
        let mut hash = tip;
        for _ in 0..depth {
            let raw = self
                .rpc
                .call("getblockheader", &[hash.to_string(), "false".into()], None)
                .map_err(engine_error)?;
            let header: bitcoin::block::Header = consensus::deserialize(
                &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                    .map_err(|_| cec_swap_core::Error::Observation)?,
            )
            .map_err(|_| cec_swap_core::Error::Observation)?;
            if header.block_hash() != hash {
                return Err(cec_swap_core::Error::Observation);
            };
            hash = header.prev_blockhash;
        }
        if hash != ancestor {
            return Err(cec_swap_core::Error::Observation);
        };
        Ok(())
    }
    fn funding_fee(&self, tx: &Transaction) -> cec_swap_core::Result<u64> {
        let mut total = 0u64;
        for input in &tx.input {
            let raw = self
                .rpc
                .call(
                    "getrawtransaction",
                    &[input.previous_output.txid.to_string(), "false".into()],
                    None,
                )
                .map_err(engine_error)?;
            let parent: Transaction = consensus::deserialize(
                &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                    .map_err(|_| cec_swap_core::Error::Observation)?,
            )
            .map_err(|_| cec_swap_core::Error::Observation)?;
            let amount = parent
                .output
                .get(input.previous_output.vout as usize)
                .ok_or(cec_swap_core::Error::Observation)?
                .value
                .to_sat();
            total = total.checked_add(amount).ok_or(cec_swap_core::Error::Fee)?;
        }
        total
            .checked_sub(
                tx.output
                    .iter()
                    .try_fold(0u64, |v, o| v.checked_add(o.value.to_sat()))
                    .ok_or(cec_swap_core::Error::Fee)?,
            )
            .ok_or(cec_swap_core::Error::Fee)
    }
    /// The counterparty supplies the currently canonical funding transaction;
    /// a receipt alone does not qualify it. Observation verifies chain evidence.
    pub fn track_funding(&mut self, tx: Transaction, a: &Agreement) -> cec_swap_core::Result<()> {
        self.check_agreement(a)?;
        let script = self.escrow.script_pubkey().map_err(engine_error)?;
        let matches: Vec<_> = tx
            .output
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.script_pubkey == script && u128::from(o.value.to_sat()) == a.external_gross
            })
            .collect();
        if matches.len() != 1 {
            return Err(cec_swap_core::Error::Observation);
        };
        self.recovery.state.record_replacement(OutPoint {
            txid: tx.compute_txid(),
            vout: matches[0].0 as u32,
        });
        self.recovery.funding = Some(tx);
        self.commit()
    }
    /// Durable exact funding cursor is committed before any broadcaster sees bytes.
    /// Unknown broadcast outcomes are monitored and the same prepared payload is retried.
    pub fn stage_funding_submission(&mut self, e: &PreparedEffect) -> cec_swap_core::Result<()> {
        if e.action != Action::FundExternal
            || e.agreement_digest != self.recovery.agreement
            || e.payload_digest != digest(&e.payload)
            || !self
                .recovery
                .prepared
                .contains(&(e.action, e.payload_digest))
        {
            return Err(cec_swap_core::Error::Intent);
        };
        let tx: Transaction =
            consensus::deserialize(&e.payload).map_err(|_| cec_swap_core::Error::Intent)?;
        let script = self.escrow.script_pubkey().map_err(engine_error)?;
        let vout = tx
            .output
            .iter()
            .position(|o| o.script_pubkey == script)
            .ok_or(cec_swap_core::Error::Intent)?;
        self.recovery.state.record_replacement(OutPoint {
            txid: tx.compute_txid(),
            vout: vout as u32,
        });
        self.recovery.funding = Some(tx);
        self.recovery.funding_fee = e.fee.try_into().map_err(|_| cec_swap_core::Error::Fee)?;
        self.commit()
    }
    fn funding_unsigned(&self, a: &Agreement, fee: u64) -> cec_swap_core::Result<Transaction> {
        if u128::from(fee) > a.fees.external_funding_max {
            return Err(cec_swap_core::Error::Fee);
        };
        let list = self
            .rpc
            .call("listunspent", &["1".into()], Some(&self.funding_wallet))
            .map_err(engine_error)?;
        let locked = self
            .rpc
            .call("listlockunspent", &[], Some(&self.funding_wallet))
            .map_err(engine_error)?;
        let gross: u64 = a
            .external_gross
            .try_into()
            .map_err(|_| cec_swap_core::Error::Fee)?;
        let needed = gross
            .checked_add(fee)
            .and_then(|v| v.checked_add(330))
            .ok_or(cec_swap_core::Error::Fee)?;
        let mut coins = list
            .as_array()
            .ok_or(cec_swap_core::Error::Observation)?
            .clone();
        coins.sort_by_key(|v| format!("{}:{}", v["txid"], v["vout"]));
        let mut total = 0u64;
        let mut inputs = vec![];
        for coin in coins {
            if coin["spendable"] != true || coin["solvable"] != true {
                continue;
            };
            let id = coin["txid"]
                .as_str()
                .ok_or(cec_swap_core::Error::Observation)?;
            let vout: u32 = coin["vout"]
                .as_u64()
                .ok_or(cec_swap_core::Error::Observation)?
                .try_into()
                .map_err(|_| cec_swap_core::Error::Observation)?;
            if locked
                .as_array()
                .ok_or(cec_swap_core::Error::Observation)?
                .iter()
                .any(|v| v["txid"] == id && v["vout"].as_u64() == Some(u64::from(vout)))
            {
                continue;
            };
            let raw = self
                .rpc
                .call("getrawtransaction", &[id.into()], None)
                .map_err(engine_error)?;
            let tx: Transaction = consensus::deserialize(
                &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                    .map_err(|_| cec_swap_core::Error::Observation)?,
            )
            .map_err(|_| cec_swap_core::Error::Observation)?;
            let out = tx
                .output
                .get(vout as usize)
                .ok_or(cec_swap_core::Error::Observation)?;
            if !out.script_pubkey.is_p2wpkh() {
                continue;
            };
            let unspent = self
                .rpc
                .call(
                    "gettxout",
                    &[id.into(), vout.to_string(), "true".into()],
                    None,
                )
                .map_err(engine_error)?;
            if unspent.is_null() {
                continue;
            };
            total = total
                .checked_add(out.value.to_sat())
                .ok_or(cec_swap_core::Error::Fee)?;
            inputs.push(TxIn {
                previous_output: OutPoint {
                    txid: tx.compute_txid(),
                    vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xfffffffd),
                witness: Witness::new(),
            });
            if total >= needed {
                break;
            };
            if inputs.len() >= 16 {
                return Err(cec_swap_core::Error::Fee);
            };
        }
        if total < needed {
            return Err(cec_swap_core::Error::Fee);
        };
        let change = self
            .rpc
            .call(
                "getrawchangeaddress",
                &["bech32".into()],
                Some(&self.funding_wallet),
            )
            .map_err(engine_error)?;
        let address =
            bitcoin::Address::from_str(change.as_str().ok_or(cec_swap_core::Error::Observation)?)
                .map_err(|_| cec_swap_core::Error::Observation)?
                .require_network(Network::Regtest)
                .map_err(|_| cec_swap_core::Error::Network)?;
        Ok(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs,
            output: vec![
                TxOut {
                    value: Amount::from_sat(gross),
                    script_pubkey: self.escrow.script_pubkey().map_err(engine_error)?,
                },
                TxOut {
                    value: Amount::from_sat(total - gross - fee),
                    script_pubkey: address.script_pubkey(),
                },
            ],
        })
    }
    fn finish_plan(
        &mut self,
        index: usize,
        a: &Agreement,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        let plan = self.recovery.plans[index].clone();
        if plan.action == Action::ClaimExternal {
            let permit = permit.ok_or(cec_swap_core::Error::State)?;
            if permit.agreement_digest() != a.digest()? || permit.intent() != plan.intent {
                return Err(cec_swap_core::Error::Intent);
            };
            permit.check_disclosure_time()?;
        }
        if plan.action == Action::FundExternal {
            funding
                .ok_or(cec_swap_core::Error::State)?
                .check_funding_time()?;
        }
        if let Some(effect) = plan.completed {
            if let Some(p) = permit {
                p.check_disclosure_time()?
            };
            if let Some(p) = funding {
                p.check_funding_time()?
            };
            return Ok(effect);
        }
        let tx = if let Some(intent) = plan.spend {
            let mut psbt = intent.psbt().map_err(engine_error)?;
            self.signer
                .as_ref()
                .ok_or(cec_swap_core::Error::Signer)?
                .sign(&intent, &mut psbt)
                .map_err(engine_error)?;
            if intent.path == Path::Claim {
                finalize_authorized_claim(
                    &intent,
                    &psbt,
                    a.digest()?,
                    permit.ok_or(cec_swap_core::Error::State)?,
                )
                .map_err(engine_error)?
            } else {
                intent.finalize(&psbt, None).map_err(engine_error)?
            }
        } else {
            let locked = self
                .rpc
                .call("listlockunspent", &[], Some(&self.funding_wallet))
                .map_err(engine_error)?;
            let points:Vec<_>=plan.unsigned.input.iter().filter(|i|!locked.as_array().is_some_and(|v|v.iter().any(|p|p["txid"]==i.previous_output.txid.to_string() && p["vout"].as_u64()==Some(u64::from(i.previous_output.vout))))).map(|i|serde_json::json!({"txid":i.previous_output.txid.to_string(),"vout":i.previous_output.vout})).collect();
            if plan.replacement.is_none() && !points.is_empty() {
                self.rpc
                    .call(
                        "lockunspent",
                        &[
                            "false".into(),
                            serde_json::to_string(&points)
                                .map_err(|_| cec_swap_core::Error::Adapter)?,
                        ],
                        Some(&self.funding_wallet),
                    )
                    .map_err(engine_error)?;
            }
            let signed = self
                .rpc
                .call_funding(
                    "signrawtransactionwithwallet",
                    &[transaction_hex(&plan.unsigned)],
                    Some(&self.funding_wallet),
                    funding.ok_or(cec_swap_core::Error::State)?,
                )
                .map_err(engine_error)?;
            if signed["complete"] != true {
                return Err(cec_swap_core::Error::Signer);
            };
            let tx: Transaction = consensus::deserialize(
                &hex::decode(
                    signed["hex"]
                        .as_str()
                        .ok_or(cec_swap_core::Error::Adapter)?,
                )
                .map_err(|_| cec_swap_core::Error::Adapter)?,
            )
            .map_err(|_| cec_swap_core::Error::Adapter)?;
            let mut unsigned = tx.clone();
            for i in &mut unsigned.input {
                i.witness = Witness::new();
                i.script_sig = ScriptBuf::new()
            }
            if unsigned != plan.unsigned || self.funding_fee(&tx)? != plan.fee {
                return Err(cec_swap_core::Error::Intent);
            };
            tx
        };
        let payload = consensus::serialize(&tx);
        let approved = digest(&payload);
        let effect = PreparedEffect {
            action: plan.action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload,
            payload_digest: approved,
            signer: plan.signer,
            fee: u128::from(plan.fee),
            replacement_of: plan.replacement,
        };
        self.recovery.plans[index].completed = Some(effect.clone());
        self.recovery.prepared.push((plan.action, approved));
        self.commit()?;
        if let Some(p) = permit {
            p.check_disclosure_time()?
        };
        if let Some(p) = funding {
            p.check_funding_time()?
        };
        Ok(effect)
    }
    fn prepare_internal(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.check_agreement(a)?;
        if action == Action::FundExternal {
            let p = funding.ok_or(cec_swap_core::Error::State)?;
            if p.agreement_digest() != a.digest()? || p.intent() != intent || p.action() != action {
                return Err(cec_swap_core::Error::Intent);
            };
            p.check_funding_time()?;
        }
        if matches!(
            action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self
                .native
                .prepare_native(a, action, intent, signer, permit);
        };
        if signer != &self.signer_ref || signer.scheme != adapter::SignerScheme::BitcoinP2wshV1 {
            return Err(cec_swap_core::Error::Signer);
        };
        if let Some(index) = self.recovery.plans.iter().position(|p| p.intent == intent) {
            if self.recovery.plans[index].action != action
                || &self.recovery.plans[index].signer != signer
            {
                return Err(cec_swap_core::Error::Intent);
            };
            return self.finish_plan(index, a, permit, funding);
        }
        if self.recovery.plans.len() >= 64 {
            return Err(cec_swap_core::Error::Limit);
        };
        let (unsigned, spend) = if action == Action::FundExternal {
            if self
                .signer
                .as_ref()
                .is_none_or(|s| s.public_key() != self.escrow.refund_key)
            {
                return Err(cec_swap_core::Error::Signer);
            };
            if !self.recovery.state.replacements.is_empty() {
                return Err(cec_swap_core::Error::State);
            };
            (self.funding_unsigned(a, self.selected_fee)?, None)
        } else {
            let path = match action {
                Action::ClaimExternal => Path::Claim,
                Action::RefundExternal => Path::Refund,
                _ => return Err(cec_swap_core::Error::State),
            };
            let spend = self.spend_intent(a, path, self.selected_fee)?;
            (spend.transaction().map_err(engine_error)?, Some(spend))
        };
        if action == Action::ClaimExternal {
            self.recovery.state.secret_exposed = true;
        }
        self.recovery.plans.push(Preparation {
            intent,
            action,
            signer: signer.clone(),
            unsigned,
            fee: self.selected_fee,
            spend,
            replacement: None,
            completed: None,
        });
        self.commit()?;
        self.finish_plan(self.recovery.plans.len() - 1, a, permit, funding)
    }
    fn replacement_internal(
        &mut self,
        a: &Agreement,
        previous: &PreparedEffect,
        new_fee: u128,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.validate_effect(a, previous)?;
        if previous.action == Action::FundExternal {
            let p = funding.ok_or(cec_swap_core::Error::State)?;
            if p.agreement_digest() != a.digest()?
                || p.intent() != intent
                || p.action() != previous.action
            {
                return Err(cec_swap_core::Error::Intent);
            };
            p.check_funding_time()?;
        }
        if new_fee <= previous.fee || signer != &previous.signer {
            return Err(cec_swap_core::Error::Fee);
        };
        if let Some(index) = self.recovery.plans.iter().position(|p| p.intent == intent) {
            let p = &self.recovery.plans[index];
            if p.action != previous.action
                || &p.signer != signer
                || u128::from(p.fee) != new_fee
                || p.replacement != Some(previous.payload_digest)
            {
                return Err(cec_swap_core::Error::Intent);
            };
            return self.finish_plan(index, a, permit, funding);
        }
        if self.recovery.plans.len() >= 64 {
            return Err(cec_swap_core::Error::Limit);
        };
        let fee: u64 = new_fee.try_into().map_err(|_| cec_swap_core::Error::Fee)?;
        let (unsigned, spend) = if previous.action == Action::FundExternal {
            if new_fee > a.fees.external_funding_max {
                return Err(cec_swap_core::Error::Fee);
            };
            let mut tx: Transaction = consensus::deserialize(&previous.payload)
                .map_err(|_| cec_swap_core::Error::Intent)?;
            let script = self.escrow.script_pubkey().map_err(engine_error)?;
            let change = tx
                .output
                .iter()
                .position(|o| o.script_pubkey != script)
                .ok_or(cec_swap_core::Error::Fee)?;
            let address =
                bitcoin::Address::from_script(&tx.output[change].script_pubkey, Network::Regtest)
                    .map_err(|_| cec_swap_core::Error::Fee)?;
            if self
                .rpc
                .call(
                    "getaddressinfo",
                    &[address.to_string()],
                    Some(&self.funding_wallet),
                )
                .map_err(engine_error)?["ismine"]
                != true
            {
                return Err(cec_swap_core::Error::Signer);
            };
            let net = tx.output[change]
                .value
                .to_sat()
                .checked_sub(
                    fee.checked_sub(
                        previous
                            .fee
                            .try_into()
                            .map_err(|_| cec_swap_core::Error::Fee)?,
                    )
                    .ok_or(cec_swap_core::Error::Fee)?,
                )
                .ok_or(cec_swap_core::Error::Fee)?;
            if net < 330 {
                return Err(cec_swap_core::Error::Fee);
            };
            tx.output[change].value = Amount::from_sat(net);
            for input in &mut tx.input {
                input.script_sig = ScriptBuf::new();
                input.witness = Witness::new();
            }
            (tx, None)
        } else {
            let path = match previous.action {
                Action::ClaimExternal => Path::Claim,
                Action::RefundExternal => Path::Refund,
                _ => return Err(cec_swap_core::Error::Adapter),
            };
            let spend = self.spend_intent(a, path, fee)?;
            (spend.transaction().map_err(engine_error)?, Some(spend))
        };
        if previous.action == Action::ClaimExternal {
            self.recovery.state.secret_exposed = true;
        }
        self.recovery.plans.push(Preparation {
            intent,
            action: previous.action,
            signer: signer.clone(),
            unsigned,
            fee,
            spend,
            replacement: Some(previous.payload_digest),
            completed: None,
        });
        self.commit()?;
        let effect = self.finish_plan(self.recovery.plans.len() - 1, a, permit, funding)?;
        self.validate_effect(a, &effect)?;
        Ok(effect)
    }
    fn submit_internal(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
    ) -> cec_swap_core::Result<Receipt> {
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.submit_native(e, permit);
        };
        if !self
            .recovery
            .prepared
            .contains(&(e.action, e.payload_digest))
            || e.payload_digest != digest(&e.payload)
            || e.agreement_digest != self.recovery.agreement
        {
            return Err(cec_swap_core::Error::Intent);
        };
        let tx: Transaction =
            consensus::deserialize(&e.payload).map_err(|_| cec_swap_core::Error::Intent)?;
        if e.action == Action::FundExternal {
            let p = funding.ok_or(cec_swap_core::Error::State)?;
            if p.agreement_digest() != e.agreement_digest
                || p.action() != e.action
                || !self.recovery.plans.iter().any(|plan| {
                    plan.intent == p.intent()
                        && plan
                            .completed
                            .as_ref()
                            .is_some_and(|effect| effect.payload_digest == e.payload_digest)
                })
            {
                return Err(cec_swap_core::Error::Intent);
            };
            p.check_funding_time()?;
            self.stage_funding_submission(e)?;
        }
        if e.action == Action::ClaimExternal && !self.recovery.state.secret_exposed {
            return Err(cec_swap_core::Error::Persistence);
        };
        // Reconciliation before retry handles accepted calls whose responses were lost.
        let txid = tx.compute_txid().to_string();
        if self
            .rpc
            .call("getrawtransaction", &[txid.clone()], None)
            .is_err()
        {
            if e.action == Action::ClaimExternal {
                let p = permit.ok_or(cec_swap_core::Error::State)?;
                if p.agreement_digest() != e.agreement_digest
                    || !self.recovery.plans.iter().any(|plan| {
                        plan.intent == p.intent()
                            && plan
                                .completed
                                .as_ref()
                                .is_some_and(|effect| effect.payload_digest == e.payload_digest)
                    })
                {
                    return Err(cec_swap_core::Error::Intent);
                };
                self.rpc
                    .call_secret("sendrawtransaction", &[hex::encode(&e.payload)], None, p)
                    .map_err(engine_error)?;
            } else if e.action == Action::FundExternal {
                self.rpc
                    .call_funding(
                        "sendrawtransaction",
                        &[hex::encode(&e.payload)],
                        None,
                        funding.ok_or(cec_swap_core::Error::State)?,
                    )
                    .map_err(engine_error)?;
            } else {
                self.rpc
                    .call("sendrawtransaction", &[hex::encode(&e.payload)], None)
                    .map_err(engine_error)?;
            }
        }
        Ok(Receipt {
            locator: txid.into_bytes(),
            payload_digest: e.payload_digest,
        })
    }
}

impl<C: NativeCecLeg> ChainAdapter for PairAdapter<C> {
    fn external_network(&self) -> ExternalNetwork {
        ExternalNetwork::Bitcoin {
            genesis: bitcoin::blockdata::constants::genesis_block(Network::Regtest)
                .block_hash()
                .to_byte_array(),
            script_template: digest(
                self.escrow
                    .witness_script()
                    .expect("validated escrow")
                    .as_bytes(),
            ),
        }
    }
    fn validate_lock(&mut self, a: &Agreement, lock: &[u8]) -> cec_swap_core::Result<()> {
        self.check_agreement(a)?;
        self.native.validate_native_lock(a, lock)
    }
    fn version(&self) -> u32 {
        1
    }
    fn validate_artifacts(
        &mut self,
        a: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> cec_swap_core::Result<()> {
        self.check_agreement(a)?;
        self.native.validate_native_artifacts(a, claim, refund)
    }
    fn observe(&mut self, a: &Agreement) -> cec_swap_core::Result<Observation> {
        self.check_agreement(a)?;
        self.journal.check_current()?;
        let (cec, cec_cursor, common_now_latest, observed_at) = self.native.observe_native(a)?;
        let info = self
            .rpc
            .call("getblockchaininfo", &[], None)
            .map_err(engine_error)?;
        let tip: u32 = info["blocks"]
            .as_u64()
            .ok_or(cec_swap_core::Error::Observation)?
            .try_into()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        self.scan(tip)?;
        let cursor = self
            .recovery
            .state
            .cursor
            .clone()
            .ok_or(cec_swap_core::Error::Observation)?;
        if info["bestblockhash"].as_str() != Some(&cursor.hash.to_string()) {
            return Err(cec_swap_core::Error::Observation);
        };
        let header = self
            .rpc
            .call("getblockheader", &[cursor.hash.to_string()], None)
            .map_err(engine_error)?;
        let count = |height: u32| tip.checked_sub(height).map(|v| v + 1).unwrap_or(0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| cec_swap_core::Error::Observation)?
            .as_secs();
        let tip_time = header["time"]
            .as_u64()
            .ok_or(cec_swap_core::Error::Observation)?;
        if now > tip_time.saturating_add(self.policy.max_tip_lag_seconds) {
            return Err(cec_swap_core::Error::Stale);
        };
        let common_now_latest = common_now_latest.max(
            info["mediantime"]
                .as_u64()
                .ok_or(cec_swap_core::Error::Observation)?
                .checked_add(self.policy.mtp_uncertainty_seconds)
                .ok_or(cec_swap_core::Error::Deadline)?,
        );
        let required = self.policy.confirmations;
        let assurance = |n| Assurance::BitcoinConfirmations { count: n, required };
        let mut external = LegState::Unfunded;
        if let Some(spend) = &self.recovery.state.canonical_spend {
            external = match spend.path {
                Path::Claim => LegState::Claimed {
                    locator: spend.txid.to_string().into_bytes(),
                    assurance: assurance(count(spend.height)),
                },
                Path::Refund => LegState::Refunded {
                    locator: spend.txid.to_string().into_bytes(),
                    assurance: assurance(count(spend.height)),
                },
            };
        } else if let Some(point) = self.recovery.state.replacements.last().copied() {
            let result = self.rpc.call(
                "getrawtransaction",
                &[point.txid.to_string(), "true".into()],
                None,
            );
            let result = match result {
                Ok(v) => v,
                Err(Error::Funding) => serde_json::Value::Null,
                Err(e) => return Err(engine_error(e)),
            };
            let n = result["confirmations"].as_u64().unwrap_or(0);
            external = LegState::FundingPending {
                locator: point.to_string().into_bytes(),
            };
            let spending = self
                .rpc
                .call(
                    "gettxspendingprevout",
                    &[format!(
                        "[{{\"txid\":\"{}\",\"vout\":{}}}]",
                        point.txid, point.vout
                    )],
                    None,
                )
                .map_err(engine_error)?;
            let pending = spending
                .get(0)
                .and_then(|v| v["spendingtxid"].as_str())
                .map(str::to_owned);
            if let Some(id) = pending.as_ref() {
                let raw = self
                    .rpc
                    .call("getrawtransaction", &[id.clone()], None)
                    .map_err(engine_error)?;
                let tx: Transaction = consensus::deserialize(
                    &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                        .map_err(|_| cec_swap_core::Error::Observation)?,
                )
                .map_err(|_| cec_swap_core::Error::Observation)?;
                let claim = self
                    .recovery
                    .state
                    .learn_public_claim(&tx, &self.escrow)
                    .map_err(engine_error)?;
                external = if claim {
                    LegState::ClaimPending {
                        locator: id.as_bytes().to_vec(),
                    }
                } else {
                    LegState::RefundPending {
                        locator: id.as_bytes().to_vec(),
                    }
                };
                self.commit()?;
            }
            if pending.is_none() && n >= u64::from(self.policy.confirmations) {
                let blockhash = BlockHash::from_str(
                    result["blockhash"]
                        .as_str()
                        .ok_or(cec_swap_core::Error::Observation)?,
                )
                .map_err(|_| cec_swap_core::Error::Observation)?;
                let funding_header = self
                    .rpc
                    .call("getblockheader", &[blockhash.to_string()], None)
                    .map_err(engine_error)?;
                let height: u32 = funding_header["height"]
                    .as_u64()
                    .ok_or(cec_swap_core::Error::Observation)?
                    .try_into()
                    .map_err(|_| cec_swap_core::Error::Observation)?;
                self.verify_ancestor(cursor.hash, tip, blockhash, height)?;
                let canonical = self
                    .rpc
                    .call("getblockhash", &[height.to_string()], None)
                    .map_err(engine_error)?;
                let raw = self
                    .rpc
                    .call(
                        "getrawtransaction",
                        &[point.txid.to_string(), "false".into()],
                        None,
                    )
                    .map_err(engine_error)?;
                let tx = consensus::deserialize(
                    &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                        .map_err(|_| cec_swap_core::Error::Observation)?,
                )
                .map_err(|_| cec_swap_core::Error::Observation)?;
                let utxo = self
                    .rpc
                    .call(
                        "gettxout",
                        &[
                            point.txid.to_string(),
                            point.vout.to_string(),
                            "true".into(),
                        ],
                        None,
                    )
                    .map_err(engine_error)?;
                verify_funding(
                    &FundingEvidence {
                        network: Network::Regtest,
                        genesis: bitcoin::blockdata::constants::genesis_block(Network::Regtest)
                            .block_hash(),
                        tx,
                        vout: point.vout,
                        block_hash: blockhash,
                        block_height: height,
                        tip_height: tip,
                        canonical_block_hash: BlockHash::from_str(
                            canonical
                                .as_str()
                                .ok_or(cec_swap_core::Error::Observation)?,
                        )
                        .map_err(|_| cec_swap_core::Error::Observation)?,
                        unspent: !utxo.is_null(),
                        view_fresh: true,
                    },
                    point,
                    &self.escrow,
                    a.external_gross as u64,
                    self.policy.confirmations,
                )
                .map_err(engine_error)?;
                let raw_block = self
                    .rpc
                    .call("getblock", &[blockhash.to_string(), "0".into()], None)
                    .map_err(engine_error)?;
                let block: bitcoin::Block = consensus::deserialize(
                    &hex::decode(
                        raw_block
                            .as_str()
                            .ok_or(cec_swap_core::Error::Observation)?,
                    )
                    .map_err(|_| cec_swap_core::Error::Observation)?,
                )
                .map_err(|_| cec_swap_core::Error::Observation)?;
                if block.block_hash() != blockhash
                    || !block.check_merkle_root()
                    || !block.check_witness_commitment()
                    || !block
                        .txdata
                        .iter()
                        .any(|tx| tx.compute_txid() == point.txid)
                {
                    return Err(cec_swap_core::Error::Observation);
                };
                let canonical_confirmations = tip
                    .checked_sub(height)
                    .and_then(|v| v.checked_add(1))
                    .ok_or(cec_swap_core::Error::Observation)?;
                if u64::from(canonical_confirmations) != n {
                    return Err(cec_swap_core::Error::Observation);
                };
                external = LegState::Funded(FundedLeg {
                    agreement_digest: a.digest()?,
                    locator: point.to_string().into_bytes(),
                    assurance: assurance(n as u32),
                    block_hash: blockhash.to_byte_array(),
                    cec_branches: None,
                });
            }
        }
        if matches!(external, LegState::Funded(_))
            && refund_eligible(
                self.escrow.expiry,
                info["mediantime"]
                    .as_u64()
                    .ok_or(cec_swap_core::Error::Observation)?,
            )
        {
            external = LegState::RefundEligible;
        }
        let public_disclosure = self.recovery.state.learned_secret.and_then(|s| {
            self.recovery.state.public_claim.as_ref().map(|tx| {
                let raw = consensus::serialize(tx);
                PublicDisclosure {
                    secret: cec_swap_core::Secret::from_bytes(s),
                    evidence_digest: digest(&raw),
                    transaction: raw,
                }
            })
        });
        let final_tip = self
            .rpc
            .call("getblockchaininfo", &[], None)
            .map_err(engine_error)?;
        if final_tip["bestblockhash"] != info["bestblockhash"]
            || final_tip["blocks"] != info["blocks"]
        {
            return Err(cec_swap_core::Error::Observation);
        };
        Ok(Observation {
            agreement_digest: a.digest()?,
            cec,
            external,
            cec_cursor,
            external_cursor: adapter::Cursor {
                height: u64::from(tip),
                block_hash: cursor.hash.to_byte_array(),
                parent_hash: BlockHash::from_str(
                    header["previousblockhash"].as_str().unwrap_or(
                        "0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                )
                .map_err(|_| cec_swap_core::Error::Observation)?
                .to_byte_array(),
                native_time: info["mediantime"]
                    .as_u64()
                    .ok_or(cec_swap_core::Error::Observation)?,
                undo_digest: self.journal.head(),
            },
            common_now_latest,
            observed_at,
            public_disclosure,
            assumption_failures: vec![],
        })
    }
    fn prepare(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if matches!(action, Action::FundCec | Action::FundExternal) {
            return Err(cec_swap_core::Error::State);
        };
        self.prepare_internal(a, action, intent, signer, permit, None)
    }
    fn prepare_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if action == Action::FundCec {
            return self
                .native
                .prepare_native_with_funding_guard(a, action, intent, signer, permit);
        };
        if action != Action::FundExternal {
            return Err(cec_swap_core::Error::State);
        };
        self.prepare_internal(a, action, intent, signer, None, Some(permit))
    }
    fn prepare_replacement(
        &mut self,
        a: &Agreement,
        previous: &PreparedEffect,
        new_fee: u128,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if matches!(previous.action, Action::FundCec | Action::FundExternal) {
            return Err(cec_swap_core::Error::State);
        };
        self.replacement_internal(a, previous, new_fee, intent, signer, permit, None)
    }
    fn prepare_replacement_with_funding_guard(
        &mut self,
        a: &Agreement,
        previous: &PreparedEffect,
        new_fee: u128,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if previous.action != Action::FundExternal {
            return Err(cec_swap_core::Error::State);
        };
        self.replacement_internal(a, previous, new_fee, intent, signer, None, Some(permit))
    }
    fn validate_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> cec_swap_core::Result<()> {
        self.check_agreement(a)?;
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.validate_native_effect(a, e);
        };
        if e.agreement_digest != a.digest()?
            || e.adapter_version != 1
            || e.payload_digest != digest(&e.payload)
            || e.signer != self.signer_ref
        {
            return Err(cec_swap_core::Error::Intent);
        };
        let tx: Transaction =
            consensus::deserialize(&e.payload).map_err(|_| cec_swap_core::Error::Intent)?;
        if e.action == Action::FundExternal {
            let script = self.escrow.script_pubkey().map_err(engine_error)?;
            if tx
                .output
                .iter()
                .filter(|o| {
                    o.script_pubkey == script && u128::from(o.value.to_sat()) == a.external_gross
                })
                .count()
                != 1
                || tx.input.iter().any(|i| i.sequence.0 >= 0xfffffffe)
                || e.fee > a.fees.external_funding_max
                || u128::from(self.funding_fee(&tx)?) != e.fee
            {
                return Err(cec_swap_core::Error::Intent);
            };
        } else {
            let path = if e.action == Action::ClaimExternal {
                Path::Claim
            } else if e.action == Action::RefundExternal {
                Path::Refund
            } else {
                return Err(cec_swap_core::Error::State);
            };
            let intent = self.spend_intent(
                a,
                path,
                e.fee.try_into().map_err(|_| cec_swap_core::Error::Fee)?,
            )?;
            let mut unsigned = tx.clone();
            for i in &mut unsigned.input {
                i.witness = Witness::new()
            }
            if unsigned != intent.transaction().map_err(engine_error)? {
                return Err(cec_swap_core::Error::Intent);
            };
            let items: Vec<_> = tx.input[0].witness.iter().collect();
            let sig = bitcoin::ecdsa::Signature::from_slice(
                items.first().ok_or(cec_swap_core::Error::Intent)?,
            )
            .map_err(|_| cec_swap_core::Error::Intent)?;
            let mut psbt: Psbt = intent.psbt().map_err(engine_error)?;
            psbt.inputs[0].partial_sigs.insert(
                match path {
                    Path::Claim => self.escrow.claim_key,
                    Path::Refund => self.escrow.refund_key,
                },
                sig,
            );
            let rebuilt = intent
                .finalize(
                    &psbt,
                    if path == Path::Claim {
                        items.get(1).copied()
                    } else {
                        None
                    },
                )
                .map_err(engine_error)?;
            if rebuilt != tx {
                return Err(cec_swap_core::Error::Intent);
            };
        }
        Ok(())
    }
    fn confirmed_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        o: &Observation,
    ) -> cec_swap_core::Result<Option<Receipt>> {
        self.check_agreement(a)?;
        if o.agreement_digest != a.digest()? || e.agreement_digest != o.agreement_digest {
            return Err(cec_swap_core::Error::Intent);
        }
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.confirmed_native_effect(a, e, &o.cec);
        }
        self.journal.check_current()?;
        self.validate_effect(a, e)?;
        // Only an exact completed preparation retained by this adapter can be
        // acknowledged. A txid alone does not bind witness bytes or fee intent.
        if !self.recovery.plans.iter().any(|p| {
            p.completed.as_ref().is_some_and(|saved| {
                saved.action == e.action
                    && saved.agreement_digest == e.agreement_digest
                    && saved.payload == e.payload
                    && saved.payload_digest == e.payload_digest
                    && saved.adapter_version == e.adapter_version
                    && saved.signer == e.signer
                    && saved.fee == e.fee
                    && saved.replacement_of == e.replacement_of
            })
        }) {
            return Ok(None);
        }
        let tx: Transaction =
            consensus::deserialize(&e.payload).map_err(|_| cec_swap_core::Error::Intent)?;
        let txid = tx.compute_txid().to_string();
        let (assurance, funding_block, terminal_spend) = match (&e.action, &o.external) {
            (Action::FundExternal, LegState::Funded(f)) => {
                let script = self.escrow.script_pubkey().map_err(engine_error)?;
                let vout = tx
                    .output
                    .iter()
                    .position(|v| {
                        v.script_pubkey == script
                            && u128::from(v.value.to_sat()) == a.external_gross
                    })
                    .ok_or(cec_swap_core::Error::Intent)?;
                if f.locator != format!("{txid}:{vout}").into_bytes()
                    || f.agreement_digest != o.agreement_digest
                {
                    return Ok(None);
                }
                (&f.assurance, Some(f.block_hash), None)
            }
            (Action::FundExternal, LegState::Claimed { locator, assurance })
            | (Action::FundExternal, LegState::Refunded { locator, assurance }) => {
                let path = if matches!(o.external, LegState::Claimed { .. }) {
                    Path::Claim
                } else {
                    Path::Refund
                };
                let Some(spend) = self.recovery.state.canonical_spend.clone() else {
                    return Ok(None);
                };
                if spend.txid.to_string().as_bytes() != locator || spend.path != path {
                    return Ok(None);
                };
                (assurance, None, Some(spend))
            }
            (Action::ClaimExternal, LegState::Claimed { locator, assurance })
            | (Action::RefundExternal, LegState::Refunded { locator, assurance }) => {
                if locator != txid.as_bytes() {
                    return Ok(None);
                }
                (assurance, None, None)
            }
            _ => return Ok(None),
        };
        let observed_count = match assurance {
            Assurance::BitcoinConfirmations { count, required }
                if *required == self.policy.confirmations && count >= required =>
            {
                *count
            }
            _ => return Ok(None),
        };
        let initial = self
            .rpc
            .call("getblockchaininfo", &[], None)
            .map_err(engine_error)?;
        let tip: u32 = initial["blocks"]
            .as_u64()
            .ok_or(cec_swap_core::Error::Observation)?
            .try_into()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let tip_hash = BlockHash::from_str(
            initial["bestblockhash"]
                .as_str()
                .ok_or(cec_swap_core::Error::Observation)?,
        )
        .map_err(|_| cec_swap_core::Error::Observation)?;
        if u64::from(tip) != o.external_cursor.height
            || tip_hash.to_byte_array() != o.external_cursor.block_hash
            || initial["mediantime"].as_u64() != Some(o.external_cursor.native_time)
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let found = self
            .rpc
            .call("getrawtransaction", &[txid.clone(), "true".into()], None)
            .map_err(engine_error)?;
        let original_count: u32 = found["confirmations"]
            .as_u64()
            .unwrap_or(0)
            .try_into()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        if original_count < self.policy.confirmations
            || (terminal_spend.is_none() && original_count != observed_count)
        {
            return Ok(None);
        };
        let raw = hex::decode(
            found["hex"]
                .as_str()
                .ok_or(cec_swap_core::Error::Observation)?,
        )
        .map_err(|_| cec_swap_core::Error::Observation)?;
        if raw != e.payload {
            return Ok(None);
        }
        let block_hash = BlockHash::from_str(
            found["blockhash"]
                .as_str()
                .ok_or(cec_swap_core::Error::Observation)?,
        )
        .map_err(|_| cec_swap_core::Error::Observation)?;
        if funding_block.is_some_and(|h| h != block_hash.to_byte_array()) {
            return Ok(None);
        }
        let header = self
            .rpc
            .call("getblockheader", &[block_hash.to_string()], None)
            .map_err(engine_error)?;
        let height: u32 = header["height"]
            .as_u64()
            .ok_or(cec_swap_core::Error::Observation)?
            .try_into()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        if tip.checked_sub(height).and_then(|n| n.checked_add(1)) != Some(original_count) {
            return Ok(None);
        }
        self.verify_ancestor(tip_hash, tip, block_hash, height)?;
        let raw_block = self
            .rpc
            .call("getblock", &[block_hash.to_string(), "0".into()], None)
            .map_err(engine_error)?;
        let block: bitcoin::Block = consensus::deserialize(
            &hex::decode(
                raw_block
                    .as_str()
                    .ok_or(cec_swap_core::Error::Observation)?,
            )
            .map_err(|_| cec_swap_core::Error::Observation)?,
        )
        .map_err(|_| cec_swap_core::Error::Observation)?;
        if block.block_hash() != block_hash
            || !block.check_merkle_root()
            || !block.check_witness_commitment()
            || !block
                .txdata
                .iter()
                .any(|t| consensus::serialize(t) == e.payload)
        {
            return Ok(None);
        }
        if let Some(spend) = terminal_spend {
            if tip.checked_sub(spend.height).and_then(|n| n.checked_add(1)) != Some(observed_count)
            {
                return Ok(None);
            };
            self.verify_ancestor(tip_hash, tip, spend.block_hash, spend.height)?;
            let raw = self
                .rpc
                .call(
                    "getblock",
                    &[spend.block_hash.to_string(), "0".into()],
                    None,
                )
                .map_err(engine_error)?;
            let spent: bitcoin::Block = consensus::deserialize(
                &hex::decode(raw.as_str().ok_or(cec_swap_core::Error::Observation)?)
                    .map_err(|_| cec_swap_core::Error::Observation)?,
            )
            .map_err(|_| cec_swap_core::Error::Observation)?;
            let script = self.escrow.script_pubkey().map_err(engine_error)?;
            let vout = tx
                .output
                .iter()
                .position(|o| {
                    o.script_pubkey == script && u128::from(o.value.to_sat()) == a.external_gross
                })
                .ok_or(cec_swap_core::Error::Intent)?;
            let point = OutPoint {
                txid: tx.compute_txid(),
                vout: vout as u32,
            };
            if spent.block_hash() != spend.block_hash
                || !spent.check_merkle_root()
                || !spent.check_witness_commitment()
                || !spent.txdata.iter().any(|t| {
                    t.compute_txid() == spend.txid
                        && t.input.iter().any(|i| i.previous_output == point)
                })
            {
                return Ok(None);
            };
        }
        let final_tip = self
            .rpc
            .call("getblockchaininfo", &[], None)
            .map_err(engine_error)?;
        if final_tip["bestblockhash"] != initial["bestblockhash"]
            || final_tip["blocks"] != initial["blocks"]
        {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(Some(Receipt {
            locator: txid.into_bytes(),
            payload_digest: e.payload_digest,
        }))
    }
    fn submit(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        if matches!(e.action, Action::FundCec | Action::FundExternal) {
            return Err(cec_swap_core::Error::State);
        };
        self.submit_internal(e, permit, None)
    }
    fn submit_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<Receipt> {
        if e.action == Action::FundCec {
            return self.native.submit_native_with_funding_guard(e, permit);
        };
        if e.action != Action::FundExternal {
            return Err(cec_swap_core::Error::State);
        };
        self.submit_internal(e, None, Some(permit))
    }
}
