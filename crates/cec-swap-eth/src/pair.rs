//! Actual local EVM leg composed with the independently verifying native CEC leg.
//! Public signing/broadcast remains disabled; synthetic assurance is explicit.
use crate::*;
use cec_swap_base::BaseRpc;
use cec_swap_core::{
    Secret,
    adapter::{
        self, Action, Assurance, ChainAdapter, Cursor, ExposurePermit, ExternalResolution,
        FundedLeg, FundingPermit, LegState, NativeCecLeg, Observation, PreparedEffect,
        PublicDisclosure, SignerRef, SignerScheme, WithdrawalState,
    },
    store::EncryptedJournal,
    terms::{Agreement, ExternalNetwork},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;
#[derive(Clone, Serialize, Deserialize)]
struct Preparation {
    intent: Hash,
    action: Action,
    plan: TransactionPlan,
    input: Vec<u8>,
    signed: Option<PreparedEffect>,
    replacement_of: Option<Hash>,
    #[serde(default)]
    broadcast_attempted: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    agreement: Hash,
    funding: Option<Hash>,
    funding_proven: bool,
    nonces: NonceBook,
    scan_start: u64,
    disclosure: Option<PublicDisclosure>,
    prepared: BTreeMap<String, Preparation>,
    identity: Identity,
    terms: Terms,
    signer: SignerRef,
    signer_address: Address,
    signer_nonce_origin: u64,
}
#[cfg(feature = "local-fault-tests")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LocalFault {
    BeforeSign,
    AfterSignedPersistence,
    BeforeBroadcast,
    AfterBroadcast,
}
pub struct PairAdapter<C: NativeCecLeg> {
    pub native: C,
    pub rpc: LocalRpc,
    pub identity: Identity,
    pub terms: Terms,
    pub signer: SignerRef,
    pub signer_address: Address,
    /// Additional explicit reserve; signed recovery gas budgets are reserved separately.
    pub emergency_reserve: u128,
    signer_key: Option<Secret>,
    pub finality_policy: FinalityPolicy,
    #[cfg(feature = "local-fault-tests")]
    fail_next: Option<LocalFault>,
    journal: EncryptedJournal,
    recovery: Recovery,
    durable_payload: Zeroizing<Vec<u8>>,
}
impl<C: NativeCecLeg> PairAdapter<C> {
    pub fn set_signer_key(&mut self, key: Secret) -> cec_swap_core::Result<()> {
        if cec_swap_base::transaction::address_for_key(key.as_bytes()).map_err(adapter_error)?
            != self.signer_address
        {
            return Err(cec_swap_core::Error::Signer);
        }
        self.signer_check(&self.signer)?;
        self.signer_key = Some(key);
        Ok(())
    }
    /// Caller must put these private bytes directly into an encrypted bundle.
    pub fn recovery_bytes(&self) -> cec_swap_core::Result<Vec<u8>> {
        self.journal.check_current()?;
        serde_json::to_vec(&self.recovery).map_err(|_| cec_swap_core::Error::Adapter)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        native: C,
        rpc: LocalRpc,
        identity: Identity,
        terms: Terms,
        signer: SignerRef,
        signer_address: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
        agreement: Hash,
        bytes: &[u8],
    ) -> cec_swap_core::Result<Self> {
        validate_recovery(bytes, &identity, &terms, &signer, signer_address, agreement)?;
        identity.permit_write()?;
        let journal = EncryptedJournal::create(directory, keyring, bytes)?;
        let durable_payload = Zeroizing::new(bytes.to_vec());
        let recovery = serde_json::from_slice(bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
        Ok(Self {
            native,
            rpc,
            identity,
            terms,
            signer,
            signer_address,
            emergency_reserve,
            signer_key: None,
            finality_policy: FinalityPolicy::default(),
            journal,
            recovery,
            durable_payload,
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
        })
    }
    pub fn external_accounting(&self) -> cec_swap_core::Result<Accounting> {
        let head = self.rpc.finalized().map_err(adapter_error)?;
        let a = accounting_at(&self.rpc, &self.identity, head.hash)?;
        if self
            .rpc
            .canonical_header(head.number)
            .map_err(adapter_error)?
            != head
        {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(a)
    }
    fn eoa_check(&self, h: Hash) -> cec_swap_core::Result<()> {
        if !self
            .rpc
            .code(self.signer_address, h)
            .map_err(adapter_error)?
            .is_empty()
        {
            return Err(cec_swap_core::Error::Signer);
        }
        Ok(())
    }
    fn recovery_reserve(&self, a: &Agreement, action: Action) -> cec_swap_core::Result<u128> {
        let future = match action {
            Action::FundExternal => a
                .fees
                .external_claim_max
                .max(a.fees.external_refund_max)
                .checked_add(a.fees.external_withdrawal_max),
            Action::ClaimExternal | Action::RefundExternal => Some(a.fees.external_withdrawal_max),
            Action::WithdrawExternal { .. } => Some(0),
            _ => return Err(cec_swap_core::Error::State),
        }
        .ok_or(cec_swap_core::Error::Fee)?;
        self.emergency_reserve
            .checked_add(future)
            .ok_or(cec_swap_core::Error::Fee)
    }
    /// Rebuild outstanding reservation from retained exact operations on each
    /// reconciliation. A removed receipt restores its reservation; mined gas/value
    /// are already reflected in the pinned balance and are not counted twice.
    fn check_account_pool(&self) -> cec_swap_core::Result<()> {
        let pool = self.call("txpool_content", json!([]))?;
        for kind in ["pending", "queued"] {
            let accounts = pool[kind]
                .as_object()
                .ok_or(cec_swap_core::Error::Observation)?;
            for (account, nonces) in accounts {
                if account.to_lowercase() != hx(&self.signer_address) {
                    continue;
                }
                let nonces = nonces
                    .as_object()
                    .ok_or(cec_swap_core::Error::Observation)?;
                if nonces.len() > 4096 {
                    return Err(cec_swap_core::Error::Limit);
                }
                for tx in nonces.values() {
                    let hash = hh(&tx["hash"])?;
                    let own = self
                        .recovery
                        .prepared
                        .values()
                        .find(|p| {
                            p.signed
                                .as_ref()
                                .is_some_and(|e| code_hash(&e.payload) == hash)
                        })
                        .ok_or(cec_swap_core::Error::NonceConflict)?;
                    if raw(&tx["from"])? != self.signer_address
                        || raw(&tx["to"])? != own.plan.to
                        || raw(&tx["input"])? != own.input
                        || quantity(&tx["value"])? != own.plan.value
                        || quantity(&tx["nonce"])? != own.plan.nonce as u128
                    {
                        return Err(cec_swap_core::Error::Observation);
                    }
                }
            }
        }
        Ok(())
    }
    fn reconcile_nonces(&mut self, head: &Header) -> cec_swap_core::Result<()> {
        self.check_account_pool()?;
        let mut pending = BTreeMap::<u64, TransactionPlan>::new();
        let mut consumed = std::collections::BTreeSet::new();
        let mut public_pending = std::collections::BTreeSet::new();
        let canonical_nonce: u64 = quantity(&self.call(
            "eth_getTransactionCount",
            json!([hx(&self.signer_address), at(head.hash)]),
        )?)?
        .try_into()
        .map_err(|_| cec_swap_core::Error::Adapter)?;
        let pending_nonce: u64 = quantity(&self.call(
            "eth_getTransactionCount",
            json!([hx(&self.signer_address), "pending"]),
        )?)?
        .try_into()
        .map_err(|_| cec_swap_core::Error::Adapter)?;
        if canonical_nonce < self.recovery.signer_nonce_origin
            || canonical_nonce - self.recovery.signer_nonce_origin > 8192
            || pending_nonce < canonical_nonce
            || pending_nonce - canonical_nonce > 8192
        {
            return Err(cec_swap_core::Error::NonceConflict);
        }
        for p in self.recovery.prepared.values() {
            if let Some(e) = &p.signed {
                let tx = code_hash(&e.payload);
                let v = self.call("eth_getTransactionReceipt", json!([hx(&tx)]))?;
                if !v.is_null() {
                    let r = canonical_receipt(&self.rpc, tx, head, &self.finality_policy)?;
                    let _ = r;
                    consumed.insert(p.plan.nonce);
                } else {
                    let known = self.call("eth_getTransactionByHash", json!([hx(&tx)]))?;
                    if !known.is_null() {
                        if hh(&known["hash"])? != tx
                            || quantity(&known["nonce"])? != p.plan.nonce as u128
                            || raw(&known["from"])? != self.signer_address
                            || raw(&known["to"])? != p.plan.to
                            || raw(&known["input"])? != p.input
                            || quantity(&known["value"])? != p.plan.value
                        {
                            return Err(cec_swap_core::Error::Observation);
                        }
                        public_pending.insert(p.plan.nonce);
                    }
                }
            }
            pending
                .entry(p.plan.nonce)
                .and_modify(|old| {
                    if p.plan.max_fee > old.max_fee {
                        *old = p.plan.clone();
                    }
                })
                .or_insert_with(|| p.plan.clone());
        }
        if (self.recovery.signer_nonce_origin..canonical_nonce).any(|n| !consumed.contains(&n))
            || (canonical_nonce..pending_nonce).any(|n| !public_pending.contains(&n))
        {
            return Err(cec_swap_core::Error::NonceConflict);
        }
        pending.retain(|nonce, _| !consumed.contains(nonce));
        self.recovery.nonces.pending = pending;
        self.commit()
    }
    fn resolution_state(&mut self, state: u8, head: &Header) -> cec_swap_core::Result<LegState> {
        let resolution_tx = self.terminal_receipt(state, head)?;
        let beneficiary = if state == 2 {
            self.terms.recipient
        } else {
            self.terms.refund_recipient
        };
        let resolution = if state == 2 {
            ExternalResolution::Claim
        } else {
            ExternalResolution::Refund
        };
        let credit = contract_number(
            &self.rpc,
            &self.identity,
            "credits(bytes32)",
            &[self.id()],
            head.hash,
        )?;
        let topic = code_hash(b"Withdrawn(bytes32,address,address,uint256)");
        let events=self.call("eth_getLogs",json!([{"address":hx(&self.identity.escrow),"fromBlock":format!("0x{:x}",self.recovery.scan_start),"toBlock":format!("0x{:x}",head.number),"topics":[hx(&topic),hx(&self.id())]}]))?;
        let logs = events.as_array().ok_or(cec_swap_core::Error::Observation)?;
        if credit == 0 {
            if logs.len() != 1 || logs[0]["removed"].as_bool() == Some(true) {
                return Err(cec_swap_core::Error::Observation);
            }
            let tx = hh(&logs[0]["transactionHash"])?;
            let receipt = canonical_receipt(&self.rpc, tx, head, &self.finality_policy)?;
            if !receipt.success
                || receipt
                    .logs
                    .iter()
                    .filter(|l| {
                        l.address == self.identity.escrow
                            && l.topics.len() == 4
                            && l.topics[0] == topic
                            && l.topics[1] == self.id()
                            && l.topics[2] == addr(beneficiary)
                            && l.topics[3][..12] == [0; 12]
                            && l.topics[3][12..] != [0; 20]
                            && l.data == word(self.terms.amount)
                    })
                    .count()
                    != 1
            {
                return Err(cec_swap_core::Error::Observation);
            }
            return Ok(if state == 2 {
                LegState::Claimed {
                    locator: tx.to_vec(),
                    assurance: Assurance::LocalDevelopment,
                }
            } else {
                LegState::Refunded {
                    locator: tx.to_vec(),
                    assurance: Assurance::LocalDevelopment,
                }
            });
        }
        if credit != self.terms.amount || !logs.is_empty() {
            return Err(cec_swap_core::Error::Observation);
        }
        let mut withdrawal = WithdrawalState::Unpaid;
        let mut attempts: Vec<_> = self
            .recovery
            .prepared
            .values()
            .filter(|p| {
                matches!(p.action, Action::WithdrawExternal { .. }) && p.broadcast_attempted
            })
            .collect();
        attempts.sort_by_key(|p| (p.plan.nonce, p.plan.max_fee));
        // Only the latest nonce is the current operation. If an older fee
        // replacement at that nonce mined, a later unmined alternative cannot
        // override its canonical failed outcome or strand alternate recovery.
        if let Some(latest) = attempts.last() {
            let nonce = latest.plan.nonce;
            if let Some(e) = &latest.signed {
                withdrawal = WithdrawalState::Pending {
                    locator: code_hash(&e.payload).to_vec(),
                };
            }
            for p in attempts.iter().filter(|p| p.plan.nonce == nonce) {
                let Some(e) = &p.signed else { continue };
                let tx = code_hash(&e.payload);
                let v = self.call("eth_getTransactionReceipt", json!([hx(&tx)]))?;
                if v.is_null() {
                    continue;
                }
                let r = canonical_receipt(&self.rpc, tx, head, &self.finality_policy)?;
                if r.success {
                    return Err(cec_swap_core::Error::Observation);
                }
                withdrawal = WithdrawalState::Failed {
                    locator: tx.to_vec(),
                };
                break;
            }
        }
        Ok(LegState::WithdrawalCredit {
            locator: resolution_tx.to_vec(),
            assurance: Assurance::LocalDevelopment,
            beneficiary,
            amount: credit,
            resolution,
            withdrawal,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        native: C,
        rpc: LocalRpc,
        identity: Identity,
        terms: Terms,
        signer: SignerRef,
        signer_address: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
        agreement: Hash,
    ) -> cec_swap_core::Result<Self> {
        identity.permit_write()?;
        let head = rpc.finalized().map_err(adapter_error)?;
        verify_identity(&rpc, &identity, head.hash)?;
        if signer.scheme != SignerScheme::EvmTransaction
            || signer.provider != "local-eth-software"
            || signer.key_reference.to_lowercase() != hx(&signer_address)
            || !rpc
                .code(signer_address, head.hash)
                .map_err(adapter_error)?
                .is_empty()
        {
            return Err(cec_swap_core::Error::Signer);
        }
        let origin = quantity(
            &rpc.call(
                "eth_getTransactionCount",
                json!([hx(&signer_address), at(head.hash)]),
            )
            .map_err(adapter_error)?,
        )?;
        if origin != 0 {
            return Err(cec_swap_core::Error::NonceConflict);
        }
        let pool = rpc
            .call("txpool_content", json!([]))
            .map_err(adapter_error)?;
        for kind in ["pending", "queued"] {
            let accounts = pool[kind]
                .as_object()
                .ok_or(cec_swap_core::Error::Observation)?;
            for (account, nonces) in accounts {
                if account.to_lowercase() == hx(&signer_address)
                    && !nonces
                        .as_object()
                        .ok_or(cec_swap_core::Error::Observation)?
                        .is_empty()
                {
                    return Err(cec_swap_core::Error::NonceConflict);
                }
            }
        }
        let recovery = Recovery {
            agreement,
            funding: None,
            funding_proven: false,
            nonces: NonceBook::default(),
            scan_start: head.number,
            disclosure: None,
            prepared: BTreeMap::new(),
            identity: identity.clone(),
            terms: terms.clone(),
            signer: signer.clone(),
            signer_address,
            signer_nonce_origin: 0,
        };
        let durable_payload = Zeroizing::new(
            serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::Adapter)?,
        );
        let journal = EncryptedJournal::create(directory, keyring, &durable_payload)?;
        Ok(Self {
            native,
            rpc,
            identity,
            terms,
            signer,
            signer_address,
            emergency_reserve,
            signer_key: None,
            finality_policy: FinalityPolicy {
                maximum_head_age: 60,
                maximum_ancestry: 8192,
                synthetic_local: true,
            },
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
            journal,
            recovery,
            durable_payload,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        native: C,
        rpc: LocalRpc,
        identity: Identity,
        terms: Terms,
        signer: SignerRef,
        signer_address: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
    ) -> cec_swap_core::Result<Self> {
        identity.permit_write()?;
        let (journal, bytes) = EncryptedJournal::open(directory, keyring)?;
        let durable_payload = Zeroizing::new(bytes.to_vec());
        let recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
        validate_recovery(
            &bytes,
            &identity,
            &terms,
            &signer,
            signer_address,
            recovery.agreement,
        )?;
        if recovery.identity != identity
            || recovery.terms != terms
            || recovery.signer != signer
            || recovery.signer_address != signer_address
        {
            return Err(cec_swap_core::Error::Terms);
        }
        Ok(Self {
            native,
            rpc,
            identity,
            terms,
            signer,
            signer_address,
            emergency_reserve,
            signer_key: None,
            finality_policy: FinalityPolicy {
                maximum_head_age: 60,
                maximum_ancestry: 8192,
                synthetic_local: true,
            },
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
            journal,
            recovery,
            durable_payload,
        })
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn inject_fault(&mut self, fault: LocalFault) {
        self.fail_next = Some(fault);
    }
    #[cfg(feature = "local-fault-tests")]
    fn fault(&mut self, point: LocalFault) -> cec_swap_core::Result<()> {
        if self.fail_next == Some(point) {
            self.fail_next = None;
            return Err(cec_swap_core::Error::Io);
        }
        Ok(())
    }
    pub fn track_funding(&mut self, transaction: Hash) -> cec_swap_core::Result<()> {
        let head = self.rpc.finalized().map_err(adapter_error)?;
        verify_funding_at(
            &self.rpc,
            &self.identity,
            &self.terms,
            transaction,
            &self.finality_policy,
            &head,
            head.timestamp,
        )?;
        self.recovery.funding = Some(transaction);
        self.recovery.funding_proven = true;
        self.commit()
    }
    fn funding_guard(
        &self,
        action: Action,
        intent: Hash,
        permit: Option<&FundingPermit>,
        fixture: bool,
    ) -> cec_swap_core::Result<()> {
        if action == Action::FundExternal {
            #[cfg(feature = "local-fault-tests")]
            if fixture {
                return Ok(());
            }
            let _ = fixture;
            let p = permit.ok_or(cec_swap_core::Error::State)?;
            if p.action() != action
                || p.intent() != intent
                || p.agreement_digest() != self.recovery.agreement
            {
                return Err(cec_swap_core::Error::Terms);
            }
            p.check_funding_time()?;
        }
        Ok(())
    }
    /// Deliberate adapter-only fixture bypass, excluded from production builds.
    #[cfg(feature = "local-fault-tests")]
    pub fn prepare_fixture_funding(
        &mut self,
        a: &Agreement,
        intent: Hash,
        signer: &SignerRef,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.prepare_impl(a, Action::FundExternal, intent, signer, None, None, true)
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn submit_fixture_funding(
        &mut self,
        e: &PreparedEffect,
    ) -> cec_swap_core::Result<adapter::Receipt> {
        if e.action != Action::FundExternal {
            return Err(cec_swap_core::Error::State);
        }
        self.submit_impl(e, None, None, true)
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn prepare_fixture_replacement(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        fee: u128,
        intent: Hash,
        signer: &SignerRef,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if e.action != Action::FundExternal {
            return Err(cec_swap_core::Error::State);
        }
        self.prepare_replacement_impl(a, e, fee, intent, signer, None, None, true)
    }
    fn disclosure_guard(
        &self,
        action: Action,
        intent: Hash,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<()> {
        if action == Action::ClaimExternal {
            let p = permit.ok_or(cec_swap_core::Error::State)?;
            if p.intent() != intent
                || p.agreement_digest() != self.recovery.agreement
                || hash_secret(p.secret()).map_err(adapter_error)? != self.terms.hashlock
            {
                return Err(cec_swap_core::Error::Terms);
            }
            p.check_disclosure_time()?;
        }
        Ok(())
    }
    fn sign_preparation(
        &mut self,
        a: &Agreement,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
        fixture: bool,
    ) -> cec_swap_core::Result<PreparedEffect> {
        let saved = self
            .recovery
            .prepared
            .get(&hex::encode(intent))
            .cloned()
            .ok_or(cec_swap_core::Error::State)?;
        if let Some(effect) = saved.signed {
            self.funding_guard(saved.action, intent, funding, fixture)?;
            self.disclosure_guard(saved.action, intent, permit)?;
            return Ok(effect);
        }
        let plan = &saved.plan;

        #[cfg(feature = "local-fault-tests")]
        self.fault(LocalFault::BeforeSign)?;
        self.funding_guard(saved.action, intent, funding, fixture)?;
        self.disclosure_guard(saved.action, intent, permit)?; // immediately before secret-bearing remote signer
        let key = self
            .signer_key
            .as_ref()
            .ok_or(cec_swap_core::Error::Signer)?;
        let payload = cec_swap_base::transaction::sign_local(plan, &saved.input, key.as_bytes())
            .map_err(adapter_error)?;
        cec_swap_base::transaction::verify_signed(&payload, plan, &saved.input)
            .map_err(adapter_error)?;
        let effect = PreparedEffect {
            action: saved.action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload_digest: digest(&payload),
            payload,
            signer: signer.clone(),
            fee: gas_cost(plan)?,
            replacement_of: saved.replacement_of,
        };
        self.recovery
            .prepared
            .get_mut(&hex::encode(intent))
            .ok_or(cec_swap_core::Error::State)?
            .signed = Some(effect.clone());
        self.commit()?; // signed bytes survive a crash before engine outbox persistence
        #[cfg(feature = "local-fault-tests")]
        self.fault(LocalFault::AfterSignedPersistence)?;
        self.funding_guard(saved.action, intent, funding, fixture)?;
        self.disclosure_guard(saved.action, intent, permit)?; // fsync may consume cutoff; returning exports bytes
        Ok(effect)
    }
    fn commit(&mut self) -> cec_swap_core::Result<()> {
        let payload = Zeroizing::new(
            serde_json::to_vec(&self.recovery).map_err(|_| cec_swap_core::Error::Adapter)?,
        );
        append_changed(&mut self.journal, &mut self.durable_payload, payload)
    }
    fn check(&self, a: &Agreement) -> cec_swap_core::Result<()> {
        a.validate()?;
        if !self.finality_policy.synthetic_local
            || self.finality_policy.maximum_head_age == 0
            || self.finality_policy.maximum_ancestry == 0
            || self.finality_policy.maximum_ancestry > 8192
            || self.identity.chain != LOCAL_CHAIN
            || a.digest()? != self.recovery.agreement
            || a.external != self.external_network()
            || a.hashlock != self.terms.hashlock
            || a.external_gross != self.terms.amount
            || a.external_min_receive != self.terms.amount
            || a.external_expiry != self.terms.refund_at
            || a.nonce != self.terms.nonce
            || a.external_claim_destination != self.terms.recipient
            || a.external_refund_destination != self.terms.refund_recipient
            || a.external_refund_destination != self.terms.funder
            || a.schema != 2
            || self.terms.offer != a.digest()?
            || a.confirmation_policy != self.finality_policy.digest(self.identity.chain)
            || a.fees.cec_payer != cec_swap_core::terms::Role::CecContributor
            || a.fees.external_payer != cec_swap_core::terms::Role::ExternalContributor
            || a.adapter_version != 1
        {
            return Err(cec_swap_core::Error::Terms);
        }
        Ok(())
    }
    fn id(&self) -> Hash {
        self.terms.id(self.identity.chain, self.identity.escrow)
    }
    fn signer_check(&self, s: &SignerRef) -> cec_swap_core::Result<()> {
        if s != &self.signer
            || s.scheme != SignerScheme::EvmTransaction
            || s.provider != "local-eth-software"
            || s.key_reference.to_lowercase() != hx(&self.signer_address)
        {
            return Err(cec_swap_core::Error::Signer);
        }
        Ok(())
    }
    fn call_guarded(
        &self,
        action: Action,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
        fixture: bool,
        m: &str,
        p: Value,
    ) -> cec_swap_core::Result<Value> {
        let result = self.rpc.call_with_guard(m, p, || {
            (action != Action::ClaimExternal
                || permit.is_some_and(|p| p.check_disclosure_time().is_ok()))
                && (action != Action::FundExternal
                    || fixture
                    || funding.is_some_and(|p| p.check_funding_time().is_ok()))
        });
        #[cfg(feature = "local-fault-tests")]
        if result.is_err() {
            eprintln!("ETH_STAGE_GUARDED_RPC_FAILURE_{m}");
        }
        result.map_err(adapter_error)
    }
    fn call(&self, m: &str, p: Value) -> cec_swap_core::Result<Value> {
        let result = self.rpc.call(m, p);
        #[cfg(feature = "local-fault-tests")]
        if result.is_err() {
            eprintln!("ETH_STAGE_RPC_FAILURE_{m}");
        }
        result.map_err(adapter_error)
    }
    /// Rescan retained blocks on every reconciliation. This deliberately favors
    /// correctness for the bounded local profile; larger histories need indexed cursors.
    fn scan(&mut self, head: &Header) -> cec_swap_core::Result<()> {
        if head.number < self.recovery.scan_start || head.number - self.recovery.scan_start > 8192 {
            return Err(cec_swap_core::Error::Observation);
        }
        let id = self.id();
        let prefix = calldata("claim(bytes32,bytes32)", &[id]);
        for n in self.recovery.scan_start..=head.number {
            let block = self.call("eth_getBlockByNumber", json!([format!("0x{n:x}"), true]))?;
            let transactions = block["transactions"]
                .as_array()
                .ok_or(cec_swap_core::Error::Observation)?;
            if transactions.len() > 4096 {
                return Err(cec_swap_core::Error::Limit);
            }
            for transaction in transactions {
                if transaction["to"].as_str().map(|s| s.to_lowercase())
                    != Some(hx(&self.identity.escrow))
                {
                    continue;
                }
                let input = raw(&transaction["input"])?;
                if input.len() == 68 && input[..36] == prefix {
                    let secret: &[u8] = &input[36..];
                    if hash_secret(secret).map_err(adapter_error)? == self.terms.hashlock {
                        self.recovery.disclosure = Some(PublicDisclosure {
                            secret: Secret::from_bytes(
                                secret
                                    .try_into()
                                    .map_err(|_| cec_swap_core::Error::Adapter)?,
                            ),
                            evidence_digest: digest(&input),
                            // The shared engine hashes these independently fetched
                            // evidence bytes, not a transaction locator.
                            transaction: input.clone(),
                        });
                        self.commit()?;
                    }
                }
            }
        }
        // Public failed/pending calldata can reveal even with no successful log.
        let pending = self.call("eth_getBlockByNumber", json!(["pending", true]))?;
        if let Some(transactions) = pending["transactions"].as_array() {
            if transactions.len() > 4096 {
                return Err(cec_swap_core::Error::Limit);
            }
            for transaction in transactions {
                if transaction["to"].as_str().map(|s| s.to_lowercase())
                    != Some(hx(&self.identity.escrow))
                {
                    continue;
                }
                let input = raw(&transaction["input"])?;
                if input.len() == 68
                    && input[..36] == prefix
                    && hash_secret(&input[36..]).map_err(adapter_error)? == self.terms.hashlock
                {
                    self.recovery.disclosure = Some(PublicDisclosure {
                        secret: Secret::from_bytes(
                            input[36..]
                                .try_into()
                                .map_err(|_| cec_swap_core::Error::Adapter)?,
                        ),
                        evidence_digest: digest(&input),
                        transaction: input.clone(),
                    });
                    self.commit()?;
                }
            }
        }
        self.commit()
    }
    fn terminal_receipt(&mut self, state: u8, head: &Header) -> cec_swap_core::Result<Hash> {
        let topic = code_hash(if state == 2 {
            b"Claimed(bytes32,bytes32)"
        } else {
            b"Refunded(bytes32)"
        });
        let logs = self.call("eth_getLogs", json!([{"address": hx(&self.identity.escrow),
            "fromBlock": format!("0x{:x}", self.recovery.scan_start), "toBlock": format!("0x{:x}", head.number),
            "topics": [hx(&topic), hx(&self.id())]}]))?;
        let logs = logs.as_array().ok_or(cec_swap_core::Error::Observation)?;
        if logs.len() != 1 {
            return Err(cec_swap_core::Error::Observation);
        }
        let transaction = hh(&logs[0]["transactionHash"])?;
        if logs[0]["removed"].as_bool() == Some(true) {
            return Err(cec_swap_core::Error::Observation);
        }
        let receipt = canonical_receipt(&self.rpc, transaction, head, &self.finality_policy)?;
        if !receipt.success
            || (state == 2 && receipt.block.timestamp >= self.terms.refund_at)
            || (state == 3 && receipt.block.timestamp < self.terms.refund_at)
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let expected_data = if state == 2 {
            let bytes = raw(&logs[0]["data"])?;
            if hash_secret(&bytes).map_err(adapter_error)? != self.terms.hashlock {
                return Err(cec_swap_core::Error::Observation);
            }
            bytes
        } else {
            vec![]
        };
        if receipt
            .logs
            .iter()
            .filter(|l| {
                l.address == self.identity.escrow
                    && l.topics == [topic, self.id()]
                    && l.data == expected_data
            })
            .count()
            != 1
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let mut cursor = head.clone();
        while cursor.number > receipt.block.number {
            let parent = self.rpc.header(cursor.parent).map_err(adapter_error)?;
            if parent.number.checked_add(1) != Some(cursor.number) || parent.hash != cursor.parent {
                return Err(cec_swap_core::Error::Observation);
            }
            cursor = parent;
        }
        if cursor != receipt.block
            || self
                .rpc
                .canonical_header(cursor.number)
                .map_err(adapter_error)?
                != cursor
        {
            return Err(cec_swap_core::Error::Observation);
        }
        if state == 2 {
            self.recovery.disclosure = Some(PublicDisclosure {
                secret: Secret::from_bytes(
                    expected_data
                        .clone()
                        .try_into()
                        .map_err(|_| cec_swap_core::Error::Observation)?,
                ),
                evidence_digest: digest(&expected_data),
                transaction: expected_data,
            });
            self.commit()?;
        }
        Ok(transaction)
    }
    fn discover_funding(&mut self, head: &Header) -> cec_swap_core::Result<()> {
        let topic = code_hash(
            b"Funded(bytes32,address,address,address,uint256,bytes32,uint64,bytes32,bytes32)",
        );
        let logs=self.call("eth_getLogs",json!([{"address":hx(&self.identity.escrow),"fromBlock":format!("0x{:x}",self.recovery.scan_start),"toBlock":format!("0x{:x}",head.number),"topics":[hx(&topic),hx(&self.id())]}]))?;
        let logs = logs.as_array().ok_or(cec_swap_core::Error::Observation)?;
        if logs.len() > 1 {
            return Err(cec_swap_core::Error::Observation);
        }
        if let Some(log) = logs.first() {
            if log["removed"].as_bool() == Some(true) {
                return Err(cec_swap_core::Error::Observation);
            }
            self.recovery.funding = Some(hh(&log["transactionHash"])?);
            self.commit()?;
        }
        Ok(())
    }
    fn prepare_impl(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
        fixture: bool,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.check(a)?;
        if matches!(
            action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self
                .native
                .prepare_native(a, action, intent, signer, permit);
        }
        self.identity.permit_write()?;
        self.signer_check(signer)?;
        let head = self.rpc.finalized().map_err(adapter_error)?;
        verify_identity(&self.rpc, &self.identity, head.hash)?;
        self.eoa_check(head.hash)?;
        self.reconcile_nonces(&head)?;
        if let Some(saved) = self.recovery.prepared.get(&hex::encode(intent)) {
            if saved.action != action
                || saved.plan.signer != self.signer_address
                || saved.replacement_of.is_some()
            {
                return Err(cec_swap_core::Error::Intent);
            }
            return self.sign_preparation(a, intent, signer, permit, funding, fixture);
        }
        let cap = match action {
            Action::FundExternal => a.fees.external_funding_max,
            Action::ClaimExternal => a.fees.external_claim_max,
            Action::RefundExternal => a.fees.external_refund_max,
            Action::WithdrawExternal { .. } => a.fees.external_withdrawal_max,
            _ => return Err(cec_swap_core::Error::State),
        };
        let input = match action {
            Action::FundExternal => {
                self.terms.validate(self.identity.escrow, head.timestamp)?;
                if self.signer_address != self.terms.funder {
                    return Err(cec_swap_core::Error::Signer);
                }
                self.terms.fund_calldata()
            }
            Action::ClaimExternal => {
                if head.timestamp >= self.terms.refund_at {
                    return Err(cec_swap_core::Error::Deadline);
                }
                let p = permit.ok_or(cec_swap_core::Error::State)?;
                self.disclosure_guard(action, intent, Some(p))?;
                claim_calldata(self.id(), p.secret()).map_err(adapter_error)?
            }
            Action::RefundExternal => {
                if head.timestamp < self.terms.refund_at {
                    return Err(cec_swap_core::Error::Deadline);
                }
                refund_calldata(self.id())
            }
            Action::WithdrawExternal { destination } => {
                let r = record(&self.rpc, &self.identity, self.id(), head.hash)?;
                let beneficiary = match r.state {
                    2 => self.terms.recipient,
                    3 => self.terms.refund_recipient,
                    _ => return Err(cec_swap_core::Error::State),
                };
                if r.terms != self.terms
                    || self.signer_address != beneficiary
                    || destination == [0; 20]
                    || destination == self.identity.escrow
                    || contract_number(
                        &self.rpc,
                        &self.identity,
                        "credits(bytes32)",
                        &[self.id()],
                        head.hash,
                    )? != self.terms.amount
                {
                    return Err(cec_swap_core::Error::Signer);
                }
                withdraw_calldata(self.id(), destination)
            }
            _ => return Err(cec_swap_core::Error::State),
        };
        let sender = hx(&self.signer_address);
        let nonce: u64 =
            quantity(&self.call("eth_getTransactionCount", json!([sender, "pending"]))?)?
                .try_into()
                .map_err(|_| cec_swap_core::Error::Adapter)?;
        self.funding_guard(action, intent, funding, fixture)?;
        self.disclosure_guard(action, intent, permit)?;
        let gas: u64 = if matches!(action, Action::WithdrawExternal { .. }) {
            // A rejecting destination must produce a canonical failed withdrawal,
            // not erase its credit or prevent alternate-destination recovery.
            300_000
        } else {
            quantity(&self.call_guarded(action,permit,funding,fixture,"eth_estimateGas",json!([{"from":sender,"to":hx(&self.identity.escrow),"data":hx(&input),"value":format!("0x{:x}",if action==Action::FundExternal{self.terms.amount}else{0})}]))?)?.try_into().map_err(|_|cec_swap_core::Error::Fee)?
        };
        let price = quantity(&self.call("eth_gasPrice", json!([]))?)?;
        let fee = price.checked_mul(2).ok_or(cec_swap_core::Error::Fee)?;
        let gas = gas.checked_add(gas / 5).ok_or(cec_swap_core::Error::Fee)?;
        let plan = TransactionPlan {
            chain: 31337,
            signer: self.signer_address,
            to: self.identity.escrow,
            value: if action == Action::FundExternal {
                self.terms.amount
            } else {
                0
            },
            nonce,
            calldata_digest: digest(&input),
            gas,
            max_fee: fee,
            priority_fee: price.min(1_000_000_000),
            l1_fee_cap: 0,
        };
        if gas_cost(&plan)? > cap {
            return Err(cec_swap_core::Error::Fee);
        }
        let balance = quantity(&self.call("eth_getBalance", json!([sender, at(head.hash)]))?)?;
        self.reconcile_nonces(&head)?;
        let recovery_reserve = self.recovery_reserve(a, action)?;
        self.recovery
            .nonces
            .reserve(plan.clone(), nonce, balance, recovery_reserve)
            .map_err(adapter_error)?;
        self.recovery.prepared.insert(
            hex::encode(intent),
            Preparation {
                intent,
                action,
                plan,
                input,
                signed: None,
                replacement_of: None,
                broadcast_attempted: false,
            },
        );
        self.commit()?; // exact nonce, fee plan, calldata and action before signer interaction
        self.sign_preparation(a, intent, signer, permit, funding, fixture)
    }
    fn prepare_replacement_impl(
        &mut self,
        a: &Agreement,
        previous: &PreparedEffect,
        new_fee: u128,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
        fixture: bool,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.validate_effect(a, previous)?;
        self.signer_check(signer)?;
        if matches!(
            previous.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return Err(cec_swap_core::Error::Adapter);
        }
        let head = self.rpc.finalized().map_err(adapter_error)?;
        verify_identity(&self.rpc, &self.identity, head.hash)?;
        self.eoa_check(head.hash)?;
        self.reconcile_nonces(&head)?;
        if let Some(saved) = self.recovery.prepared.get(&hex::encode(intent)) {
            if saved.action != previous.action
                || saved.replacement_of != Some(previous.payload_digest)
                || gas_cost(&saved.plan)? != new_fee
            {
                return Err(cec_swap_core::Error::Intent);
            }
            return self.sign_preparation(a, intent, signer, permit, funding, fixture);
        }
        let previous_saved = self
            .recovery
            .prepared
            .values()
            .find(|p| {
                p.signed
                    .as_ref()
                    .is_some_and(|e| e.payload_digest == previous.payload_digest)
            })
            .cloned()
            .ok_or(cec_swap_core::Error::State)?;
        let cap = match previous.action {
            Action::FundExternal => a.fees.external_funding_max,
            Action::ClaimExternal => a.fees.external_claim_max,
            Action::RefundExternal => a.fees.external_refund_max,
            Action::WithdrawExternal { .. } => a.fees.external_withdrawal_max,
            _ => return Err(cec_swap_core::Error::State),
        };
        let mut plan = previous_saved.plan;
        let executable = new_fee
            .checked_sub(plan.l1_fee_cap)
            .ok_or(cec_swap_core::Error::Fee)?;
        if new_fee > cap || executable % plan.gas as u128 != 0 {
            return Err(cec_swap_core::Error::Fee);
        }
        plan.max_fee = executable / plan.gas as u128;
        plan.priority_fee = plan
            .priority_fee
            .checked_mul(11000)
            .and_then(|v| v.checked_add(9999))
            .map(|v| v / 10000)
            .ok_or(cec_swap_core::Error::Fee)?;
        let balance = quantity(&self.call(
            "eth_getBalance",
            json!([hx(&self.signer_address), at(head.hash)]),
        )?)?;
        self.reconcile_nonces(&head)?;
        let recovery_reserve = self.recovery_reserve(a, previous.action)?;
        self.recovery
            .nonces
            .replace(plan.clone(), 1000, plan.max_fee, balance, recovery_reserve)
            .map_err(adapter_error)?;
        self.recovery.prepared.insert(
            hex::encode(intent),
            Preparation {
                intent,
                action: previous.action,
                plan,
                input: previous_saved.input,
                signed: None,
                replacement_of: Some(previous.payload_digest),
                broadcast_attempted: false,
            },
        );
        self.commit()?;
        self.sign_preparation(a, intent, signer, permit, funding, fixture)
    }
    fn submit_impl(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
        funding: Option<&FundingPermit>,
        fixture: bool,
    ) -> cec_swap_core::Result<adapter::Receipt> {
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.submit_native(e, permit);
        }
        self.identity.permit_write()?;
        self.signer_check(&e.signer)?;
        let (_, saved) = self
            .recovery
            .prepared
            .iter()
            .find(|(_, p)| {
                p.signed
                    .as_ref()
                    .is_some_and(|s| s.payload_digest == e.payload_digest)
            })
            .ok_or(cec_swap_core::Error::State)?;
        let expected = saved.signed.as_ref().ok_or(cec_swap_core::Error::State)?;
        if e.agreement_digest != self.recovery.agreement
            || e.adapter_version != 1
            || e.payload != expected.payload
            || e.action != expected.action
            || e.signer != expected.signer
            || e.fee != expected.fee
            || e.replacement_of != expected.replacement_of
            || digest(&e.payload) != e.payload_digest
        {
            return Err(cec_swap_core::Error::State);
        }
        cec_swap_base::transaction::verify_signed(&e.payload, &saved.plan, &saved.input)
            .map_err(adapter_error)?;
        let intent = saved.intent;
        let transaction = code_hash(&e.payload);
        if e.action == Action::FundExternal {
            self.recovery.funding = Some(transaction);
        }
        let key = hex::encode(intent);
        self.recovery
            .prepared
            .get_mut(&key)
            .ok_or(cec_swap_core::Error::State)?
            .broadcast_attempted = true;
        self.commit()?;
        #[cfg(feature = "local-fault-tests")]
        self.fault(LocalFault::BeforeBroadcast)?;
        let head = self.rpc.finalized().map_err(adapter_error)?;
        verify_identity(&self.rpc, &self.identity, head.hash)?;
        self.eoa_check(head.hash)?;
        self.reconcile_nonces(&head)?;
        self.funding_guard(e.action, intent, funding, fixture)?;
        self.disclosure_guard(e.action, intent, permit)?; // after fsync, immediately before actual broadcast
        let response = self.call_guarded(
            e.action,
            permit,
            funding,
            fixture,
            "eth_sendRawTransaction",
            json!([hx(&e.payload)]),
        );
        match response {
            Ok(v) if hh(&v)? == transaction => {}
            _ => {
                let known = self.call("eth_getTransactionByHash", json!([hx(&transaction)]))?;
                if known.is_null() {
                    return Err(cec_swap_core::Error::Adapter);
                }
            }
        }
        #[cfg(feature = "local-fault-tests")]
        self.fault(LocalFault::AfterBroadcast)?;
        Ok(adapter::Receipt {
            locator: transaction.to_vec(),
            payload_digest: e.payload_digest,
        })
    }
}
impl<C: NativeCecLeg> ChainAdapter for PairAdapter<C> {
    fn external_network(&self) -> ExternalNetwork {
        ExternalNetwork::EthereumEth {
            chain_id: self.identity.chain,
            genesis: self.identity.genesis,
            contract: self.identity.escrow,
            bytecode: self.identity.escrow_code_hash,
            template: domain(),
        }
    }
    fn version(&self) -> u32 {
        1
    }
    fn validate_lock(&mut self, a: &Agreement, b: &[u8]) -> cec_swap_core::Result<()> {
        self.check(a)?;
        self.native.validate_native_lock(a, b)
    }
    fn validate_artifacts(
        &mut self,
        a: &Agreement,
        c: &[u8],
        r: &[u8],
    ) -> cec_swap_core::Result<()> {
        self.check(a)?;
        self.native.validate_native_artifacts(a, c, r)
    }
    fn observe(&mut self, a: &Agreement) -> cec_swap_core::Result<Observation> {
        self.check(a)?;
        self.journal.check_current()?;
        let (cec, cec_cursor, common, observed) = self.native.observe_native(a)?;
        let head = self.rpc.finalized().map_err(adapter_error)?;
        // Implementation changes stop new exposure/funding, but cannot hide an
        // independently observed public secret needed for protective native recovery.
        self.scan(&head)?;
        if verify_identity(&self.rpc, &self.identity, head.hash).is_err() {
            return Ok(Observation {
                agreement_digest: a.digest()?,
                cec,
                external: LegState::Attention,
                cec_cursor,
                external_cursor: Cursor {
                    height: head.number,
                    block_hash: head.hash,
                    parent_hash: head.parent,
                    native_time: head.timestamp,
                    undo_digest: digest(&head.hash),
                },
                common_now_latest: common.max(head.timestamp),
                observed_at: observed,
                public_disclosure: self.recovery.disclosure.clone(),
                assumption_failures: vec![],
            });
        }
        self.discover_funding(&head)?;
        let record = record(&self.rpc, &self.identity, self.id(), head.hash)?;
        let external = if record.state == 0 {
            if self.recovery.funding.is_some() {
                if self.recovery.funding_proven {
                    LegState::Reorged {
                        previous_locator: self.recovery.funding.unwrap().to_vec(),
                    }
                } else {
                    LegState::FundingPending {
                        locator: self.recovery.funding.unwrap().to_vec(),
                    }
                }
            } else {
                LegState::Unfunded
            }
        } else {
            if record.terms != self.terms {
                return Err(cec_swap_core::Error::Observation);
            }
            let funding = self
                .recovery
                .funding
                .ok_or(cec_swap_core::Error::Observation)?;
            let verified = verify_funding_at(
                &self.rpc,
                &self.identity,
                &self.terms,
                funding,
                &self.finality_policy,
                &head,
                observed.max(head.timestamp),
            )?;
            match record.state {
                1 => LegState::Funded(FundedLeg {
                    agreement_digest: a.digest()?,
                    locator: self.id().to_vec(),
                    assurance: Assurance::LocalDevelopment,
                    block_hash: verified.block.hash,
                    cec_branches: None,
                }),
                2 | 3 => self.resolution_state(record.state, &head)?,
                _ => return Err(cec_swap_core::Error::Observation),
            }
        };

        if record.state != 0 {
            self.recovery.funding_proven = true;
            self.commit()?;
        }
        accounting_at(&self.rpc, &self.identity, head.hash)?;
        if self
            .rpc
            .canonical_header(head.number)
            .map_err(adapter_error)?
            != head
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let external = match self.reconcile_nonces(&head) {
            Ok(()) => external,
            Err(e) => {
                #[cfg(feature = "local-fault-tests")]
                eprintln!("ETH_NONCE_RECONCILIATION_{e}");
                LegState::Attention
            }
        };
        Ok(Observation {
            agreement_digest: a.digest()?,
            cec,
            external,
            cec_cursor,
            external_cursor: Cursor {
                height: head.number,
                block_hash: head.hash,
                parent_hash: head.parent,
                native_time: head.timestamp,
                undo_digest: digest(&head.hash),
            },
            common_now_latest: common.max(head.timestamp),
            observed_at: observed,
            public_disclosure: self.recovery.disclosure.clone(),
            assumption_failures: vec![],
        })
    }
    fn prepare(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if matches!(action, Action::FundCec | Action::FundExternal) {
            return Err(cec_swap_core::Error::State);
        }
        self.prepare_impl(a, action, intent, signer, permit, None, false)
    }
    fn prepare_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.check(a)?;
        if permit.agreement_digest() != a.digest()?
            || permit.intent() != intent
            || permit.action() != action
        {
            return Err(cec_swap_core::Error::Terms);
        }
        permit.check_funding_time()?;
        match action {
            Action::FundCec => self
                .native
                .prepare_native_with_funding_guard(a, action, intent, signer, permit),
            Action::FundExternal => {
                self.prepare_impl(a, action, intent, signer, None, Some(permit), false)
            }
            _ => Err(cec_swap_core::Error::State),
        }
    }
    fn prepare_replacement(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        fee: u128,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if matches!(e.action, Action::FundCec | Action::FundExternal) {
            return Err(cec_swap_core::Error::State);
        }
        self.prepare_replacement_impl(a, e, fee, intent, signer, permit, None, false)
    }
    fn prepare_replacement_with_funding_guard(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        fee: u128,
        intent: Hash,
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<PreparedEffect> {
        if e.action != Action::FundExternal
            || permit.action() != e.action
            || permit.intent() != intent
            || permit.agreement_digest() != a.digest()?
        {
            return Err(cec_swap_core::Error::Terms);
        }
        permit.check_funding_time()?;
        self.prepare_replacement_impl(a, e, fee, intent, signer, None, Some(permit), false)
    }
    fn submit(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<adapter::Receipt> {
        if matches!(e.action, Action::FundCec | Action::FundExternal) {
            return Err(cec_swap_core::Error::State);
        }
        self.submit_impl(e, permit, None, false)
    }
    fn submit_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<adapter::Receipt> {
        if permit.action() != e.action || permit.agreement_digest() != self.recovery.agreement {
            return Err(cec_swap_core::Error::Terms);
        }
        permit.check_funding_time()?;
        match e.action {
            Action::FundCec => self.native.submit_native_with_funding_guard(e, permit),
            Action::FundExternal => self.submit_impl(e, None, Some(permit), false),
            _ => Err(cec_swap_core::Error::State),
        }
    }
    fn validate_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> cec_swap_core::Result<()> {
        self.check(a)?;
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.validate_native_effect(a, e);
        }
        self.signer_check(&e.signer)?;
        let saved = self
            .recovery
            .prepared
            .values()
            .find(|p| {
                p.signed
                    .as_ref()
                    .is_some_and(|s| s.payload_digest == e.payload_digest)
            })
            .ok_or(cec_swap_core::Error::State)?;
        let expected = saved.signed.as_ref().ok_or(cec_swap_core::Error::State)?;
        if e.agreement_digest != a.digest()?
            || e.adapter_version != 1
            || e.payload.len() > 1_048_576
            || digest(&e.payload) != e.payload_digest
            || e.payload != expected.payload
            || e.action != expected.action
            || e.signer != expected.signer
            || e.fee != expected.fee
            || e.replacement_of != expected.replacement_of
        {
            return Err(cec_swap_core::Error::State);
        }
        cec_swap_base::transaction::verify_signed(&e.payload, &saved.plan, &saved.input)
            .map_err(adapter_error)
    }
    fn confirmed_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        o: &Observation,
    ) -> cec_swap_core::Result<Option<adapter::Receipt>> {
        self.check(a)?;
        if o.agreement_digest != a.digest()? {
            return Err(cec_swap_core::Error::Terms);
        }
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.confirmed_native_effect(a, e, &o.cec);
        }
        self.validate_effect(a, e)?;
        let transaction = code_hash(&e.payload);
        if self
            .call("eth_getTransactionReceipt", json!([hx(&transaction)]))?
            .is_null()
        {
            return Ok(None);
        }
        let head = self
            .rpc
            .header(o.external_cursor.block_hash)
            .map_err(adapter_error)?;
        if head.number != o.external_cursor.height
            || head.parent != o.external_cursor.parent_hash
            || head.timestamp != o.external_cursor.native_time
        {
            return Err(cec_swap_core::Error::Observation);
        }
        verify_identity(&self.rpc, &self.identity, head.hash)?;
        let receipt = canonical_receipt(&self.rpc, transaction, &head, &self.finality_policy)?;
        let public_raw = self.call("eth_getRawTransactionByHash", json!([hx(&transaction)]))?;
        if public_raw.is_null() {
            return Ok(None);
        }
        if raw(&public_raw)? != e.payload {
            return Err(cec_swap_core::Error::Observation);
        }
        if !receipt.success {
            return if matches!((&e.action,&o.external),(Action::WithdrawExternal{..},LegState::WithdrawalCredit{withdrawal:WithdrawalState::Failed{locator},..}) if *locator==transaction.to_vec())
            {
                Ok(Some(adapter::Receipt {
                    locator: transaction.to_vec(),
                    payload_digest: e.payload_digest,
                }))
            } else {
                Ok(None)
            };
        }
        let r = record(&self.rpc, &self.identity, self.id(), head.hash)?;
        if r.terms != self.terms {
            return Err(cec_swap_core::Error::Observation);
        }
        let (topics, data) = match e.action {
            Action::FundExternal if (1..=3).contains(&r.state) => self
                .terms
                .funding_event(self.identity.chain, self.identity.escrow),
            Action::ClaimExternal if r.state == 2 => {
                let saved = self
                    .recovery
                    .prepared
                    .values()
                    .find(|p| {
                        p.signed
                            .as_ref()
                            .is_some_and(|s| s.payload_digest == e.payload_digest)
                    })
                    .ok_or(cec_swap_core::Error::State)?;
                (
                    vec![code_hash(b"Claimed(bytes32,bytes32)"), self.id()],
                    saved.input[36..].to_vec(),
                )
            }
            Action::RefundExternal if r.state == 3 => {
                (vec![code_hash(b"Refunded(bytes32)"), self.id()], vec![])
            }
            Action::WithdrawExternal { destination } if matches!(r.state, 2 | 3) => {
                let beneficiary = if r.state == 2 {
                    self.terms.recipient
                } else {
                    self.terms.refund_recipient
                };
                if contract_number(
                    &self.rpc,
                    &self.identity,
                    "credits(bytes32)",
                    &[self.id()],
                    head.hash,
                )? != 0
                {
                    return Ok(None);
                }
                (
                    vec![
                        code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                        self.id(),
                        addr(beneficiary),
                        addr(destination),
                    ],
                    word(self.terms.amount).to_vec(),
                )
            }
            _ => return Ok(None),
        };
        if receipt
            .logs
            .iter()
            .filter(|l| l.address == self.identity.escrow && l.topics == topics && l.data == data)
            .count()
            != 1
        {
            return Ok(None);
        }
        Ok(Some(adapter::Receipt {
            locator: transaction.to_vec(),
            payload_digest: e.payload_digest,
        }))
    }
}

fn gas_cost(plan: &TransactionPlan) -> cec_swap_core::Result<u128> {
    plan.maximum_cost()
        .map_err(adapter_error)?
        .checked_sub(plan.value)
        .ok_or(cec_swap_core::Error::Fee)
}

/// Private serialized adapter state is only suitable for the encrypted portable bundle.
pub fn validate_recovery(
    bytes: &[u8],
    identity: &Identity,
    terms: &Terms,
    signer: &SignerRef,
    signer_address: Address,
    agreement: Hash,
) -> cec_swap_core::Result<()> {
    let r: Recovery = serde_json::from_slice(bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
    if r.signer_nonce_origin != 0 {
        return Err(cec_swap_core::Error::NonceConflict);
    }
    if r.identity != *identity
        || r.terms != *terms
        || r.signer != *signer
        || r.signer_address != signer_address
        || r.agreement != agreement
    {
        return Err(cec_swap_core::Error::Terms);
    }
    for (key, p) in &r.prepared {
        if *key != hex::encode(p.intent)
            || p.plan.chain != identity.chain
            || p.plan.signer != signer_address
            || p.plan.to != identity.escrow
            || p.plan.calldata_digest != digest(&p.input)
            || p.plan.l1_fee_cap != 0
        {
            return Err(cec_swap_core::Error::Terms);
        }
        let expected_input = match p.action {
            Action::FundExternal => terms.fund_calldata(),
            Action::RefundExternal => refund_calldata(terms.id(identity.chain, identity.escrow)),
            Action::ClaimExternal => {
                if p.input.len() != 68
                    || hash_secret(&p.input[36..]).map_err(adapter_error)? != terms.hashlock
                {
                    return Err(cec_swap_core::Error::Terms);
                }
                claim_calldata(terms.id(identity.chain, identity.escrow), &p.input[36..])
                    .map_err(adapter_error)?
            }
            Action::WithdrawExternal { destination } => {
                withdraw_calldata(terms.id(identity.chain, identity.escrow), destination)
            }
            _ => return Err(cec_swap_core::Error::Terms),
        };
        if p.input != expected_input {
            return Err(cec_swap_core::Error::Terms);
        }
        let expected_value = if p.action == Action::FundExternal {
            terms.amount
        } else {
            0
        };
        if p.plan.value != expected_value {
            return Err(cec_swap_core::Error::Terms);
        }
        if let Some(e) = &p.signed {
            if e.agreement_digest != agreement
                || e.action != p.action
                || e.signer != *signer
                || e.payload_digest != digest(&e.payload)
                || e.fee != gas_cost(&p.plan)?
            {
                return Err(cec_swap_core::Error::Terms);
            }
            cec_swap_base::transaction::verify_signed(&e.payload, &p.plan, &p.input)
                .map_err(adapter_error)?;
        }
    }
    Ok(())
}

// Local adapter optimization only: exact payload equality never replaces the
// journal's poison, retained-head, ciphertext integrity or writer-lease checks.
fn append_changed(
    journal: &mut EncryptedJournal,
    durable: &mut Zeroizing<Vec<u8>>,
    payload: Zeroizing<Vec<u8>>,
) -> cec_swap_core::Result<()> {
    journal.check_current()?;
    if payload.as_slice() == durable.as_slice() {
        return Ok(());
    }
    journal.append(journal.sequence(), &payload)?;
    *durable = payload;
    Ok(())
}

#[cfg(test)]
mod durable_payload_tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    fn location(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/native-eth-swaps-v1/adapter")
            .join(format!(
                "dedup-{name}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        base
    }
    fn objects(base: &Path) -> usize {
        std::fs::read_dir(base.join("journal"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|s| s == "age")
            })
            .count()
    }
    #[test]
    fn identical_payload_checks_current_and_preserves_immutable_history() {
        let base = location("identical");
        let initial = br#"{"intent":1,"nonce":0,"exposure":false,"signed":null}"#.to_vec();
        let mut durable = Zeroizing::new(initial.clone());
        let mut journal =
            EncryptedJournal::create(&base.join("journal"), &base.join("keyring"), &initial)
                .unwrap();
        let sequence = journal.sequence();
        let head = journal.head();
        for _ in 0..1200 {
            append_changed(&mut journal, &mut durable, Zeroizing::new(initial.clone())).unwrap()
        }
        assert_eq!(journal.sequence(), sequence);
        assert_eq!(journal.head(), head);
        assert_eq!(objects(&base), 1);
        assert!(matches!(
            EncryptedJournal::open(&base.join("journal"), &base.join("keyring")),
            Err(cec_swap_core::Error::Busy)
        ));
        // Change each security-relevant field independently; each complete payload
        // change must retain another immutable object before further work.
        let mut state: Value = serde_json::from_slice(&initial).unwrap();
        for (field, value) in [
            ("intent", json!(2)),
            ("nonce", json!(1)),
            ("exposure", json!(true)),
            ("signed", json!([2, 3, 4])),
            ("fee", json!(100)),
            ("broadcast_attempted", json!(true)),
        ] {
            state[field] = value;
            let payload = serde_json::to_vec(&state).unwrap();
            let before = journal.sequence();
            append_changed(&mut journal, &mut durable, Zeroizing::new(payload.clone())).unwrap();
            assert_eq!(journal.sequence(), before + 1);
            assert_eq!(durable.as_slice(), payload);
        }
        assert_eq!(objects(&base), 7);
        let final_sequence = journal.sequence();
        drop(journal);
        let (mut journal, authenticated) =
            EncryptedJournal::open(&base.join("journal"), &base.join("keyring")).unwrap();
        let mut reopened = Zeroizing::new(authenticated.to_vec());
        append_changed(
            &mut journal,
            &mut reopened,
            Zeroizing::new(serde_json::to_vec(&state).unwrap()),
        )
        .unwrap();
        assert_eq!(journal.sequence(), final_sequence);
        assert_eq!(objects(&base), 7);
        let original_head = std::fs::read(base.join("keyring/current-head")).unwrap();
        let mut stale = original_head;
        *stale.last_mut().unwrap() ^= 1;
        std::fs::write(base.join("keyring/current-head"), stale).unwrap();
        let identical = Zeroizing::new(reopened.to_vec());
        assert_eq!(
            append_changed(&mut journal, &mut reopened, identical),
            Err(cec_swap_core::Error::Rollback)
        );
        assert_eq!(objects(&base), 7);
    }
    #[test]
    fn failed_append_keeps_durable_cache_and_poison_blocks_identical_skip() {
        let base = location("poison");
        let initial = b"private-public-test-fixture".to_vec();
        let mut durable = Zeroizing::new(initial.clone());
        let mut journal =
            EncryptedJournal::create(&base.join("journal"), &base.join("keyring"), &initial)
                .unwrap();
        let sequence = journal.sequence();
        let head = journal.head();
        let oversized = Zeroizing::new(vec![0; cec_swap_core::store::MAX_PLAINTEXT / 2 + 1]);
        assert_eq!(
            append_changed(&mut journal, &mut durable, oversized),
            Err(cec_swap_core::Error::Limit)
        );
        assert_eq!(durable.as_slice(), initial);
        assert_eq!(journal.sequence(), sequence);
        assert_eq!(journal.head(), head);
        assert_eq!(
            append_changed(&mut journal, &mut durable, Zeroizing::new(initial)),
            Err(cec_swap_core::Error::Persistence)
        );
        assert_eq!(objects(&base), 1);
    }
}
