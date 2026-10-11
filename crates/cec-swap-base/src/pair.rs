//! Actual local EVM leg composed with the independently verifying native CEC leg.
//! Public signing/broadcast remains disabled; synthetic assurance is explicit.
use crate::{local_rpc::LocalRpc, *};
use cec_swap_core::{
    Secret,
    adapter::{
        self, Action, AssumptionFailureEvidence, AssumptionFailureKind, Assurance, ChainAdapter,
        Cursor, ExposurePermit, FundedLeg, FundingPermit, LegState, NativeCecLeg, Observation,
        PreparedEffect, PublicDisclosure, SignerRef, SignerScheme,
    },
    store::EncryptedJournal,
    terms::{Agreement, ExternalNetwork},
};
use serde_json::{Value, json};
use std::path::Path;
fn adapter_error(error: Error) -> cec_swap_core::Error {
    #[cfg(feature = "local-fault-tests")]
    eprintln!("BASE_FIXED_ERROR_{error}");
    match error {
        Error::DisclosureDeadline => cec_swap_core::Error::Deadline,
        _ => cec_swap_core::Error::Adapter,
    }
}
fn digest(v: &[u8]) -> Hash {
    Sha256::digest(v).into()
}
fn hx(v: &[u8]) -> String {
    format!("0x{}", hex::encode(v))
}
fn raw(v: &Value) -> cec_swap_core::Result<Vec<u8>> {
    hex::decode(
        v.as_str()
            .ok_or(cec_swap_core::Error::Adapter)?
            .strip_prefix("0x")
            .ok_or(cec_swap_core::Error::Adapter)?,
    )
    .map_err(|_| cec_swap_core::Error::Adapter)
}
fn hh(v: &Value) -> cec_swap_core::Result<Hash> {
    raw(v)?
        .try_into()
        .map_err(|_| cec_swap_core::Error::Adapter)
}
fn quantity(v: &Value) -> cec_swap_core::Result<u128> {
    u128::from_str_radix(
        v.as_str()
            .ok_or(cec_swap_core::Error::Adapter)?
            .strip_prefix("0x")
            .ok_or(cec_swap_core::Error::Adapter)?,
        16,
    )
    .map_err(|_| cec_swap_core::Error::Adapter)
}
#[derive(Clone, Serialize, Deserialize)]
struct Preparation {
    intent: Hash,
    action: Action,
    plan: TransactionPlan,
    input: Vec<u8>,
    signed: Option<PreparedEffect>,
    replacement_of: Option<Hash>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Recovery {
    agreement: Hash,
    funding: Option<Hash>,
    funding_proven: bool,
    nonces: NonceBook,
    scan_start: u64,
    disclosure: Option<PublicDisclosure>,
    prepared: BTreeMap<String, Preparation>,
    #[serde(default)]
    assumption_failures: Vec<AssumptionFailureEvidence>,
}
#[cfg(feature = "local-fault-tests")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LocalFault {
    BeforeSign,
    AfterSignedPersistence,
    BeforeBroadcast,
}
pub struct PairAdapter<C: NativeCecLeg> {
    pub native: C,
    pub rpc: LocalRpc,
    pub identity: Identity,
    pub terms: Terms,
    pub signer: SignerRef,
    pub signer_address: Address,
    /// Separate ETH emergency claim/refund reserve, never counted as USDC principal.
    pub emergency_reserve: u128,
    pub finality_policy: FinalityPolicy,
    #[cfg(feature = "local-fault-tests")]
    fail_next: Option<LocalFault>,
    journal: EncryptedJournal,
    recovery: Recovery,
}
impl<C: NativeCecLeg> PairAdapter<C> {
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
        identity.permit_write().map_err(adapter_error)?;
        let head = rpc.finalized().map_err(adapter_error)?;
        verify_identity(&rpc, &identity, head.hash).map_err(adapter_error)?;
        let recovery = Recovery {
            agreement,
            funding: None,
            funding_proven: false,
            nonces: NonceBook::default(),
            scan_start: head.number,
            disclosure: None,
            prepared: BTreeMap::new(),
            assumption_failures: Vec::new(),
        };
        let journal = EncryptedJournal::create(
            directory,
            keyring,
            &serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::Adapter)?,
        )?;
        Ok(Self {
            native,
            rpc,
            identity,
            terms,
            signer,
            signer_address,
            emergency_reserve,
            finality_policy: FinalityPolicy {
                maximum_head_age: 60,
                maximum_ancestry: 8192,
                synthetic_local: true,
            },
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
            journal,
            recovery,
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
        identity.permit_write().map_err(adapter_error)?;
        let (journal, bytes) = EncryptedJournal::open(directory, keyring)?;
        let recovery = serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
        Ok(Self {
            native,
            rpc,
            identity,
            terms,
            signer,
            signer_address,
            emergency_reserve,
            finality_policy: FinalityPolicy {
                maximum_head_age: 60,
                maximum_ancestry: 8192,
                synthetic_local: true,
            },
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
            journal,
            recovery,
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
        )
        .map_err(adapter_error)?;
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
        let sender = hx(&plan.signer);
        #[cfg(feature = "local-fault-tests")]
        self.fault(LocalFault::BeforeSign)?;
        self.funding_guard(saved.action, intent, funding, fixture)?;
        self.disclosure_guard(saved.action, intent, permit)?; // immediately before secret-bearing remote signer
        let signed = self.call_guarded(saved.action, permit, funding, fixture, "eth_signTransaction", json!([{"from":sender,"to":hx(&plan.to),"data":hx(&saved.input),"value":format!("0x{:x}",plan.value),"nonce":format!("0x{:x}",plan.nonce),"gas":format!("0x{:x}",plan.gas),"maxFeePerGas":format!("0x{:x}",plan.max_fee),"maxPriorityFeePerGas":format!("0x{:x}",plan.priority_fee),"chainId":"0x7a69","type":"0x2"}]))?;
        let payload = if signed.is_string() {
            raw(&signed)?
        } else {
            raw(&signed["raw"])?
        };
        crate::transaction::verify_signed(&payload, plan, &saved.input).map_err(adapter_error)?;
        let effect = PreparedEffect {
            action: saved.action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload_digest: digest(&payload),
            payload,
            signer: signer.clone(),
            fee: plan.maximum_cost().map_err(adapter_error)?,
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
        self.journal.append(
            self.journal.sequence(),
            &serde_json::to_vec(&self.recovery).map_err(|_| cec_swap_core::Error::Adapter)?,
        )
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
            || a.external_refund_destination != self.terms.funder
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
        self.terms.id(
            self.identity.chain,
            self.identity.escrow,
            self.identity.token,
        )
    }
    fn signer_check(&self, s: &SignerRef) -> cec_swap_core::Result<()> {
        if s != &self.signer
            || s.scheme != SignerScheme::EvmTransaction
            || s.provider != "local-anvil-unlocked"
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
            eprintln!("BASE_STAGE_GUARDED_RPC_FAILURE_{m}");
        }
        result.map_err(adapter_error)
    }
    fn call(&self, m: &str, p: Value) -> cec_swap_core::Result<Value> {
        let result = self.rpc.call(m, p);
        #[cfg(feature = "local-fault-tests")]
        if result.is_err() {
            eprintln!("BASE_STAGE_RPC_FAILURE_{m}");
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
                }
            }
        }
        self.commit()
    }
    /// A failed payout plus historical issuer restrictions is an assumption
    /// failure, independent of the escrow's still-active monetary state.
    fn observe_issuer_failures(&mut self, head: &Header) -> cec_swap_core::Result<()> {
        let Some(disclosure) = &self.recovery.disclosure else {
            return Ok(());
        };
        let public_claim_digest = disclosure.evidence_digest;
        let prefix = calldata("claim(bytes32,bytes32)", &[self.id()]);
        for number in self.recovery.scan_start..=head.number {
            let block = self.call(
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), true]),
            )?;
            let transactions = block["transactions"]
                .as_array()
                .ok_or(cec_swap_core::Error::Observation)?;
            if transactions.len() > 4096 {
                return Err(cec_swap_core::Error::Limit);
            }
            for tx in transactions {
                if tx["to"].as_str().map(str::to_lowercase) != Some(hx(&self.identity.escrow)) {
                    continue;
                }
                let input = raw(&tx["input"])?;
                if input.len() != 68
                    || input[..36] != prefix
                    || digest(&input) != public_claim_digest
                {
                    continue;
                }
                let transaction_hash = hh(&tx["hash"])?;
                let receipt =
                    self.call("eth_getTransactionReceipt", json!([hx(&transaction_hash)]))?;
                if receipt.is_null() || quantity(&receipt["status"])? != 0 {
                    continue;
                }
                let failed_hash = hh(&receipt["blockHash"])?;
                let failed = self.rpc.header(failed_hash).map_err(adapter_error)?;
                if failed.number != number
                    || hh(&block["hash"])? != failed.hash
                    || hh(&receipt["transactionHash"])? != transaction_hash
                    || quantity(&receipt["blockNumber"])? != number as u128
                    || hh(&tx["blockHash"])? != failed.hash
                {
                    return Err(cec_swap_core::Error::Observation);
                }
                let mut ancestor = head.clone();
                while ancestor.number > failed.number {
                    let parent = self.rpc.header(ancestor.parent).map_err(adapter_error)?;
                    if parent.number.checked_add(1) != Some(ancestor.number) {
                        return Err(cec_swap_core::Error::Observation);
                    }
                    ancestor = parent;
                }
                if ancestor != failed
                    || self.rpc.canonical_header(number).map_err(adapter_error)? != failed
                {
                    return Err(cec_swap_core::Error::Observation);
                }
                verify_identity(&self.rpc, &self.identity, failed.hash).map_err(adapter_error)?;
                let active = self
                    .rpc
                    .record(self.identity.escrow, self.id(), failed.hash)
                    .map_err(adapter_error)?;
                if active.state != 1
                    || active.terms != self.terms
                    || failed.timestamp >= self.terms.refund_at
                {
                    continue;
                }
                let query = |signature: &str, words: &[Hash]| -> Option<bool> {
                    let result = self.call("eth_call", json!([{"to":hx(&self.identity.token),"data":hx(&calldata(signature, words))},{"blockHash":hx(&failed.hash),"requireCanonical":true}])).ok()?;
                    let bytes = raw(&result).ok()?;
                    if bytes == word(0) {
                        Some(false)
                    } else if bytes == word(1) {
                        Some(true)
                    } else {
                        None
                    }
                };
                let paused = query("paused()", &[]) == Some(true);
                let denied = query(
                    if self.identity.local_fixture {
                        "denied(address)"
                    } else {
                        "isBlacklisted(address)"
                    },
                    &[addr(self.terms.recipient)],
                ) == Some(true);
                // A public fixed-payee ERC20 simulation has no preimage. Only
                // an explicit EVM revert or canonical false return is failure;
                // connection/provider errors never become issuer evidence.
                let transfer = self.rpc.call("eth_call", json!([{"from":hx(&self.identity.escrow),"to":hx(&self.identity.token),"data":hx(&calldata("transfer(address,uint256)",&[addr(self.terms.recipient),word(self.terms.amount)]))},{"blockHash":hx(&failed.hash),"requireCanonical":true}]));
                let transfer_failed = !paused
                    && !denied
                    && match transfer {
                        Ok(v) => raw(&v).is_ok_and(|bytes| bytes == word(0)),
                        Err(Error::CallReverted) => true,
                        Err(_) => false,
                    };
                for (blocked, kind) in [
                    (paused, AssumptionFailureKind::IssuerPaused),
                    (denied, AssumptionFailureKind::RecipientDenied),
                    (transfer_failed, AssumptionFailureKind::TransferFailed),
                ] {
                    if !blocked
                        || self
                            .recovery
                            .assumption_failures
                            .iter()
                            .any(|e| e.kind == kind)
                    {
                        continue;
                    }
                    let proof = serde_json::to_vec(&json!({"domain":"CEC-BASE-ISSUER-FAILURE-V1","receipt":receipt,"identity":self.identity,"paused":paused,"recipient_denied":denied,"transfer_failed":transfer_failed,"active_terms":active.terms,"public_claim_digest":public_claim_digest})).map_err(|_|cec_swap_core::Error::Observation)?;
                    self.recovery
                        .assumption_failures
                        .push(AssumptionFailureEvidence {
                            kind,
                            agreement_digest: self.recovery.agreement,
                            cursor: Cursor {
                                height: failed.number,
                                block_hash: failed.hash,
                                parent_hash: failed.parent,
                                native_time: failed.timestamp,
                                undo_digest: digest(&failed.hash),
                            },
                            transaction_hash,
                            evidence_digest: digest(&proof),
                            public_claim_digest,
                        });
                }
            }
        }
        self.commit()
    }
    fn terminal_receipt(&self, state: u8, head: &Header) -> cec_swap_core::Result<Hash> {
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
        let receipt = self.rpc.receipt(transaction).map_err(adapter_error)?;
        if !receipt.success
            || receipt.block.number > head.number
            || head.number - receipt.block.number > 8192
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
        Ok(transaction)
    }
    fn discover_funding(&mut self, head: &Header) -> cec_swap_core::Result<()> {
        let topic =
            code_hash(b"Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)");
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
        self.identity.permit_write().map_err(adapter_error)?;
        self.signer_check(signer)?;
        let head = self.rpc.finalized().map_err(adapter_error)?;
        verify_identity(&self.rpc, &self.identity, head.hash).map_err(adapter_error)?;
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
            _ => return Err(cec_swap_core::Error::State),
        };
        let input = match action {
            Action::FundExternal => {
                self.terms
                    .validate(self.identity.escrow, head.timestamp)
                    .map_err(adapter_error)?;
                if self.signer_address != self.terms.funder {
                    return Err(cec_swap_core::Error::Signer);
                }
                let allowance = self.call("eth_call", json!([{"to":hx(&self.identity.token),"data":hx(&calldata("allowance(address,address)",&[addr(self.terms.funder),addr(self.identity.escrow)]))},"latest"]))?;
                if raw(&allowance)? != word(self.terms.amount) {
                    return Err(cec_swap_core::Error::State);
                }
                self.terms.fund_calldata()
            }
            Action::ClaimExternal => {
                if head.timestamp >= self.terms.refund_at {
                    return Err(cec_swap_core::Error::Deadline);
                }
                claim_for_permit(
                    self.id(),
                    &self.terms,
                    a.digest()?,
                    permit.ok_or(cec_swap_core::Error::State)?,
                )
                .map_err(adapter_error)?
            }
            Action::RefundExternal => {
                if head.timestamp < self.terms.refund_at {
                    return Err(cec_swap_core::Error::Deadline);
                }
                refund_calldata(self.id())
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
        let gas: u64 = quantity(&self.call_guarded(
            action,
            permit,
            funding,
            fixture,
            "eth_estimateGas",
            json!([{"from":sender,"to":hx(&self.identity.escrow),"data":hx(&input)}]),
        )?)?
        .try_into()
        .map_err(|_| cec_swap_core::Error::Fee)?;
        let price = quantity(&self.call("eth_gasPrice", json!([]))?)?;
        let fee = price.checked_mul(2).ok_or(cec_swap_core::Error::Fee)?;
        let gas = gas.checked_add(gas / 5).ok_or(cec_swap_core::Error::Fee)?;
        let plan = TransactionPlan {
            chain: 31337,
            signer: self.signer_address,
            to: self.identity.escrow,
            value: 0,
            nonce,
            calldata_digest: digest(&input),
            gas,
            max_fee: fee,
            priority_fee: price.min(1_000_000_000),
            l1_fee_cap: 0,
        };
        if plan.maximum_cost().map_err(adapter_error)? > cap {
            return Err(cec_swap_core::Error::Fee);
        }
        let balance = quantity(&self.call("eth_getBalance", json!([sender, "latest"]))?)?;
        self.recovery
            .nonces
            .reserve(plan.clone(), nonce, balance, self.emergency_reserve)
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
        verify_identity(&self.rpc, &self.identity, head.hash).map_err(adapter_error)?;
        if let Some(saved) = self.recovery.prepared.get(&hex::encode(intent)) {
            if saved.action != previous.action
                || saved.replacement_of != Some(previous.payload_digest)
                || saved.plan.maximum_cost().map_err(adapter_error)? != new_fee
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
            _ => return Err(cec_swap_core::Error::State),
        };
        let mut plan = previous_saved.plan;
        let executable = new_fee
            .checked_sub(plan.l1_fee_cap)
            .and_then(|v| v.checked_sub(plan.value))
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
            json!([hx(&self.signer_address), "latest"]),
        )?)?;
        self.recovery
            .nonces
            .replace(
                plan.clone(),
                1000,
                plan.max_fee,
                balance,
                self.emergency_reserve,
            )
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
        self.identity.permit_write().map_err(adapter_error)?;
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
        crate::transaction::verify_signed(&e.payload, &saved.plan, &saved.input)
            .map_err(adapter_error)?;
        let intent = saved.intent;
        let transaction = code_hash(&e.payload);
        if e.action == Action::FundExternal {
            self.recovery.funding = Some(transaction);
        }
        self.commit()?;
        #[cfg(feature = "local-fault-tests")]
        self.fault(LocalFault::BeforeBroadcast)?;
        if e.action == Action::FundExternal {
            let head = self.rpc.finalized().map_err(adapter_error)?;
            verify_identity(&self.rpc, &self.identity, head.hash).map_err(adapter_error)?;
        }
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
        Ok(adapter::Receipt {
            locator: transaction.to_vec(),
            payload_digest: e.payload_digest,
        })
    }
}
impl<C: NativeCecLeg> ChainAdapter for PairAdapter<C> {
    fn external_network(&self) -> ExternalNetwork {
        ExternalNetwork::BaseUsdc {
            chain_id: self.identity.chain,
            token: self.identity.token,
            contract: self.identity.escrow,
            bytecode: self.identity.escrow_code_hash,
            template: code_hash(b"CEC-BASE-USDC-SWAP-V1"),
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
                assumption_failures: self.recovery.assumption_failures.clone(),
            });
        }
        self.discover_funding(&head)?;
        let record = self
            .rpc
            .record(self.identity.escrow, self.id(), head.hash)
            .map_err(adapter_error)?;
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
            match record.state {
                1 => {
                    let verified = verify_funding_at(
                        &self.rpc,
                        &self.identity,
                        &self.terms,
                        funding,
                        &FinalityPolicy {
                            maximum_head_age: self.finality_policy.maximum_head_age,
                            maximum_ancestry: self.finality_policy.maximum_ancestry,
                            synthetic_local: self.finality_policy.synthetic_local,
                        },
                        &head,
                        observed.max(head.timestamp),
                    )
                    .map_err(adapter_error)?;
                    LegState::Funded(FundedLeg {
                        agreement_digest: a.digest()?,
                        locator: self.id().to_vec(),
                        assurance: Assurance::LocalDevelopment,
                        block_hash: verified.block.hash,
                        cec_branches: None,
                    })
                }
                2 => LegState::Claimed {
                    locator: self.terminal_receipt(2, &head)?.to_vec(),
                    assurance: Assurance::LocalDevelopment,
                },
                3 => LegState::Refunded {
                    locator: self.terminal_receipt(3, &head)?.to_vec(),
                    assurance: Assurance::LocalDevelopment,
                },
                _ => return Err(cec_swap_core::Error::Observation),
            }
        };
        if record.state == 1 {
            self.observe_issuer_failures(&head)?;
        }
        if record.state != 0 {
            self.recovery.funding_proven = true;
            self.commit()?;
        }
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
            assumption_failures: self.recovery.assumption_failures.clone(),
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
        crate::transaction::verify_signed(&e.payload, &saved.plan, &saved.input)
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
        // Native recognition owns its local exact-control checks. General
        // validation may use a secret-bearing Validate IPC and cannot precede it.
        self.validate_effect(a, e)?;
        let accepted = match (e.action, &o.external) {
            (Action::FundExternal, LegState::Funded(f)) => f.assurance.accepted(),
            (Action::FundExternal | Action::ClaimExternal, LegState::Claimed { assurance, .. }) => {
                assurance.accepted()
            }
            (
                Action::FundExternal | Action::RefundExternal,
                LegState::Refunded { assurance, .. },
            ) => assurance.accepted(),
            _ => false,
        };
        if !accepted {
            return Ok(None);
        }
        let transaction = code_hash(&e.payload);
        // Only a public hash crosses the RPC boundary. No raw effect, secret,
        // estimate, signing or submission authority is sent during recognition.
        let receipt_value = self.call("eth_getTransactionReceipt", json!([hx(&transaction)]))?;
        if receipt_value.is_null() {
            return Ok(None);
        }
        let public_raw = self.call("eth_getRawTransactionByHash", json!([hx(&transaction)]))?;
        if public_raw.is_null() {
            return Ok(None);
        }
        if raw(&public_raw)? != e.payload {
            return Err(cec_swap_core::Error::Observation);
        }
        let receipt = self.rpc.receipt(transaction).map_err(adapter_error)?;
        let head = self.rpc.finalized().map_err(adapter_error)?;
        if !receipt.success
            || receipt.transaction != transaction
            || receipt.block.number > head.number
        {
            return Ok(None);
        }
        if self.finality_policy.maximum_head_age == 0
            || self.finality_policy.maximum_ancestry == 0
            || self.finality_policy.maximum_ancestry > 8192
            || !self.finality_policy.synthetic_local
            || self.identity.chain != LOCAL_CHAIN
            || o.observed_at.max(head.timestamp) - head.timestamp
                > self.finality_policy.maximum_head_age
            || head.number - receipt.block.number > self.finality_policy.maximum_ancestry
        {
            return Ok(None);
        }
        verify_identity(&self.rpc, &self.identity, head.hash).map_err(adapter_error)?;
        let observed = self
            .rpc
            .header(o.external_cursor.block_hash)
            .map_err(adapter_error)?;
        if observed.hash != o.external_cursor.block_hash
            || observed.number != o.external_cursor.height
            || observed.parent != o.external_cursor.parent_hash
            || observed.timestamp != o.external_cursor.native_time
            || observed.number > head.number
            || self
                .rpc
                .canonical_header(observed.number)
                .map_err(adapter_error)?
                != observed
        {
            return Ok(None);
        }
        let mut cursor = head.clone();
        while cursor.number > receipt.block.number {
            let parent = self.rpc.header(cursor.parent).map_err(adapter_error)?;
            if parent.number.checked_add(1) != Some(cursor.number)
                || parent.hash != cursor.parent
                || parent.timestamp > cursor.timestamp
            {
                return Ok(None);
            }
            cursor = parent;
        }
        if cursor != receipt.block
            || self
                .rpc
                .canonical_header(cursor.number)
                .map_err(adapter_error)?
                != cursor
            || self
                .rpc
                .canonical_header(head.number)
                .map_err(adapter_error)?
                != head
        {
            return Ok(None);
        }
        let record = self
            .rpc
            .record(self.identity.escrow, self.id(), head.hash)
            .map_err(adapter_error)?;
        if record.terms != self.terms {
            return Ok(None);
        }
        let (topics, data) = match e.action {
            Action::FundExternal if matches!(record.state, 1..=3) => (
                vec![
                    code_hash(
                        b"Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)",
                    ),
                    self.id(),
                    addr(self.terms.funder),
                    addr(self.terms.recipient),
                ],
                [
                    word(self.terms.amount),
                    self.terms.hashlock,
                    word(self.terms.refund_at as u128),
                    self.terms.nonce,
                    self.terms.offer,
                ]
                .concat(),
            ),
            Action::ClaimExternal if record.state == 2 => {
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
                if saved.input.len() != 68 {
                    return Err(cec_swap_core::Error::State);
                }
                (
                    vec![code_hash(b"Claimed(bytes32,bytes32)"), self.id()],
                    saved.input[36..].to_vec(),
                )
            }
            Action::RefundExternal if record.state == 3 => {
                (vec![code_hash(b"Refunded(bytes32)"), self.id()], vec![])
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

#[cfg(test)]
mod tests {
    use super::*;
    use cec_swap_core::terms::{DeadlinePolicy, FeePolicy, Role};
    use std::io::{Read, Write};
    struct NativeRecognitionSpy {
        actions: Vec<Action>,
    }
    struct ObservationNative;
    impl NativeCecLeg for ObservationNative {
        fn observe_native(
            &mut self,
            _: &Agreement,
        ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
            Ok((
                LegState::Unfunded,
                Cursor {
                    height: 0,
                    block_hash: [1; 32],
                    parent_hash: [0; 32],
                    native_time: 105,
                    undo_digest: [0; 32],
                },
                105,
                105,
            ))
        }
        fn validate_native_artifacts(
            &mut self,
            _: &Agreement,
            _: &[u8],
            _: &[u8],
        ) -> cec_swap_core::Result<()> {
            panic!("observation only")
        }
        fn validate_native_lock(&mut self, _: &Agreement, _: &[u8]) -> cec_swap_core::Result<()> {
            panic!("observation only")
        }
        fn prepare_native(
            &mut self,
            _: &Agreement,
            _: Action,
            _: Hash,
            _: &SignerRef,
            _: Option<&ExposurePermit<'_>>,
        ) -> cec_swap_core::Result<PreparedEffect> {
            panic!("observation must never prepare")
        }
        fn validate_native_effect(
            &mut self,
            _: &Agreement,
            _: &PreparedEffect,
        ) -> cec_swap_core::Result<()> {
            panic!("observation only")
        }
        fn submit_native(
            &mut self,
            _: &PreparedEffect,
            _: Option<&ExposurePermit<'_>>,
        ) -> cec_swap_core::Result<adapter::Receipt> {
            panic!("observation must never submit")
        }
    }
    #[test]
    fn observation_uses_one_captured_head_across_active_to_claimed_transition() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        let identity = Identity {
            chain: LOCAL_CHAIN,
            token: [1; 20],
            escrow: [2; 20],
            token_code_hash: code_hash(b"token"),
            escrow_code_hash: code_hash(b"escrow"),
            implementation: None,
            local_fixture: true,
        };
        let policy = FinalityPolicy {
            maximum_head_age: 60,
            maximum_ancestry: 8192,
            synthetic_local: true,
        };
        let a = observation_agreement(&identity, &policy);
        let terms = Terms {
            funder: [6; 20],
            recipient: [5; 20],
            amount: 1,
            hashlock: a.hashlock,
            refund_at: a.external_expiry,
            nonce: a.nonce,
            offer: a.digest().unwrap(),
        };
        let swap = terms.id(LOCAL_CHAIN, identity.escrow, identity.token);
        let funding = [7; 32];
        let claim = [8; 32];
        let funding_topic =
            code_hash(b"Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)");
        let claim_topic = code_hash(b"Claimed(bytes32,bytes32)");
        let fund_data = [
            word(terms.amount),
            terms.hashlock,
            word(terms.refund_at as u128),
            terms.nonce,
            terms.offer,
        ]
        .concat();
        let claim_input = calldata("claim(bytes32,bytes32)", &[swap, [0; 32]]);
        let heads:Vec<Value>=(10u8..=12).map(|n| json!({"number":format!("0x{n:x}"),"hash":hx(&[n;32]),"parentHash":hx(&[n-1;32]),"timestamp":format!("0x{:x}",90+n as u64),"transactions":if n==12 {vec![json!({"to":hx(&identity.escrow),"input":hx(&claim_input),"hash":hx(&claim)})]} else {vec![]}})).collect();
        let fund_log = json!({"address":hx(&identity.escrow),"topics":[hx(&funding_topic),hx(&swap),hx(&addr(terms.funder)),hx(&addr(terms.recipient))],"data":hx(&fund_data),"blockHash":hx(&[10;32]),"transactionHash":hx(&funding),"removed":false});
        let claim_log = json!({"address":hx(&identity.escrow),"topics":[hx(&claim_topic),hx(&swap)],"data":hx(&[0;32]),"blockHash":hx(&[12;32]),"transactionHash":hx(&claim),"removed":false});
        let encoded_terms = [
            addr(terms.funder),
            addr(terms.recipient),
            word(terms.amount),
            terms.hashlock,
            word(terms.refund_at as u128),
            terms.nonce,
            terms.offer,
        ]
        .concat();
        let mut active = encoded_terms.clone();
        active.extend(word(1));
        let mut terminal = encoded_terms;
        terminal.extend(word(2));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let latest_reads = Arc::new(AtomicUsize::new(0));
        let transitioned = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let reads = latest_reads.clone();
        let transition = transitioned.clone();
        let server_identity = identity.clone();
        let server = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            while !server_stop.load(Ordering::SeqCst)
                && started.elapsed() < std::time::Duration::from_secs(10)
            {
                let (mut socket, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                };
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut request = vec![];
                let (boundary, length) = loop {
                    let mut chunk = [0; 4096];
                    let count = socket.read(&mut chunk).unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&chunk[..count]);
                    if let Some(b) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let h = std::str::from_utf8(&request[..b]).unwrap();
                        let l: usize = h
                            .lines()
                            .find_map(|line| {
                                line.to_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(str::to_owned)
                            })
                            .unwrap()
                            .parse()
                            .unwrap();
                        if request.len() >= b + 4 + l {
                            break (b, l);
                        }
                    }
                };
                let body: Value =
                    serde_json::from_slice(&request[boundary + 4..boundary + 4 + length]).unwrap();
                let method = body["method"].as_str().unwrap();
                let params = &body["params"];
                let result = match method {
                    "eth_chainId" => json!("0x7a69"),
                    "eth_getCode" => json!(if params[0] == hx(&server_identity.token) {
                        hx(b"token")
                    } else {
                        hx(b"escrow")
                    }),
                    "eth_getBlockByNumber" => {
                        let at = params[0].as_str().unwrap();
                        if at == "latest" {
                            reads.fetch_add(1, Ordering::SeqCst);
                            heads[if transition.load(Ordering::SeqCst) {
                                2
                            } else {
                                1
                            }]
                            .clone()
                        } else if at == "pending" {
                            json!({"transactions":[{"to":hx(&server_identity.escrow),"input":hx(&claim_input),"hash":hx(&claim)}]})
                        } else {
                            let n = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap();
                            heads[(n - 10) as usize].clone()
                        }
                    }
                    "eth_getBlockByHash" => heads
                        .iter()
                        .find(|h| h["hash"] == params[0])
                        .unwrap()
                        .clone(),
                    "eth_call" => {
                        let data = params[0]["data"].as_str().unwrap();
                        if data == "0x313ce567" {
                            json!(hx(&word(6)))
                        } else if data.starts_with(&hx(&calldata("swaps(bytes32)", &[swap])[..4])) {
                            let at = params[1]["blockHash"].as_str().unwrap();
                            if at == hx(&[11; 32]) {
                                transition.store(true, Ordering::SeqCst);
                                json!(hx(&active))
                            } else {
                                assert_eq!(at, hx(&[12; 32]));
                                json!(hx(&terminal))
                            }
                        } else {
                            json!(hx(&word(0)))
                        }
                    }
                    "eth_getLogs" => {
                        if params[0]["topics"][0] == hx(&funding_topic) {
                            json!([fund_log.clone()])
                        } else {
                            assert_eq!(params[0]["topics"][0], hx(&claim_topic));
                            json!([claim_log.clone()])
                        }
                    }
                    "eth_getTransactionReceipt" => {
                        let is_fund = params[0] == hx(&funding);
                        json!({"transactionHash":if is_fund{hx(&funding)}else{hx(&claim)},"blockHash":if is_fund{hx(&[10;32])}else{hx(&[12;32])},"status":"0x1","logs":[if is_fund{fund_log.clone()}else{claim_log.clone()}]})
                    }
                    _ => panic!("unexpected fixture RPC method {method}"),
                };
                let response =
                    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":result})).unwrap();
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                )
                .unwrap();
                socket.write_all(&response).unwrap();
            }
        });
        let rpc = LocalRpc::new(endpoint).unwrap();
        let recovery = Recovery {
            agreement: a.digest().unwrap(),
            funding: Some(funding),
            funding_proven: true,
            nonces: NonceBook::default(),
            scan_start: 10,
            disclosure: None,
            prepared: BTreeMap::new(),
            assumption_failures: vec![],
        };
        let directory = std::env::current_dir()
            .unwrap()
            .join("../../.local/swap-base")
            .join(format!(
                "head-boundary-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal = EncryptedJournal::create(
            &directory.join("journal"),
            &directory.join("keyring"),
            &serde_json::to_vec(&recovery).unwrap(),
        )
        .unwrap();
        let signer = SignerRef {
            provider: "observation-only".into(),
            key_reference: "PUBLIC_FIXTURE".into(),
            scheme: SignerScheme::EvmTransaction,
        };
        let mut pair = PairAdapter {
            native: ObservationNative,
            rpc,
            identity,
            terms,
            signer,
            signer_address: [6; 20],
            emergency_reserve: 0,
            finality_policy: policy,
            journal,
            recovery,
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
        };
        let first = pair.observe(&a);
        let second = pair.observe(&a);
        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
        assert!(
            transitioned.load(Ordering::SeqCst),
            "fixture advanced exactly after pinned active record read"
        );
        let first = first.expect(
            "active captured H11 must remain a coherent observation despite later H12 claim",
        );
        assert_eq!(first.external_cursor.height, 11);
        assert_eq!(first.external_cursor.block_hash, [11; 32]);
        assert!(matches!(first.external, LegState::Funded(_)));
        assert!(first.public_disclosure.is_some());
        let second = second.expect("next captured terminal H12 must report claimed");
        assert_eq!(second.external_cursor.height, 12);
        assert_eq!(second.external_cursor.block_hash, [12; 32]);
        assert!(matches!(second.external, LegState::Claimed { .. }));
        assert!(second.public_disclosure.is_some());
        assert_eq!(
            latest_reads.load(Ordering::SeqCst),
            2,
            "one latest head per observation; no funding re-fetch or generic retry"
        );
    }
    impl NativeCecLeg for NativeRecognitionSpy {
        fn observe_native(
            &mut self,
            _: &Agreement,
        ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
            panic!("recognition must not call observation here")
        }
        fn validate_native_artifacts(
            &mut self,
            _: &Agreement,
            _: &[u8],
            _: &[u8],
        ) -> cec_swap_core::Result<()> {
            panic!("unexpected artifact validation")
        }
        fn validate_native_lock(&mut self, _: &Agreement, _: &[u8]) -> cec_swap_core::Result<()> {
            panic!("unexpected lock validation")
        }
        fn prepare_native(
            &mut self,
            _: &Agreement,
            _: Action,
            _: Hash,
            _: &SignerRef,
            _: Option<&ExposurePermit<'_>>,
        ) -> cec_swap_core::Result<PreparedEffect> {
            panic!("recognition must not prepare")
        }
        fn validate_native_effect(
            &mut self,
            _: &Agreement,
            _: &PreparedEffect,
        ) -> cec_swap_core::Result<()> {
            panic!("general Validate can export native secret bytes")
        }
        fn submit_native(
            &mut self,
            _: &PreparedEffect,
            _: Option<&ExposurePermit<'_>>,
        ) -> cec_swap_core::Result<adapter::Receipt> {
            panic!("recognition must not submit")
        }
        fn confirmed_native_effect(
            &mut self,
            a: &Agreement,
            e: &PreparedEffect,
            _: &LegState,
        ) -> cec_swap_core::Result<Option<adapter::Receipt>> {
            assert_eq!(e.agreement_digest, a.digest()?);
            assert_eq!(e.payload_digest, digest(&e.payload));
            self.actions.push(e.action);
            Ok(Some(adapter::Receipt {
                locator: vec![17],
                payload_digest: e.payload_digest,
            }))
        }
    }
    fn observation_agreement(identity: &Identity, policy: &FinalityPolicy) -> Agreement {
        Agreement {
            schema: 1,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::BaseUsdc {
                chain_id: LOCAL_CHAIN,
                token: identity.token,
                contract: identity.escrow,
                bytecode: identity.escrow_code_hash,
                template: code_hash(b"CEC-BASE-USDC-SWAP-V1"),
            },
            cec_gross: 100,
            cec_min_receive: 90,
            external_gross: 1,
            external_min_receive: 1,
            fees: FeePolicy {
                cec_native_fee: 10,
                external_funding_max: 1000,
                external_claim_max: 1000,
                external_refund_max: 1000,
                external_withdrawal_max: 0,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![1],
            cec_refund_destination: vec![2],
            external_claim_destination: vec![5; 20],
            external_refund_destination: vec![6; 20],
            hashlock: hash_secret(&[0; 32]).unwrap(),
            cec_expiry: 10000,
            cec_activation_cutoff: 10,
            cec_minimum_remaining: 100,
            cec_fee_policy: [5; 32],
            external_expiry: 2000,
            quote_expiry: 1000,
            confirmation_policy: policy.digest(LOCAL_CHAIN),
            deadlines: DeadlinePolicy {
                cec_refund_earliest: 9990,
                external_refund_earliest: 1990,
                external_refund_latest: 2010,
                external_resolution_budget: 30,
                secret_observation_budget: 10,
                cec_claim_budget: 30,
                cec_recovery_budget: 30,
                external_claim_budget: 30,
                safety_margin: 10,
                max_observation_age: 60,
                clock_uncertainty: 5,
                cec_clock_lag_max: 10,
                external_clock_lag_max: 10,
                latest_new_exposure: 1000,
            },
            nonce: [7; 32],
            cec_identity: [8; 32],
            external_identity: [9; 32],
            adapter_version: 1,
        }
    }
    #[test]
    fn native_confirmation_routes_before_secret_exporting_validation() {
        // One harmless chain-id response constructs the local RPC object. The
        // server then closes; any RPC by native recognition would fail the test.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = vec![];
            loop {
                let mut chunk = [0; 1024];
                let count = socket.read(&mut chunk).unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&chunk[..count]);
                if let Some(boundary) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&request[..boundary]).unwrap();
                    let length: usize = headers
                        .lines()
                        .find_map(|line| {
                            line.to_lowercase()
                                .strip_prefix("content-length: ")
                                .map(str::to_owned)
                        })
                        .unwrap()
                        .parse()
                        .unwrap();
                    if request.len() >= boundary + 4 + length {
                        break;
                    }
                }
            }
            let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x7a69"}"#;
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });
        let rpc = LocalRpc::new(endpoint).unwrap();
        server.join().unwrap();
        let identity = Identity {
            chain: LOCAL_CHAIN,
            token: [1; 20],
            escrow: [2; 20],
            token_code_hash: [3; 32],
            escrow_code_hash: [4; 32],
            implementation: None,
            local_fixture: true,
        };
        let policy = FinalityPolicy {
            maximum_head_age: 60,
            maximum_ancestry: 8192,
            synthetic_local: true,
        };
        let a = observation_agreement(&identity, &policy);
        let agreement = a.digest().unwrap();
        let recovery = Recovery {
            agreement,
            funding: None,
            funding_proven: false,
            nonces: NonceBook::default(),
            scan_start: 0,
            disclosure: None,
            prepared: BTreeMap::new(),
            assumption_failures: vec![],
        };
        let path = std::env::current_dir()
            .unwrap()
            .join("../../.local/swap-base")
            .join(format!(
                "native-routing-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal = EncryptedJournal::create(
            &path.join("journal"),
            &path.join("keyring"),
            &serde_json::to_vec(&recovery).unwrap(),
        )
        .unwrap();
        let signer = SignerRef {
            provider: "routing-fixture".into(),
            key_reference: "public-fixture".into(),
            scheme: SignerScheme::CecNative,
        };
        let mut pair = PairAdapter {
            native: NativeRecognitionSpy { actions: vec![] },
            rpc,
            identity,
            terms: Terms {
                funder: [6; 20],
                recipient: [5; 20],
                amount: 1,
                hashlock: a.hashlock,
                refund_at: a.external_expiry,
                nonce: a.nonce,
                offer: agreement,
            },
            signer: signer.clone(),
            signer_address: [6; 20],
            emergency_reserve: 0,
            finality_policy: policy,
            journal,
            recovery,
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
        };
        for action in [Action::FundCec, Action::ClaimCec, Action::RefundCec] {
            // Public routing fixture only; this does not prove native control validity.
            let payload = vec![action.tag(), 0];
            let effect = PreparedEffect {
                action,
                agreement_digest: agreement,
                adapter_version: 1,
                signer: signer.clone(),
                payload_digest: digest(&payload),
                payload,
                fee: 10,
                replacement_of: None,
            };
            let cursor = Cursor {
                height: 0,
                block_hash: [1; 32],
                parent_hash: [0; 32],
                native_time: 100,
                undo_digest: [0; 32],
            };
            let observed = Observation {
                agreement_digest: agreement,
                cec: LegState::Claimed {
                    locator: vec![17],
                    assurance: Assurance::LocalDevelopment,
                },
                external: LegState::Unfunded,
                cec_cursor: cursor.clone(),
                external_cursor: cursor,
                common_now_latest: 100,
                observed_at: 100,
                public_disclosure: None,
                assumption_failures: vec![],
            };
            assert_eq!(
                pair.confirmed_effect(&a, &effect, &observed)
                    .unwrap()
                    .unwrap()
                    .payload_digest,
                effect.payload_digest
            );
        }
        assert_eq!(
            pair.native.actions,
            [Action::FundCec, Action::ClaimCec, Action::RefundCec]
        );
        // Retain this owned encrypted test journal; no production state is touched.
    }
}
