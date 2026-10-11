//! Native escrow preparation and payout discovery using independently replayed
//! CEC history. Private amounts and frozen bytes have no logging representation.
use super::*;
use cec_crypto::swap::{SwapBranch, SwapPublicTerms, VerifiedSwapLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EscrowOutbox {
    pub(super) intent: Id,
    pub(super) request_digest: Id,
    pub(super) lock_id: Id,
    pub(super) bytes: Vec<u8>,
    pub(super) inputs: [Id; 2],
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelfPreparationOutbox {
    pub(super) intent: Id,
    pub(super) request_digest: Id,
    pub(super) transaction: Id,
}
/// Returned only after genuine local proof verification and encrypted durable
/// input locks. This object cannot be submitted as an ordinary payment.
pub struct EscrowSubmission {
    lock_id: Id,
    bytes: Vec<u8>,
}
impl EscrowSubmission {
    pub fn lock_id(&self) -> Id {
        self.lock_id
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
pub enum EscrowPreparation {
    /// Submit the ordinary self-payment and wait for normal checkpoint finality,
    /// then retry the same escrow request. Original inputs stay ordinarily locked.
    SelfPreparation(Submission),
    Ready(EscrowSubmission),
}
impl Wallet {
    /// Read-only consensus state already accepted by this wallet's independent
    /// signed-history verifier. No local reservations or secret notes are exposed.
    pub fn synchronized_ledger(&self) -> Result<&Ledger> {
        self.healthy()?;
        self.ledger.as_ref().ok_or(WalletError::NotSynchronized)
    }
    /// Amounts/destinations are local private inputs. Terms must already bind the
    /// canonical signed agreement and fresh secret salt from the shared engine.
    pub fn prepare_escrow(
        &mut self,
        crypto: &NativeCrypto,
        intent: Id,
        terms: &SwapPublicTerms,
        claim: &PaymentRequest,
        refund: &PaymentRequest,
    ) -> Result<EscrowPreparation> {
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if terms.context != ledger.payment_context()
            || terms.genesis_hash != ledger.genesis_hash()
            || claim.network != self.disk.network
            || refund.network != self.disk.network
            || refund.amount != claim.amount
        {
            return Err(WalletError::Network);
        }
        let mut canonical = terms.encode().map_err(|_| WalletError::Request)?;
        canonical.extend_from_slice(&claim.receiver.to_raw_address_bytes());
        canonical.extend_from_slice(&claim.amount.to_le_bytes());
        canonical.extend_from_slice(&refund.receiver.to_raw_address_bytes());
        let digest: Id = Sha256::digest(&canonical).into();
        if let Some(saved) = self.disk.escrows.iter().find(|row| row.intent == intent) {
            if saved.request_digest != digest {
                return Err(WalletError::Request);
            }
            // Exact bytes remain reusable even when original inputs were consumed.
            return Ok(EscrowPreparation::Ready(EscrowSubmission {
                lock_id: saved.lock_id,
                bytes: saved.bytes.clone(),
            }));
        }
        if let Some(saved) = self
            .disk
            .escrow_preparations
            .iter()
            .find(|row| row.intent == intent)
        {
            if saved.request_digest != digest {
                return Err(WalletError::Request);
            }
            if !ledger.applied().contains_key(&saved.transaction) {
                return Ok(EscrowPreparation::SelfPreparation(
                    self.retry(&saved.transaction)?,
                ));
            }
        }
        if self.disk.escrows.len() >= MAX_OPERATIONS {
            return Err(WalletError::Limit);
        }
        let required = u128::from(claim.amount) + u128::from(terms.context.fee);
        let available: Vec<_> = self
            .notes
            .values()
            .filter(|n| n.state == NoteState::Spendable && n.note.value().inner() > 0)
            .collect();
        // Always use two *real* inputs, including when one note alone suffices.
        let pair = available.iter().enumerate().find_map(|(i, a)| {
            available.iter().enumerate().skip(i + 1).find_map(|(j, b)| {
                (u128::from(a.note.value().inner()) + u128::from(b.note.value().inner())
                    >= required)
                    .then_some((i, j))
            })
        });
        let Some((i, j)) = pair else {
            // A single large note can be split by the standard native payment
            // path. Its two outputs must be checkpointed before escrow proving.
            let candidate = available
                .iter()
                .filter(|n| {
                    u128::from(n.note.value().inner()) >= required + u128::from(terms.context.fee)
                })
                .min_by_key(|n| n.note.value().inner())
                .ok_or(WalletError::Insufficient)?;
            let total = candidate
                .note
                .value()
                .inner()
                .checked_sub(terms.context.fee)
                .ok_or(WalletError::Arithmetic)?;
            let amount = total / 2;
            if amount == 0 {
                return Err(WalletError::Insufficient);
            }
            let receiver = self.receiver()?;
            let request = PaymentRequest::from_address(&receiver, &self.disk.network, amount)?;
            let payment =
                self.prepare_payment_inner(crypto, &request, None, None, Some((intent, digest)))?;
            return Ok(EscrowPreparation::SelfPreparation(payment));
        };
        let sk = self.spending_key()?;
        let fvk = FullViewingKey::from(&sk);
        let mut inputs = Vec::with_capacity(2);
        let mut nfs = [Id::default(); 2];
        let mut sum = 0u128;
        for (slot, index) in [i, j].into_iter().enumerate() {
            let n = available[index];
            sum += u128::from(n.note.value().inner());
            nfs[slot] = n.nullifier;
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note: n.note,
                path: ledger
                    .tree()
                    .witness(n.position.ok_or(WalletError::Note)?)
                    .map_err(|_| WalletError::Note)?,
            });
        }
        let change = u64::try_from(sum - required).map_err(|_| WalletError::Arithmetic)?;
        let mut next = self.disk.clone();
        let refund_address = refund.receiver;
        let refund_scope = fvk
            .scope_for_address(&refund_address)
            .ok_or(WalletError::Note)?;
        let change_address = fvk.address_at(
            zip32::DiversifierIndex::from(next.next_change),
            Scope::Internal,
        );
        increment_diversifier(&mut next.next_change)?;
        let claim_outputs = [
            PaymentOutput::new(claim.receiver, claim.amount),
            PaymentOutput::new(change_address, change),
        ];
        let refund_outputs = [
            PaymentOutput::new(refund_address, claim.amount),
            PaymentOutput::new(change_address, change),
        ];
        let bytes = crypto
            .build_swap_lock(
                terms,
                &inputs,
                &claim_outputs,
                &refund_outputs,
                ledger.tree().root(),
            )
            .map_err(|_| WalletError::Crypto)?;
        let verified = crypto
            .verify_swap_lock(
                &bytes,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if nfs.iter().any(|nf| !verified.nullifiers().contains(nf)) {
            return Err(WalletError::Note);
        }
        verified
            .check_private_output(
                SwapBranch::Refund,
                &fvk.to_ivk(refund_scope),
                &refund_address,
                claim.amount,
            )
            .map_err(|_| WalletError::Note)?;
        let lock_id = *verified.lock_id();
        next.escrow_preparations.retain(|row| row.intent != intent);
        next.escrows.push(EscrowOutbox {
            intent,
            request_digest: digest,
            lock_id,
            bytes: bytes.clone(),
            inputs: nfs,
        });
        crate::swap_fault::point("branches-before")?;
        self.persist(next)?;
        crate::swap_fault::point("branches-after")?;
        for nf in nfs {
            self.notes.get_mut(&nf).ok_or(WalletError::Note)?.state = NoteState::Pending;
        }
        Ok(EscrowPreparation::Ready(EscrowSubmission {
            lock_id,
            bytes,
        }))
    }
    /// Independently inspect the frozen exact claim output before external funding.
    pub fn inspect_escrow_output(
        &self,
        crypto: &NativeCrypto,
        bytes: &[u8],
        branch: SwapBranch,
        expected: &PaymentRequest,
    ) -> Result<VerifiedSwapLock> {
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if expected.network != self.disk.network {
            return Err(WalletError::Network);
        }
        let lock = crypto
            .verify_swap_lock(
                bytes,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Crypto)?;
        let fvk = self.viewing_key()?;
        let scope = fvk
            .scope_for_address(&expected.receiver)
            .ok_or(WalletError::Note)?;
        lock.check_private_output(
            branch,
            &fvk.to_ivk(scope),
            &expected.receiver,
            expected.amount,
        )
        .map_err(|_| WalletError::Request)?;
        Ok(lock)
    }
    pub fn escrow_outbox(&self, intent: Id) -> Result<EscrowSubmission> {
        self.healthy()?;
        let saved = self
            .disk
            .escrows
            .iter()
            .find(|row| row.intent == intent)
            .ok_or(WalletError::UnknownOperation)?;
        Ok(EscrowSubmission {
            lock_id: saved.lock_id,
            bytes: saved.bytes.clone(),
        })
    }
}

/// Versioned typed interface consumed by CLI and a native desktop frontend.
/// CEC destinations are canonical 43-byte Orchard raw addresses; decoding and
/// network identity stay in this native wallet, outside frontend authority.
impl Wallet {
    pub fn prepare_signed_escrow(
        &mut self,
        crypto: &NativeCrypto,
        intent: Id,
        quote: &cec_swap_core::terms::SignedAgreement,
        salt: &cec_swap_core::Secret,
        activation_cutoff: u64,
        minimum_remaining: u64,
    ) -> Result<EscrowPreparation> {
        quote.verify().map_err(|_| WalletError::Request)?;
        if activation_cutoff != quote.terms.cec_activation_cutoff
            || minimum_remaining != quote.terms.cec_minimum_remaining
        {
            return Err(WalletError::Request);
        }
        let a = &quote.terms;
        if a.native_suite != 1 {
            return Err(WalletError::Network);
        }
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if a.cec_genesis != ledger.genesis_hash()
            || a.cec_network != self.disk.network
            || a.cec_configuration != ledger.context().config
            || a.native_profile != self.disk.profile
            || a.fees.cec_native_fee != ledger.payment_context().fee
        {
            return Err(WalletError::Network);
        }
        let decode = |bytes: &[u8]| -> Result<Address> {
            let raw: [u8; 43] = bytes.try_into().map_err(|_| WalletError::Address)?;
            Option::<Address>::from(Address::from_raw_address_bytes(&raw))
                .ok_or(WalletError::Address)
        };
        let claim = PaymentRequest {
            network: self.disk.network,
            receiver: decode(&a.cec_claim_destination)?,
            amount: a.cec_min_receive,
        };
        let refund = PaymentRequest {
            network: self.disk.network,
            receiver: decode(&a.cec_refund_destination)?,
            amount: a.cec_min_receive,
        };
        let terms = SwapPublicTerms {
            context: ledger.payment_context(),
            genesis_hash: a.cec_genesis,
            capability_version: cec_crypto::swap::SWAP_CAPABILITY_VERSION,
            nonce: a.nonce,
            secret_hash: a.hashlock,
            expiry_unix_seconds: a.cec_expiry,
            activation_cutoff_unix_seconds: activation_cutoff,
            minimum_remaining_seconds: minimum_remaining,
            fee_policy_id: a.cec_fee_policy,
            private_terms_commitment: a
                .private_commitment(salt)
                .map_err(|_| WalletError::Request)?,
        };
        self.prepare_escrow(crypto, intent, &terms, &claim, &refund)
    }
    /// The returned record belongs to the independently authenticated history
    /// already scanned into this wallet. An RPC funding acknowledgement is absent.
    pub fn finalized_escrow(
        &self,
        crypto: &NativeCrypto,
        lock_id: Id,
    ) -> Result<cec_ledger::SwapRecord> {
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        let r = ledger
            .swap_record(&lock_id)
            .ok_or(WalletError::UnknownOperation)?;
        if !matches!(
            r.status,
            cec_ledger::SwapStatus::Active
                | cec_ledger::SwapStatus::Claimed
                | cec_ledger::SwapStatus::Refunded
        ) || r
            .scope
            .iter()
            .any(|nf| ledger.spends().get(nf) != Some(&r.lock_id))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let lock = crypto
            .verify_swap_lock(
                &r.lock,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if *lock.lock_id() != lock_id || *lock.nullifiers() != r.scope {
            return Err(WalletError::History);
        }
        Ok(r.clone())
    }
    /// Verifies a fixed-output native claim and its authenticated deadline before
    /// export. The shared engine is the sole producer of the exposure permit.
    pub fn escrow_claim_entry(
        &self,
        crypto: &NativeCrypto,
        lock_id: Id,
        permit: &cec_swap_core::adapter::ExposurePermit<'_>,
    ) -> Result<Vec<u8>> {
        if self.disk.swap_restore_uncertain && permit.valid_until().is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let r = self.finalized_escrow(crypto, lock_id)?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        let lock = crypto
            .verify_swap_lock(
                &r.lock,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if r.status != cec_ledger::SwapStatus::Active
            || cec_crypto::swap::secret_hash(permit.secret()) != lock.terms().secret_hash
            || !ledger
                .block_context()
                .time
                .ok_or(WalletError::History)?
                .before_second(lock.terms().expiry_unix_seconds)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        permit
            .check_disclosure_time()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        cec_core::swap::Control::Claim {
            lock_id,
            secret: *permit.secret(),
        }
        .encode_entry()
        .map_err(|_| WalletError::Artifact)
    }
    pub fn escrow_refund_entry(&self, crypto: &NativeCrypto, lock_id: Id) -> Result<Vec<u8>> {
        let r = self.finalized_escrow(crypto, lock_id)?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        let lock = crypto
            .verify_swap_lock(
                &r.lock,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if r.status != cec_ledger::SwapStatus::Active
            || ledger
                .block_context()
                .time
                .ok_or(WalletError::History)?
                .before_second(lock.terms().expiry_unix_seconds)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        cec_core::swap::Control::Refund { lock_id }
            .encode_entry()
            .map_err(|_| WalletError::Artifact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imported_swap_uncertainty_is_durable_and_separate_from_seed_guard() {
        let root = crate::tests::scratch();
        let wallet_dir = root.join("wallet");
        let keyring = root.join("keyring");
        let mut wallet = Wallet::create(
            &wallet_dir,
            &keyring,
            [91; 32],
            cec_crypto::reference_profile_id(),
        )
        .unwrap();
        assert!(!wallet.imported_swaps_uncertain());
        assert!(!wallet.disk.seed_only_guard);
        wallet.mark_imported_swaps_uncertain().unwrap();
        wallet.mark_imported_swaps_uncertain().unwrap();
        drop(wallet);
        let wallet = Wallet::open(&wallet_dir, &keyring).unwrap();
        assert!(wallet.imported_swaps_uncertain());
        assert!(!wallet.disk.seed_only_guard);
        assert!(wallet.disk.operations.is_empty());
    }
    /// Component gate uses authentic native proving/decryption and durable
    /// encrypted state; signed nine-validator integration is a separate gate.
    #[test]
    #[ignore = "genuine native proving; run explicitly in optimized profile"]
    fn native_escrow_outbox_private_inspection_restart_and_input_locks() {
        let root = crate::tests::scratch();
        let crypto = NativeCrypto::new();
        let keys = (0..4)
            .map(|_| crate::tests::fresh_signing_key())
            .collect::<Vec<_>>();
        let mut raw: serde_json::Value =
            serde_json::from_slice(&crate::tests::descriptor(&keys)).unwrap();
        raw["schema_version"] = serde_json::json!("cec-network-descriptor-v3");
        raw["recovery_contract"] = serde_json::json!(cec_ledger::descriptor::RECOVERY_V2_CONTRACT);
        raw["swap_contract"] = serde_json::json!(cec_ledger::descriptor::SWAP_CONTRACT);
        raw["swap_fee_policy_id_hex"] = serde_json::json!(hex::encode([9; 32]));
        raw["consensus_limits"]["max_frame_bytes"] = serde_json::json!(1048576);
        let raw = cec_core::cj::encode(&raw).unwrap();
        let descriptor = cec_ledger::NetworkDescriptor::parse(&raw).unwrap();
        let network = descriptor.network_id();
        let profile = descriptor.profile_id();
        let (adir, akey) = (root.join("alice"), root.join("alice-keyring"));
        let mut a = Wallet::create(&adir, &akey, network, profile).unwrap();
        let mut b = Wallet::create(
            &root.join("bob"),
            &root.join("bob-keyring"),
            network,
            profile,
        )
        .unwrap();
        let a1 = a.receiver().unwrap();
        let a2 = a.receiver().unwrap();
        let ba = b.receiver().unwrap();
        let outputs = [
            PaymentOutput::new(address::decode_address(&a1, &network).unwrap(), 60),
            PaymentOutput::new(address::decode_address(&a2, &network).unwrap(), 40),
        ];
        let genesis = cec_ledger::generate_genesis(&crypto, &descriptor, &outputs).unwrap();
        let ledger =
            Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        for wallet in [&mut a, &mut b] {
            wallet
                .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
                .unwrap();
        }
        let claim = PaymentRequest::from_address(&ba, &network, 90).unwrap();
        let refund = PaymentRequest::from_address(&a1, &network, 90).unwrap();
        let terms = SwapPublicTerms {
            context: ledger.payment_context(),
            genesis_hash: ledger.genesis_hash(),
            capability_version: 1,
            nonce: [7; 32],
            secret_hash: cec_crypto::swap::secret_hash(&[8; 32]),
            expiry_unix_seconds: 300,
            activation_cutoff_unix_seconds: 100,
            minimum_remaining_seconds: 10,
            fee_policy_id: [9; 32],
            private_terms_commitment: [10; 32],
        };
        let EscrowPreparation::Ready(first) = a
            .prepare_escrow(&crypto, [12; 32], &terms, &claim, &refund)
            .unwrap()
        else {
            panic!("unexpected self-preparation")
        };
        b.inspect_escrow_output(&crypto, first.bytes(), SwapBranch::Claim, &claim)
            .unwrap();
        let wrong = PaymentRequest::from_address(&ba, &network, 89).unwrap();
        assert!(
            b.inspect_escrow_output(&crypto, first.bytes(), SwapBranch::Claim, &wrong)
                .is_err()
        );
        assert_eq!(a.balances().unwrap().pending, 100);
        drop(a);
        let mut reopened = Wallet::open(&adir, &akey).unwrap();
        reopened
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .unwrap();
        let EscrowPreparation::Ready(retry) = reopened
            .prepare_escrow(&crypto, [12; 32], &terms, &claim, &refund)
            .unwrap()
        else {
            panic!("not exact retry")
        };
        assert_eq!(first.bytes(), retry.bytes());
        assert_eq!(reopened.balances().unwrap().pending, 100);
        assert!(
            reopened
                .prepare_escrow(&crypto, [12; 32], &terms, &wrong, &refund)
                .is_err()
        );
        assert!(reopened.prepare_payment(&crypto, &claim).is_err());
        drop(reopened);
        let mut source = crate::migration_v2::LockedLegacySource::open(&adir, &akey).unwrap();
        source.prepare_wallet_identity().unwrap();
        let source = source.release().unwrap();
        assert_eq!(source.disk_data().escrows.len(), 1);
        assert_eq!(source.disk_data().escrows[0].bytes, first.bytes());
    }
}

/// Private receive proof after selected outputs enter the native note tree.
/// Amounts are exposed only to this explicit wallet call and never logs.
pub struct EscrowReceived {
    pub owned_amount: u128,
    pub owned_outputs: usize,
    pub spendable_outputs: usize,
    pub checkpoint_height: u64,
}

impl Wallet {
    /// A fresh imported bundle cannot establish its latest private disclosure
    /// history. Preserve all native reservations and allow monitoring/refunds;
    /// require independently observed-public engine authority for recovery claims.
    pub fn mark_imported_swaps_uncertain(&mut self) -> Result<()> {
        self.healthy()?;
        if self.disk.swap_restore_uncertain {
            return Ok(());
        }
        let mut next = self.disk.clone();
        next.swap_restore_uncertain = true;
        self.persist(next)
    }
    pub fn imported_swaps_uncertain(&self) -> bool {
        self.disk.swap_restore_uncertain
    }
}
impl Wallet {
    pub fn escrow_received(
        &self,
        crypto: &NativeCrypto,
        lock_id: Id,
        expected: &PaymentRequest,
    ) -> Result<EscrowReceived> {
        let record = self.finalized_escrow(crypto, lock_id)?;
        if !matches!(
            record.status,
            cec_ledger::SwapStatus::Claimed | cec_ledger::SwapStatus::Refunded
        ) {
            return Err(WalletError::NotSynchronized);
        }
        let branch = if record.status == cec_ledger::SwapStatus::Claimed {
            SwapBranch::Claim
        } else {
            SwapBranch::Refund
        };
        self.inspect_escrow_output(crypto, &record.lock, branch, expected)?;
        let ledger = self.synchronized_ledger()?;
        let notes: Vec<_> = self
            .notes
            .values()
            .filter(|n| n.origin == lock_id && n.note.recipient() == expected.receiver)
            .collect();
        let owned_amount = notes.iter().try_fold(0u128, |v, n| {
            v.checked_add(u128::from(n.note.value().inner()))
                .ok_or(WalletError::Arithmetic)
        })?;
        if owned_amount != u128::from(expected.amount) || notes.iter().any(|n| n.position.is_none())
        {
            return Err(WalletError::Note);
        }
        Ok(EscrowReceived {
            owned_amount,
            owned_outputs: notes.len(),
            spendable_outputs: notes
                .iter()
                .filter(|n| n.state == NoteState::Spendable)
                .count(),
            checkpoint_height: ledger.height(),
        })
    }
}

impl Wallet {
    /// Exact note/nullifier provenance for post-settlement ordinary re-spending.
    /// Inclusion or a balance change alone cannot establish this result.
    pub fn received_swap_spent_by(
        &self,
        crypto: &NativeCrypto,
        lock_id: Id,
        branch: SwapBranch,
        expected: &PaymentRequest,
        ordinary_txid: Id,
    ) -> Result<bool> {
        let record = self.finalized_escrow(crypto, lock_id)?;
        let selected = match record.status {
            cec_ledger::SwapStatus::Claimed => SwapBranch::Claim,
            cec_ledger::SwapStatus::Refunded => SwapBranch::Refund,
            _ => return Ok(false),
        };
        if selected != branch {
            return Err(WalletError::Request);
        }
        self.escrow_received(crypto, lock_id, expected)?;
        let ledger = self.synchronized_ledger()?;
        let operation = self
            .disk
            .operations
            .iter()
            .find(|op| op.tx == ordinary_txid)
            .ok_or(WalletError::UnknownOperation)?;
        let payment = crypto
            .verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if payment.kind() != PaymentKind::Ordinary
            || *payment.tx_id() != ordinary_txid
            || !ledger.applied().contains_key(&ordinary_txid)
        {
            return Ok(false);
        }
        let matching: Vec<_> = self
            .notes
            .values()
            .filter(|n| n.origin == lock_id && n.note.recipient() == expected.receiver)
            .collect();
        Ok(!matching.is_empty()
            && matching.iter().all(|n| {
                operation.inputs.contains(&n.nullifier)
                    && payment.nullifiers().contains(&n.nullifier)
                    && ledger.spends().get(&n.nullifier) == Some(&ordinary_txid)
            }))
    }
}
