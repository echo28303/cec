//! Owning recovered-Start census. S05B permits only a completely enumerated
//! receive-only account; original outgoing work stays retained for S06 review.
//! The closed list is deliberate: an unknown/new domain is not a zero count.
use super::*;

impl WalletStore {
    pub(crate) fn recovered_start_inventory(&mut self) -> Result<Id> {
        self.ensure_committed()?;
        let metadata = self.metadata()?;
        if metadata.seed_only_guard
            || metadata.contradiction_guard
            || metadata.operation_count != 0
            || metadata.receipt_count != 0
            || metadata.intent_count != 0
            || metadata.active_ordinary != 0
            || metadata.completion.ordinary_open != 0
            || metadata.completion.object_remaining != 0
            || metadata.completion.head_remaining != 0
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let census = self.recovered_operation_inventory()?;
        if !census.operations.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(census.digest)
    }
}

impl WalletStore {
    fn receive_only_row(&mut self, key: &[u8], raw: &[u8]) -> Result<bool> {
        if key.starts_with(b"p/s25-workflow/") {
            // Only contact-trust observations are inert. Workflow operations,
            // requests and proof authorizations sharing this retained namespace
            // must not be mistaken for contact history.
            let Ok(contact) = decode::<pndr_workflow_store::TrustedContact>(raw) else {
                return Ok(false);
            };
            let mut digest = Sha256::new();
            digest.update(b"CEC-PNDR-S25-WORKFLOW-OBSERVATION\x01");
            digest.update(encode(&contact)?.as_slice());
            if key != super::key(b"p/s25-workflow/", &digest.finalize().into())
                || contact.label.is_empty()
                || contact.label.len() > 128
                || contact.label.chars().any(char::is_control)
                || self.pndr_workflow_contact(&contact.root)?.is_none()
            {
                return Err(WalletError::Artifact);
            }
            return Ok(true);
        }
        if key.starts_with(b"p/nd1-contact-observation/")
            || key.starts_with(b"p/index/nd1-contact/")
        {
            let contact: pndr_contact_store::ContactData = decode(raw)?;
            if contact.conflict.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            crate::pndr_send_contact::audit_contact_data(&contact)?;
            let metadata = self.metadata()?;
            let binding = metadata.binding.as_ref().ok_or(WalletError::Network)?;
            if contact.context
                != [
                    metadata.network,
                    binding.config,
                    metadata.profile,
                    binding.genesis,
                ]
                .concat()
            {
                return Err(WalletError::Network);
            }
            let expected = if key.starts_with(b"p/nd1-contact-observation/") {
                let mut digest = Sha256::new();
                digest.update(b"CEC-PNDR-S21-CONTACT-OBSERVATION\x01");
                digest.update(encode(&contact)?.as_slice());
                super::key(b"p/nd1-contact-observation/", &digest.finalize().into())
            } else {
                current_key(b"nd1-contact/", &contact.root)?
                    .as_bytes()
                    .to_vec()
            };
            return Ok(key == expected);
        }
        if key == b"p/private-transport-v1/" {
            return Ok(true);
        }
        for (prefix, suffix) in [
            (b"p/nam-note/".as_slice(), 32),
            (b"p/nam-commitment/".as_slice(), 32),
            (b"p/nam-note-association/".as_slice(), 32),
            (b"p/nam-note-spent/".as_slice(), 32),
            (b"p/nam-note-position/".as_slice(), 8),
            (b"p/nam-delivery/".as_slice(), 8),
            (b"p/event/".as_slice(), 8),
            (b"p/index/public-payment/".as_slice(), 32),
            (b"p/index/nam-delivery-state/".as_slice(), 8),
            (b"p/index/s25-contact/".as_slice(), 32),
            (b"p/index/s06-contact-acceptance/".as_slice(), 32),
        ] {
            if key.starts_with(prefix) && key.len() == prefix.len() + suffix {
                return Ok(true);
            }
        }
        Ok(matches!(
            key,
            b"p/index/nam-delivery-progress/" | b"p/index/nam-delivery-ring/"
        ))
    }
}

/// Complete bounded inventory, shared by restricted observation and terminal
/// startup. Financial meaning still belongs to the existing owning readers.
pub(crate) struct RecoveredInventory {
    pub(crate) digest: Id,
    pub(crate) operations: Vec<pndr_workflow_store::WorkflowOperation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveredReviewAdmission {
    command: [u8; 16],
    native: Id,
    request_sha256: Id,
    evidence: Id,
}

impl WalletStore {
    /// Backend comparison/persistence seam. `current` is freshly authenticated
    /// by recovered_review under the same sole writer; a native grant for stale
    /// DATA cannot reach any durable admission or financial queue.
    pub(crate) fn admit_recovered_review(
        &mut self,
        operation: &pndr_workflow_store::WorkflowOperation,
        current: &crate::native_session_operation_review::RecoveredOperationSelection,
        attempted: &crate::native_session_operation_review::RecoveredOperationSelection,
    ) -> Result<()> {
        if current != attempted || current.command_id != hex::encode(operation.command) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.retain_recovered_review(operation, attempted)
    }
    /// A small immutable attempt marker, not a second financial journal. Cold
    /// history never grants authority; the original engine owns every effect.
    pub(crate) fn retain_recovered_review(
        &mut self,
        operation: &pndr_workflow_store::WorkflowOperation,
        selection: &crate::native_session_operation_review::RecoveredOperationSelection,
    ) -> Result<()> {
        let mut k = key(b"p/recovered-operation-review/", &operation.native_command);
        k.extend(selection.evidence);
        if let Some(old) = self.optional::<RecoveredReviewAdmission>(&k)? {
            if old.command != operation.command
                || old.native != operation.native_command
                || old.request_sha256 != selection.request_sha256
                || old.evidence != selection.evidence
            {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(());
        }
        let mut batch = self.batch();
        batch.retained(
            k,
            &RecoveredReviewAdmission {
                command: operation.command,
                native: operation.native_command,
                request_sha256: selection.request_sha256,
                evidence: selection.evidence,
            },
        )?;
        self.commit(batch)
    }
    pub(crate) fn recovered_original_finalized(&mut self, original: Id) -> Result<bool> {
        if self
            .engine
            .read(current_key(b"active-intent/", &original)?.as_bytes())?
            .is_some()
            || self
                .engine
                .read(current_key(b"completion/", &original)?.as_bytes())?
                .is_some()
        {
            return Ok(false);
        }
        Ok(self
            .optional::<CompletionCredit>(&key(b"p/credit-final/", &original))?
            .is_some_and(|credit| credit.id == original && credit.done == 15))
    }
    pub(crate) fn recovered_operation_inventory(&mut self) -> Result<RecoveredInventory> {
        self.recovered_operation_inventory_bounded(65536, 64 * 1024 * 1024)
    }
    fn recovered_operation_inventory_bounded(
        &mut self,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<RecoveredInventory> {
        use std::collections::{BTreeMap, BTreeSet};
        self.ensure_committed()?;
        let metadata = self.metadata()?.clone();
        metadata.validate()?;
        if metadata.seed_only_guard || metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        // Both work and pages are bounded. Exhaustion is incomplete, never an
        // eligibility decision based on a displayed prefix of the inventory.
        let mut rows = Vec::new();
        let mut total = 0usize;
        let mut cursor = None;
        loop {
            let page = self.engine.page(cursor.as_ref(), 32)?;
            for row in page.rows {
                total = total
                    .checked_add(row.0.len() + row.1.len())
                    .ok_or(WalletError::Limit)?;
                if rows.len() >= max_rows || total > max_bytes {
                    return Err(WalletError::Limit);
                }
                rows.push(row);
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let mut operations = BTreeMap::new();
        let workflow_prefix = b"p/index/s25-operation/";
        for (k, raw) in &rows {
            if k.starts_with(workflow_prefix) {
                let op: pndr_workflow_store::WorkflowOperation = decode(raw)?;
                if k.as_slice()
                    != [workflow_prefix.as_slice(), &op.command]
                        .concat()
                        .as_slice()
                    || !matches!(op.intent, pndr_workflow_store::WorkflowIntent::Payment(_))
                    || op.delivery().request_id.is_some()
                    || self.pndr_workflow_operation(&op.command)?.as_ref() != Some(&op)
                    || operations.insert(op.native_command, op).is_some()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        let mut intents = BTreeMap::new();
        let mut transactions = BTreeMap::new();
        let mut blobs = BTreeMap::new();
        let mut allowed = BTreeSet::new();
        for op in operations.values() {
            let command_key = [b"p/index/s25-operation/".as_slice(), &op.command].concat();
            allowed.insert(command_key);
            allowed.insert(
                current_key(b"s25-native/", &op.native_command)?
                    .as_bytes()
                    .to_vec(),
            );
            for kind in [
                b"s25-proof-dispatch/".as_slice(),
                b"s25-initial-protection/",
            ] {
                allowed.insert(current_key(kind, &op.native_command)?.as_bytes().to_vec());
            }
            if self.pndr_send_request(&op.native_command)?.is_some() {
                let intent = self.intent_data(&op.native_command)?;
                if self.required::<Id>(&sequence_key(b"p/intent-seq/", intent.sequence))?
                    != intent.id
                {
                    return Err(WalletError::Artifact);
                }
                let active: Option<Id> =
                    self.optional(current_key(b"active-intent/", &intent.id)?.as_bytes())?;
                match self.intent_state(&intent.id)? {
                    Some(IntentState::Prepared)
                        if active == Some(intent.id) && self.pndr_outbox(&intent.id)?.is_none() =>
                    {
                        ()
                    }
                    Some(IntentState::Proved { tx })
                        if active.is_none()
                            && self
                                .pndr_outbox(&intent.id)?
                                .is_some_and(|outbox| outbox.tx == tx) =>
                    {
                        ()
                    }
                    _ => return Err(WalletError::RecoveryGuarded),
                }
                allowed.insert(key(b"p/intent/", &intent.id));
                allowed.insert(sequence_key(b"p/intent-seq/", intent.sequence));
                allowed.insert(key(b"p/nam-send-request/", &intent.id));
                allowed.insert(
                    current_key(b"proof-intent/", &intent.id)?
                        .as_bytes()
                        .to_vec(),
                );
                allowed.insert(
                    current_key(b"active-intent/", &intent.id)?
                        .as_bytes()
                        .to_vec(),
                );
                for prefix in [b"p/credit-assignment/".as_slice(), b"p/credit-final/"] {
                    allowed.insert(key(prefix, &intent.id));
                }
                allowed.insert(current_key(b"completion/", &intent.id)?.as_bytes().to_vec());
                intents.insert(intent.id, intent);
            }
            if let Some(outbox) = self.pndr_outbox(&op.native_command)? {
                let retained = self.operation(&outbox.tx)?.ok_or(WalletError::Artifact)?;
                blobs.insert(retained.bytes.id, retained.bytes.clone());
                allowed.insert(key(b"p/nam-send-outbox/", &op.native_command));
                if self
                    .pndr_submission_acknowledgment(&op.native_command, Some(&outbox))?
                    .is_some()
                {
                    allowed.insert(key(
                        pndr_send_store::SUBMISSION_ACKNOWLEDGMENT,
                        &op.native_command,
                    ));
                }
                allowed.insert(key(b"p/op/", &outbox.tx));
                allowed.insert(sequence_key(OP_SEQUENCE, retained.sequence));
                if self.required::<Id>(&key(b"p/credit-owner/", &outbox.tx))? != op.native_command {
                    return Err(WalletError::RecoveryGuarded);
                }
                allowed.insert(key(b"p/credit-owner/", &outbox.tx));
                allowed.insert(current_key(b"state/", &outbox.tx)?.as_bytes().to_vec());
                if let Some(receipt) = self.receipt(&outbox.tx)? {
                    blobs.insert(receipt.bytes.id, receipt.bytes.clone());
                    allowed.insert(key(b"p/receipt/", &outbox.tx));
                    allowed.insert(sequence_key(RECEIPT_SEQUENCE, receipt.sequence));
                    for nf in &retained.candidate_scope {
                        let mut scope = key(b"p/receipt-scope/", nf);
                        scope.extend(outbox.tx);
                        if self.required::<Id>(&scope)? != outbox.tx
                            || self.receipt_for_input(nf)? != Some(outbox.tx)
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        allowed.insert(scope);
                        allowed.insert(current_key(b"receipt-final/", nf)?.as_bytes().to_vec());
                    }
                }
                for index in 0..outbox.outputs.len() {
                    allowed.insert(pndr_send_store::frame_key(
                        &op.native_command,
                        index,
                        cec_crypto::pndr_nd1::Purpose::Delivery,
                    )?);
                }
                transactions.insert(outbox.tx, (op.native_command, retained));
            }
        }
        for (id, blob) in &blobs {
            allowed.insert(key(b"p/blob/", id));
            for chunk in 0..blob.chunks {
                allowed.insert(chunk_key(id, chunk));
            }
        }
        // Count actual primary rows as well as indexes; extra/orphan originals
        // cannot hide behind internally consistent lifetime counters.
        let count =
            |prefix: &[u8]| rows.iter().filter(|(k, _)| k.starts_with(prefix)).count() as u64;
        if count(b"p/intent/") != metadata.intent_count
            || count(b"p/op/") != metadata.operation_count
            || count(b"p/receipt/") != metadata.receipt_count
            || intents.len() as u64 != metadata.intent_count
            || transactions.len() as u64 != metadata.operation_count
        {
            return Err(WalletError::Artifact);
        }
        for (nf, lock) in self.inspection_locks()? {
            let inputs = if let Some(intent) = intents.get(&lock.original) {
                &intent.inputs
            } else if let Some((_, op)) = transactions.get(&lock.original) {
                &op.owned_real_inputs
            } else {
                return Err(WalletError::RecoveryGuarded);
            };
            if !inputs.contains(&nf) {
                return Err(WalletError::RecoveryGuarded);
            }
            allowed.insert(lock_key(&nf)?.as_bytes().to_vec());
        }
        let mut digest = Sha256::new();
        digest.update(b"CEC-RECOVERED-OPERATIONS-INVENTORY-v1\0");
        digest.update(self.generation().to_le_bytes());
        digest.update(encode(&metadata)?.as_slice());
        for (k, raw) in rows {
            let supported = if k.starts_with(b"p/s25-workflow/") {
                self.recovered_payment_workflow_row(&k, &raw)?
            } else if k.starts_with(b"p/recovered-operation-review/") {
                let admission: RecoveredReviewAdmission = decode(&raw)?;
                let op = operations
                    .get(&admission.native)
                    .ok_or(WalletError::RecoveryGuarded)?;
                k == [
                    key(b"p/recovered-operation-review/", &admission.native),
                    admission.evidence.to_vec(),
                ]
                .concat()
                    && admission.command == op.command
                    && admission.evidence != [0; 32]
                    && admission.request_sha256
                        == crate::native_session_operation_review::original_request_sha256(
                            &crate::pndr_api::Command::Confirm {
                                command_id: hex::encode(op.command),
                                quote: op.delivery().clone(),
                            },
                        )?
            } else if allowed.contains(&k) {
                true
            } else {
                self.receive_only_row(&k, &raw)?
            };
            if !supported {
                return Err(WalletError::RecoveryGuarded);
            }
            digest.update((k.len() as u64).to_le_bytes());
            digest.update(&k);
            digest.update((raw.len() as u64).to_le_bytes());
            digest.update(raw.as_slice());
        }
        let mut operations: Vec<_> = operations.into_values().collect();
        operations.sort_by_key(|operation| operation.command);
        Ok(RecoveredInventory {
            digest: digest.finalize().into(),
            operations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypted_store(
        rows: Vec<(Vec<u8>, Vec<u8>)>,
        pending: bool,
    ) -> (std::path::PathBuf, WalletStore) {
        encrypted_store_metadata(rows, test_metadata(pending))
    }
    fn test_metadata(pending: bool) -> Metadata {
        Metadata {
            schema: DOMAIN.into(),
            seed: [0; 32],
            network: [1; 32],
            profile: [2; 32],
            binding: Some(BindingData {
                config: [3; 32],
                genesis: [4; 32],
            }),
            seed_only_guard: false,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: u64::from(pending),
            public_scan_count: 0,
            active_ordinary: u16::from(pending),
            admission: Admission { ordinary_active: 4 },
            completion: CompletionBudget::default(),
        }
    }
    fn encrypted_store_metadata(
        rows: Vec<(Vec<u8>, Vec<u8>)>,
        metadata: Metadata,
    ) -> (std::path::PathBuf, WalletStore) {
        let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
            encode(&metadata).unwrap().to_vec(),
            [12; 32],
            [13; 32],
            rows,
        );
        (
            directory,
            WalletStore {
                engine,
                metadata,
                committed_metadata: None,
                #[cfg(feature = "pndr-send-candidate")]
                dpos_owner_checked_generation: None,
                committed_generation: 0,
                final_operation_failure: None,
                intent_reservation_failure: None,
            },
        )
    }

    fn payment_rows(count: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
        use crate::pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance};
        let quote = Quote {
            admission: None,
            quote_id: hex::encode([8; 32]),
            legs: vec![QuoteLeg {
                payment: PaymentLeg {
                    root_hex: hex::encode([11; 32]),
                    asset_hex: hex::encode([0; 32]),
                    amount: 10,
                },
                bundle_id_hex: hex::encode([12; 32]),
                policy_commitment_hex: hex::encode([13; 32]),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: hex::encode([14; 32]),
            sender_policy_commitment_hex: hex::encode([15; 32]),
            sender_bundle_generation: 1,
            network_hex: hex::encode([1; 32]),
            config_hex: hex::encode([3; 32]),
            profile_hex: hex::encode([2; 32]),
            genesis_hex: hex::encode([4; 32]),
            fee: 1,
            memo: String::new(),
            request_id: None,
            valid_until: 1000,
            service_allowance: ServiceAllowance::Covered,
        };
        assert!(quote.valid());
        fn retained<T: Serialize>(value: &T) -> (Vec<u8>, Vec<u8>) {
            let raw = encode(value).unwrap();
            let mut hash = Sha256::new();
            hash.update(b"CEC-PNDR-S25-WORKFLOW-OBSERVATION\x01");
            hash.update(raw.as_slice());
            (
                key(b"p/s25-workflow/", &hash.finalize().into()),
                raw.to_vec(),
            )
        }
        let mut rows = Vec::new();
        for id in 1..=count {
            // Reverse native identities catch command/native paging confusion.
            let operation = pndr_workflow_store::WorkflowOperation {
                request_association: None,
                command: [id; 16],
                native_command: [255 - id; 32],
                intent: pndr_workflow_store::WorkflowIntent::Payment(quote.clone()),
            };
            rows.push((
                [b"p/index/s25-operation/".as_slice(), &operation.command].concat(),
                encode(&operation).unwrap().to_vec(),
            ));
            rows.push(retained(&operation));
            rows.push((
                current_key(b"s25-native/", &operation.native_command)
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                encode(&operation.command).unwrap().to_vec(),
            ));
            rows.push(retained(&operation.command));
        }
        rows
    }

    #[test]
    fn recovered_census_exhaustion_and_persisted_counter_mismatch_preserve_rows() {
        let (directory, mut store) = encrypted_store(payment_rows(2), false);
        let before = store.engine.page(None, 32).unwrap().rows;
        for (rows, bytes) in [(1, usize::MAX), (usize::MAX, 1)] {
            assert!(matches!(
                store.recovered_operation_inventory_bounded(rows, bytes),
                Err(WalletError::Limit)
            ));
            assert_eq!(before, store.engine.page(None, 32).unwrap().rows);
        }
        assert_eq!(
            store
                .recovered_operation_inventory()
                .unwrap()
                .operations
                .len(),
            2
        );
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
        for counter in 0..3 {
            let mut metadata = test_metadata(false);
            match counter {
                0 => metadata.operation_count = 1,
                1 => metadata.receipt_count = 1,
                _ => metadata.intent_count = 1,
            }
            metadata.validate().unwrap();
            let (directory, mut store) = encrypted_store_metadata(payment_rows(1), metadata);
            let before = store.engine.page(None, 32).unwrap().rows;
            assert!(matches!(
                store.recovered_operation_inventory(),
                Err(WalletError::Artifact)
            ));
            assert_eq!(before, store.engine.page(None, 32).unwrap().rows);
            drop(store);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn recovered_stale_selection_with_fresh_exact_grant_reaches_backend_persistence_refusal() {
        use crate::interactive_authority::InteractiveAuthority;
        use crate::native_session_operation_review::RecoveredOperationSelection;
        use crate::runtime_ipc::TypedRuntimeCommand;
        let (prior_directory, mut prior) = encrypted_store(payment_rows(1), false);
        let prior_cut = prior.recovered_operation_inventory().unwrap().digest;
        drop(prior);
        std::fs::remove_dir_all(prior_directory).unwrap();
        let (directory, mut store) = encrypted_store(payment_rows(2), false);
        let operation = store.pndr_workflow_operation(&[1; 16]).unwrap().unwrap();
        let current = RecoveredOperationSelection {
            command_id: hex::encode(operation.command),
            evidence: store.recovered_operation_inventory().unwrap().digest,
            request_sha256: crate::native_session_operation_review::original_request_sha256(
                &crate::pndr_api::Command::Confirm {
                    command_id: hex::encode(operation.command),
                    quote: operation.delivery().clone(),
                },
            )
            .unwrap(),
        };
        let mut stale = current.clone();
        stale.evidence = prior_cut;
        assert_ne!(stale.evidence, current.evidence);
        let gate = InteractiveAuthority::new([12; 32], false, [13; 32]).unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let command = TypedRuntimeCommand::RecoveredOperationContinue {
            selection: stale.clone(),
        };
        // A separate fresh exact grant passes native authority; refusal below
        // therefore exercises the real backend comparison/persistence seam.
        let preview = gate.preview_runtime(&session, &command).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        gate.admit_runtime(Some(&grant), &command).unwrap();
        let before = store.engine.page(None, 32).unwrap().rows;
        assert!(matches!(
            store.admit_recovered_review(&operation, &current, &stale),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(before, store.engine.page(None, 32).unwrap().rows);
        assert_eq!(
            store
                .recovered_operation_inventory()
                .unwrap()
                .operations
                .len(),
            2
        );
        assert!(
            !store
                .pndr_workflow_proof_dispatched(&operation.native_command)
                .unwrap()
        );
        assert!(store.inspection_locks().unwrap().is_empty());
        assert!(gate.admit_runtime(Some(&grant), &command).is_err());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovered_pending_census_joins_all_encrypted_pages_without_start_authority() {
        let (directory, mut store) = encrypted_store(payment_rows(35), false);
        let before = store.engine.generation();
        let first = store.recovered_operation_inventory().unwrap();
        assert_eq!(first.operations.len(), 35);
        assert!(
            first
                .operations
                .windows(2)
                .all(|pair| pair[0].command < pair[1].command)
        );
        assert_eq!(
            first.digest,
            store.recovered_operation_inventory().unwrap().digest
        );
        assert_eq!(before, store.engine.generation());
        assert!(matches!(
            store.recovered_start_inventory(),
            Err(WalletError::RecoveryGuarded)
        ));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovered_history_finalizer_selects_only_exact_encrypted_original() {
        // Real encrypted owning indexes, with two valid accepted obligations.
        // This exercises the same selector used before owning lock finalization;
        // no synthetic Completed flag or monetary outcome is supplied.
        let (directory, mut store) = encrypted_store(payment_rows(2), false);
        let before = store.engine.generation();
        let selected = crate::pndr_owner_services::history_reconciliation_operations(
            &mut store,
            Some([254; 32]),
            None,
        )
        .unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].command, [1; 16]);
        assert!(
            crate::pndr_owner_services::history_reconciliation_operations(
                &mut store,
                Some([254; 32]),
                Some([1; 16])
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            crate::pndr_owner_services::history_reconciliation_operations(
                &mut store,
                Some([253; 32]),
                None
            )
            .unwrap()[0]
                .command
                == [2; 16]
        );
        assert!(
            crate::pndr_owner_services::history_reconciliation_operations(
                &mut store,
                Some([252; 32]),
                None
            )
            .is_err()
        );
        assert_eq!(
            store
                .recovered_operation_inventory()
                .unwrap()
                .operations
                .len(),
            2
        );
        assert_eq!(before, store.engine.generation());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovered_pending_census_refuses_missing_indexes_or_unknown_sibling() {
        for missing in [b"p/index/s25-native/".as_slice(), b"p/s25-workflow/"] {
            let mut rows = payment_rows(2);
            let index = rows
                .iter()
                .position(|(k, _)| k.starts_with(missing))
                .unwrap();
            rows.remove(index);
            let (directory, mut store) = encrypted_store(rows, false);
            assert!(store.recovered_operation_inventory().is_err());
            drop(store);
            std::fs::remove_dir_all(directory).unwrap();
        }
        let mut rows = payment_rows(2);
        rows.push((
            key(b"p/future-funded-work/", &[41; 32]),
            encode(&[42; 32]).unwrap().to_vec(),
        ));
        let (directory, mut store) = encrypted_store(rows, false);
        assert!(matches!(
            store.recovered_operation_inventory(),
            Err(WalletError::RecoveryGuarded)
        ));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
        let (directory, mut store) = encrypted_store(payment_rows(1), true);
        assert!(store.recovered_operation_inventory().is_err());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovered_start_encrypted_original_reservation_is_read_only() {
        // Genuine current encrypted records, decoded/joined by production
        // readers. This bounded DATA component case creates no proof or send.
        let original = [21; 32];
        let input = [22; 32];
        let intent = IntentData {
            id: original,
            snapshot: CursorData {
                height: 6,
                state_hash: [23; 32],
            },
            anchor: [24; 32],
            inputs: vec![input],
            receiver: vec![25; 32],
            sequence: 1,
            witnesses: vec![WitnessData {
                position: 0,
                siblings: vec![[0; 32]; 32],
            }],
            selection_hash: [26; 32],
        };
        let rows = vec![
            (
                key(b"p/intent/", &original),
                encode(&intent).unwrap().to_vec(),
            ),
            (
                sequence_key(b"p/intent-seq/", 1),
                encode(&original).unwrap().to_vec(),
            ),
            (
                current_key(b"proof-intent/", &original)
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                encode(&IntentState::Prepared).unwrap().to_vec(),
            ),
            (
                current_key(b"active-intent/", &original)
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                encode(&original).unwrap().to_vec(),
            ),
            (
                lock_key(&input).unwrap().as_bytes().to_vec(),
                encode(&LockData { original }).unwrap().to_vec(),
            ),
        ];
        for _encrypted_copy in 0..2 {
            let (directory, mut store) = encrypted_store(rows.clone(), true);
            let retained = store.intent_data(&original).unwrap();
            assert_eq!(retained.inputs, vec![input]);
            assert!(matches!(
                store.intent_state(&original).unwrap(),
                Some(IntentState::Prepared)
            ));
            assert_eq!(
                store.lock_data(&input).unwrap().unwrap().original,
                retained.id
            );
            let before = store.engine.page(None, 32).unwrap().rows;
            assert!(matches!(
                store.recovered_start_inventory(),
                Err(WalletError::RecoveryGuarded)
            ));
            assert_eq!(before, store.engine.page(None, 32).unwrap().rows);
            assert!(store.operation(&original).unwrap().is_none());
            drop(store);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn recovered_start_unknown_or_unsupported_rows_cannot_be_cleared_by_zero_counters() {
        for row in [
            b"p/index/lock/".as_slice(),
            b"p/swap-funding/",
            b"p/index/runtime/unreviewed",
            b"p/future-funded-work/",
        ] {
            let mut key = row.to_vec();
            key.extend([41; 32]);
            let (directory, mut store) = encrypted_store(
                vec![(
                    key,
                    encode(&LockData { original: [42; 32] }).unwrap().to_vec(),
                )],
                false,
            );
            let before = store.engine.page(None, 32).unwrap().rows;
            assert!(matches!(
                store.recovered_start_inventory(),
                Err(WalletError::RecoveryGuarded)
            ));
            assert!(store.recovered_operation_inventory().is_err());
            assert_eq!(before, store.engine.page(None, 32).unwrap().rows);
            drop(store);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn recovered_start_clean_census_is_current_and_read_only() {
        let policy_row = (
            b"p/private-transport-v1/".to_vec(),
            encode(&vec![1u8]).unwrap().to_vec(),
        );
        let (directory, mut store) = encrypted_store(vec![policy_row], false);
        let before = store.engine.page(None, 32).unwrap().rows;
        let first = store.recovered_start_inventory().unwrap();
        assert_eq!(first, store.recovered_start_inventory().unwrap());
        assert_eq!(before, store.engine.page(None, 32).unwrap().rows);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
