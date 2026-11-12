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
        let mut digest = Sha256::new();
        digest.update(b"CEC-RECOVERED-START-INVENTORY-v1\0");
        digest.update(self.generation().to_le_bytes());
        digest.update(encode(self.metadata()?)?.as_slice());
        let mut cursor = None;
        loop {
            let page = self.engine.page(cursor.as_ref(), 32)?;
            for (key, raw) in page.rows {
                if !self.receive_only_row(&key, &raw)? {
                    // Includes all reservation, workflow, outgoing, DPoS and
                    // swap domains, orphan rows and unsupported future kinds.
                    // Refusal is read-only: UNKNOWN and locks are not changed.
                    return Err(WalletError::RecoveryGuarded);
                }
                digest.update((key.len() as u64).to_le_bytes());
                digest.update(&key);
                digest.update((raw.len() as u64).to_le_bytes());
                digest.update(raw.as_slice());
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(digest.finalize().into())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypted_store(
        rows: Vec<(Vec<u8>, Vec<u8>)>,
        pending: bool,
    ) -> (std::path::PathBuf, WalletStore) {
        let metadata = Metadata {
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
        };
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
                committed_generation: 0,
                final_operation_failure: None,
                intent_reservation_failure: None,
            },
        )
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
