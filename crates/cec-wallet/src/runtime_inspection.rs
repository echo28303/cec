//! Bounded owner-local DATA inspection under the original stopped writer.
//! It restores the protected public view; it supplies no spending capability.
//! These projections contain private linkage/value and belong in controlled
//! owner-only evidence. No key, seed, rho, rseed, witness or raw blob is exported.
use super::*;
use orchard::note::ExtractedNoteCommitment;

#[derive(Serialize)]
pub struct OwnedNoteInspection {
    pub origin_hex: String,
    pub nullifier_hex: String,
    pub commitment_hex: String,
    pub recipient_hex: String,
    pub value_atomic: u64,
    pub position: Option<u64>,
    pub spent_by_hex: Option<String>,
    pub reserved: bool,
    pub sealed: bool,
    pub witness_verified: bool,
}

#[derive(Serialize)]
pub struct InventoryInspection {
    pub schema: &'static str,
    pub generation: u64,
    pub verified_height: u64,
    pub private_scan_height: u64,
    pub state_hash_hex: String,
    pub next_receiver: [u8; 11],
    pub next_change: [u8; 11],
    pub operation_count: u64,
    pub receipt_count: u64,
    pub intent_count: u64,
    pub active_ordinary: u16,
    pub active_recovery: u16,
    pub fee_atomic: u64,
    pub lock_count: usize,
    pub unspent_lock_count: usize,
    pub notes: Vec<OwnedNoteInspection>,
}

impl RuntimeEnvironment {
    /// Requires an intact Joint selection and sole owning lease after shutdown.
    /// No migration, download, scan, reservation or private selection occurs.
    /// A finite 32-note bound deliberately excludes bulk benchmark inventories.
    pub fn inspect_inventory(
        &self,
        configuration: &Path,
        deadline: Instant,
    ) -> Result<InventoryInspection> {
        check_deadline(deadline)?;
        let config = self.configuration(configuration)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        check_cache_separation(&config)?;
        if selected_format(&config.keyring_dir)? != SelectedFormat::Joint {
            return Err(RuntimeError::PrivateState);
        }
        let id = wallet_identity(&config.keyring_dir)?;
        let objects = config.wallet_dir.join("indexed-objects-v2");
        let public = public_pages(&config);
        check_public_separation(&config, &objects, &public)?;
        let head = OpenedJointHead::open(
            &config.keyring_dir,
            &objects.join("objects"),
            self.context(),
            id,
        )
        .map_err(head_error)?;
        let mut store = WalletStore::open_joint(&objects, head).map_err(wallet_error)?;
        let mut view = VerifiedIncremental::restore(
            &self.genesis,
            store.joint_head().map_err(wallet_error)?,
            &public,
        )
        .map_err(|_| RuntimeError::PublicCacheRepairRequired)?;
        let metadata = store.metadata().map_err(wallet_error)?.clone();
        let binding = metadata
            .binding
            .as_ref()
            .ok_or(RuntimeError::PrivateState)?;
        let floor = metadata
            .private_floor
            .as_ref()
            .ok_or(RuntimeError::PrivateState)?;
        if metadata.seed_only_guard
            || metadata.contradiction_guard
            || metadata.network != view.context().network
            || metadata.profile != view.context().profile
            || binding.config != view.context().config
            || binding.genesis != view.genesis_hash()
            || binding.fee != view.network_descriptor().fee()
            || metadata.recovery_v2 != view.network_descriptor().recovery_v2_enabled()
            || metadata.public_scan_count != view.payment_count()
            || floor.height != view.height()
            || floor.state_hash != view.state_hash()
            || metadata.observed_floor.as_ref() != metadata.private_floor.as_ref()
        {
            return Err(RuntimeError::PrivateState);
        }
        let seed = store.seed_copy().map_err(wallet_error)?;
        let spending = SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
            .map_err(|_| RuntimeError::PrivateState)?;
        let fvk = FullViewingKey::from(&spending);
        let mut notes = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let (all_notes, all_locks) = store.inspection_notes_and_locks().map_err(wallet_error)?;
        for data in all_notes {
            check_deadline(deadline)?;
            let nf = data.nullifier;
            if notes.len() >= 32 || !seen.insert(nf) {
                return Err(RuntimeError::PrivateState);
            }
            let note = crate::wallet_v2::reconstruct(&data, &fvk).map_err(wallet_error)?;
            if note.value().inner() != data.value {
                return Err(RuntimeError::PrivateState);
            }
            let witness_verified = if let Some(position) = data.position {
                let witness = view.witness(position).map_err(|_| RuntimeError::History)?;
                if view
                    .commitment(position)
                    .map_err(|_| RuntimeError::History)?
                    != data.commitment
                    || u64::from(witness.position()) != position
                    || witness
                        .root(ExtractedNoteCommitment::from(note.commitment()))
                        .to_bytes()
                        != view.root()
                {
                    return Err(RuntimeError::PrivateState);
                }
                true
            } else {
                false
            };
            notes.push(OwnedNoteInspection {
                origin_hex: hex::encode(data.origin),
                nullifier_hex: hex::encode(nf),
                commitment_hex: hex::encode(data.commitment),
                value_atomic: data.value,
                position: data.position,
                recipient_hex: hex::encode(data.recipient),
                spent_by_hex: view
                    .spend(&nf)
                    .map_err(|_| RuntimeError::History)?
                    .map(hex::encode),
                reserved: store.lock_data(&nf).map_err(wallet_error)?.is_some(),
                sealed: view
                    .sealed_by(&nf)
                    .map_err(|_| RuntimeError::History)?
                    .is_some(),
                witness_verified,
            });
        }
        let mut unspent_lock_count = 0;
        for (nf, _) in &all_locks {
            if !seen.contains(nf) {
                return Err(RuntimeError::PrivateState);
            }
            if view.spend(nf).map_err(|_| RuntimeError::History)?.is_none() {
                unspent_lock_count += 1;
            }
        }
        store
            .check_joint_selection(view.selection_hash())
            .map_err(wallet_error)?;
        check_deadline(deadline)?;
        Ok(InventoryInspection {
            schema: "cec-wallet-inventory-inspection-v1",
            generation: store.generation(),
            verified_height: view.height(),
            private_scan_height: floor.height,
            state_hash_hex: hex::encode(view.state_hash()),
            next_receiver: metadata.next_receiver,
            next_change: metadata.next_change,
            operation_count: metadata.operation_count,
            receipt_count: metadata.receipt_count,
            intent_count: metadata.intent_count,
            active_ordinary: metadata.active_ordinary,
            active_recovery: metadata.active_recovery,
            fee_atomic: binding.fee,
            lock_count: all_locks.len(),
            unspent_lock_count,
            notes,
        })
    }
}
