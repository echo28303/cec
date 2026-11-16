//! Protected S21 contact history DATA, in the ordinary encrypted wallet index.
//! Retained observations and the selected floor travel with full wallet recovery.
use super::*;
const PREFIX: &[u8] = b"nd1-contact/";
const RETAINED: &[u8] = b"p/nd1-contact-observation/";
pub(crate) const MAX_CONTACT_RECORDS: usize = 4;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactData {
    pub root: Id,
    pub context: Vec<u8>,
    pub history: Vec<Vec<u8>>,
    pub highwater: u64,
    pub conflict: Option<Vec<Vec<u8>>>,
}
impl WalletStore {
    pub(crate) fn pndr_contact(&mut self, root: &Id) -> Result<Option<ContactData>> {
        self.ensure_committed()?;
        let value: Option<ContactData> = self.optional(current_key(PREFIX, root)?.as_bytes())?;
        if let Some(value) = &value {
            if value.root != *root {
                return Err(WalletError::Artifact);
            }
            crate::pndr_send_contact::audit_contact_data(value)?;
            self.check_contact_wallet_context(value)?;
        }
        Ok(value)
    }
    pub(crate) fn pndr_save_contact(&mut self, value: &ContactData) -> Result<()> {
        self.pndr_save_contacts(std::slice::from_ref(value))
    }
    /// At one creation boundary, all roots share one captured trusted time.
    /// Validate every row before atomically selecting their unchanged formats.
    pub(crate) fn pndr_save_contacts(&mut self, values: &[ContactData]) -> Result<()> {
        self.ensure_committed()?;
        if values.is_empty() || values.len() > cec_nam::note::OUTPUTS + 1 {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        self.pndr_stage_contacts(values, &mut batch)?;
        if batch.current.is_empty() {
            return Ok(());
        }
        self.commit(batch)
    }
    /// Join authenticated observations with their exact owner acceptance in the
    /// same protected-index CAS. Staging never publishes a partial history.
    pub(super) fn pndr_stage_contacts(
        &mut self,
        values: &[ContactData],
        batch: &mut Batch,
    ) -> Result<()> {
        if values.is_empty() || values.len() > cec_nam::note::OUTPUTS + 1 {
            return Err(WalletError::Limit);
        }
        let mut added = 0;
        for (index, value) in values.iter().enumerate() {
            if let Some(previous) = values[..index].iter().find(|old| old.root == value.root) {
                if previous != value {
                    return Err(WalletError::RecoveryGuarded);
                }
                continue;
            }
            crate::pndr_send_contact::audit_contact_data(value)?;
            self.check_contact_wallet_context(value)?;
            if let Some(old) = self.pndr_contact(&value.root)? {
                if &old == value {
                    continue;
                }
                if value.context != old.context
                    || value.highwater < old.highwater
                    || !value.history.starts_with(&old.history)
                    || (old.conflict.is_some() && value.conflict != old.conflict)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else {
                added += 1;
            }
            let encoded = encode(value)?;
            let mut digest = Sha256::new();
            digest.update(b"CEC-PNDR-S21-CONTACT-OBSERVATION\x01");
            digest.update(encoded.as_slice());
            let id: Id = digest.finalize().into();
            batch.retained(key(RETAINED, &id), value)?;
            batch.current(current_key(PREFIX, &value.root)?, value)?;
        }
        if added > 0 && self.pndr_contact_roots()?.len() + added > 128 {
            return Err(WalletError::Limit);
        }
        Ok(())
    }
    fn check_contact_wallet_context(&self, value: &ContactData) -> Result<()> {
        let m = &self.metadata;
        let binding = m.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
        let expected = [m.network, binding.config, m.profile, binding.genesis].concat();
        if value.context != expected {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    pub(crate) fn pndr_contact_roots(&mut self) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        let prefix = CurrentIndexKey::new(PREFIX)?;
        let mut cursor = None;
        let mut roots = Vec::new();
        loop {
            let page = self.engine.prefix(
                prefix.as_bytes(),
                cursor.as_ref(),
                16,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (k, raw) in page.rows {
                let value: ContactData = decode(&raw)?;
                if k != current_key(PREFIX, &value.root)?.as_bytes() {
                    return Err(WalletError::Artifact);
                }
                crate::pndr_send_contact::audit_contact_data(&value)?;
                self.check_contact_wallet_context(&value)?;
                roots.push(value.root);
                if roots.len() > 128 {
                    return Err(WalletError::Limit);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(roots);
            }
        }
    }
    pub(crate) fn audit_pndr_contacts(&mut self) -> Result<()> {
        self.pndr_contact_roots().map(|_| ())
    }
}
