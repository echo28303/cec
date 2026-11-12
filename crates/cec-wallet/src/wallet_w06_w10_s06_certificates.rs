//! Finite fresh-fixture financial custody. DurableWriter owns key material,
//! original vote intents, continuity and exact retries; the consensus Driver
//! never receives these keys. This module is compiled only in native tests.
use cec_api::Code;
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, put_bytes},
};
use cec_ledger::Ledger;
use cec_store::{
    DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig, WriterResourceLimits,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub(crate) struct CertifiedEntry {
    pub reserve: Vec<u8>,
    pub publish: Vec<u8>,
    pub receipt: Vec<u8>,
    pub entry: Vec<u8>,
}

/// No secret-returning method or cloning exists. This owner is moved from the
/// fresh NativeFixture into its finite Chain and is absent from child settings.
pub(crate) struct Custody {
    root: PathBuf,
    public_keys: [Id; 4],
    identities: Option<Vec<ProvisionedIdentity>>,
    writers: Vec<DurableWriter>,
    candidate: Option<Vec<u8>>,
    certified: Option<CertifiedEntry>,
    reserve_calls: u64,
    publish_calls: u64,
}
impl Custody {
    pub(crate) fn provision(root: &Path) -> Self {
        super::directory(root);
        let identities = (0..4)
            .map(|i| ProvisionedIdentity::provision(&root.join(format!("identity-{i}"))).unwrap())
            .collect::<Vec<_>>();
        let public_keys = std::array::from_fn(|i| identities[i].public_key());
        Self {
            root: root.to_owned(),
            public_keys,
            identities: Some(identities),
            writers: Vec::new(),
            candidate: None,
            certified: None,
            reserve_calls: 0,
            publish_calls: 0,
        }
    }
    pub(crate) fn public_keys(&self) -> [Id; 4] {
        self.public_keys
    }
    pub(crate) fn decision_calls(&self) -> (u64, u64) {
        (self.reserve_calls, self.publish_calls)
    }
    pub(crate) fn initialize(&mut self, genesis: &Ledger) {
        assert_eq!(genesis.height(), 0);
        assert_eq!(
            genesis.descriptor().roster().keys().collect::<Vec<_>>(),
            self.public_keys
        );
        assert!(self.writers.is_empty());
        self.writers = self
            .identities
            .take()
            .expect("fresh custody initializes once")
            .into_iter()
            .enumerate()
            .map(|(i, identity)| {
                DurableWriter::create_nam_with_limits(
                    WriterConfig {
                        database: self.root.join(format!("db-{i}")),
                        identity: self.root.join(format!("identity-{i}")),
                    },
                    identity,
                    genesis.clone(),
                    WriterResourceLimits {
                        max_journal_bytes: 64 * 1024 * 1024 * 1024,
                        ..Default::default()
                    },
                )
                .unwrap()
            })
            .collect();
    }
    /// Advance each original private writer using only a genuinely replayed
    /// native block. Public history does not reconstruct a departed identity.
    pub(crate) fn advance(&mut self, target: &Ledger, entries: &[Vec<u8>]) -> cec_api::Result<()> {
        if self.writers.len() != 4 || self.identities.is_some() {
            return Err(Code::RecoveryGuarded);
        }
        let context = target.block_context();
        let native = target
            .staking()
            .ok_or(Code::InvalidAuthorization)?
            .finalized_native_input(target.height())
            .map_err(|_| Code::InvalidAuthorization)?;
        let engine = context.engine_hash.ok_or(Code::InvalidAuthorization)?;
        for writer in &self.writers {
            let snapshot = writer.snapshot().map_err(|_| Code::Unavailable)?;
            if snapshot.height() == target.height() {
                if snapshot.state_hash() != target.state_hash() {
                    return Err(Code::InvalidProof);
                }
                continue;
            }
            if snapshot.height().checked_add(1) != Some(target.height()) {
                return Err(Code::RecoveryGuarded);
            }
            let record = writer
                .prepare_checkpoint_with_native_context(context, entries, engine, &native)
                .map_err(|_| Code::InvalidProof)?;
            if record.state_hash != target.state_hash() {
                return Err(Code::InvalidProof);
            }
            writer
                .commit_checkpoint(record.height, record.input_hash)
                .map_err(|_| Code::Unavailable)?;
            if writer
                .snapshot()
                .map_err(|_| Code::Unavailable)?
                .state_hash()
                != target.state_hash()
            {
                return Err(Code::InvalidProof);
            }
        }
        Ok(())
    }
    pub(crate) fn check_prestate(&self, ledger: &Ledger) -> cec_api::Result<()> {
        if self.writers.len() != 4 || self.identities.is_some() {
            return Err(Code::RecoveryGuarded);
        }
        let roster = ledger
            .cec_roster_at(
                ledger
                    .height()
                    .checked_add(1)
                    .ok_or(Code::RecoveryGuarded)?,
            )
            .map_err(|_| Code::InvalidAuthorization)?;
        if roster.keys().collect::<Vec<_>>() != self.public_keys {
            return Err(Code::InvalidAuthorization);
        }
        for (i, writer) in self.writers.iter().enumerate() {
            if writer.public_key().map_err(|_| Code::Unavailable)? != self.public_keys[i] {
                return Err(Code::RecoveryGuarded);
            }
            let snapshot = writer.snapshot().map_err(|_| Code::Unavailable)?;
            if snapshot.state_hash() != ledger.state_hash()
                || snapshot.height() != ledger.height()
                || snapshot.context() != ledger.context()
                || snapshot.genesis_hash() != ledger.genesis_hash()
            {
                return Err(Code::RecoveryGuarded);
            }
        }
        Ok(())
    }
    fn retain(&self, name: &str, bytes: &[u8]) -> cec_api::Result<()> {
        let path = self.root.join(name);
        if path.exists() {
            if crate::secret_store::read_private(&path, 2 * 1024 * 1024)
                .map_err(|_| Code::Unavailable)?
                != bytes
            {
                return Err(Code::RecoveryGuarded);
            }
        } else {
            super::write(&path, bytes);
            fs::File::open(&self.root)
                .and_then(|f| f.sync_all())
                .map_err(|_| Code::Unavailable)?;
        }
        Ok(())
    }
    /// One candidate only. The owning DurableWriter verifies proof/eligibility,
    /// persists each original decision before signing, and reuses its original
    /// signature on identical retry. Never signs arbitrary submitted bytes.
    pub(crate) fn certify(
        &mut self,
        ledger: &Ledger,
        candidate: &[u8],
    ) -> cec_api::Result<CertifiedEntry> {
        self.check_prestate(ledger)?;
        if self
            .candidate
            .as_ref()
            .is_some_and(|prior| prior != candidate)
        {
            return Err(Code::RecoveryGuarded);
        }
        ledger
            .verify_payment_admission(&cec_crypto::NativeCrypto::new(), candidate)
            .map_err(|_| Code::InvalidProof)?;
        let tx = cec_nam::operation::Candidate::decode(candidate)
            .map_err(|_| Code::Malformed)?
            .identity()
            .map_err(|_| Code::Malformed)?;
        self.retain("original-candidate", candidate)?;
        self.candidate = Some(candidate.to_vec());
        if let Some(entry) = &self.certified {
            return Ok(entry.clone());
        }
        let roster = ledger
            .cec_roster_at(ledger.height() + 1)
            .map_err(|_| Code::InvalidAuthorization)?;
        let selected = self
            .writers
            .iter()
            .enumerate()
            .filter(|(i, _)| roster.power(*i as u32) > 0)
            .map(|(_, writer)| writer)
            .collect::<Vec<_>>();
        let vote = |result: std::result::Result<VoteOutcome, cec_store::StoreError>| -> cec_api::Result<Vote> {
            match result.map_err(|_| Code::InvalidProof)? {
                VoteOutcome::Vote(pending) => Ok(pending.vote),
                _ => Err(Code::RecoveryGuarded),
            }
        };
        let mut votes = Vec::new();
        for writer in &selected {
            self.reserve_calls += 1;
            votes.push(vote(writer.reserve(candidate))?);
        }
        let reserve = Certificate::collect(&ledger.context(), &roster, Phase::Reserve, tx, &votes)
            .map_err(|_| Code::InvalidProof)?;
        reserve
            .verify(&ledger.context(), &roster)
            .map_err(|_| Code::InvalidProof)?;
        let reserve_bytes = reserve.encode().map_err(|_| Code::Malformed)?;
        self.retain("reserve-certificate", &reserve_bytes)?;
        let mut votes = Vec::new();
        for writer in &selected {
            self.publish_calls += 1;
            votes.push(vote(writer.publish(candidate, &reserve_bytes))?);
        }
        let publish = Certificate::collect(&ledger.context(), &roster, Phase::Publish, tx, &votes)
            .map_err(|_| Code::InvalidProof)?;
        publish
            .verify(&ledger.context(), &roster)
            .map_err(|_| Code::InvalidProof)?;
        let publish_bytes = publish.encode().map_err(|_| Code::Malformed)?;
        self.retain("publish-certificate", &publish_bytes)?;
        let receipt = Receipt::encode_selected(
            candidate,
            &reserve,
            &publish,
            ledger.descriptor().receipt_profile(),
        )
        .map_err(|_| Code::Malformed)?;
        Receipt::decode_selected(
            &receipt,
            &ledger.context(),
            &roster,
            ledger.descriptor().limits().max_transaction_bytes,
            ledger.descriptor().receipt_profile(),
        )
        .map_err(|_| Code::InvalidProof)?;
        self.retain("certified-receipt", &receipt)?;
        let mut entry = Vec::new();
        put_bytes(&mut entry, &receipt).map_err(|_| Code::Malformed)?;
        self.retain("checkpoint-entry", &entry)?;
        let certified = CertifiedEntry {
            reserve: reserve_bytes,
            publish: publish_bytes,
            receipt,
            entry,
        };
        self.certified = Some(certified.clone());
        Ok(certified)
    }
}
