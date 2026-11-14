//! Same-custody join for the public B08 representation cutover. The original
//! writer's complete checked journal remains its only private authority.
use super::*;
use std::os::unix::fs::MetadataExt;

/// Retain privately alongside the original candidate/wallet and native signer
/// histories. This is an expected value, not an authorization or recovery token.
/// It is valid only before any new original effect advances this writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct B08WriterContinuity {
    key: Id,
    nonce: Id,
    sequence: u64,
    journal: Id,
    state_hash: Id,
    height: u64,
    journal_device: u64,
    journal_inode: u64,
    database_device: u64,
    database_inode: u64,
}
impl B08WriterContinuity {
    pub fn encode_private(&self) -> Vec<u8> {
        let mut out = b"CECB08PR\x01".to_vec();
        for id in [self.key, self.nonce, self.journal, self.state_hash] {
            out.extend(id);
        }
        for n in [
            self.sequence,
            self.height,
            self.journal_device,
            self.journal_inode,
            self.database_device,
            self.database_inode,
        ] {
            out.extend(n.to_le_bytes());
        }
        out
    }
    pub fn decode_private(raw: &[u8]) -> Result<Self, StoreError> {
        let mut r = Reader::new(raw, 185)?;
        if r.take(9)? != b"CECB08PR\x01" {
            return Err(StoreError::Integrity);
        }
        let key = r.fixed()?;
        let nonce = r.fixed()?;
        let journal = r.fixed()?;
        let state_hash = r.fixed()?;
        let result = Self {
            key,
            nonce,
            journal,
            state_hash,
            sequence: r.u64()?,
            height: r.u64()?,
            journal_device: r.u64()?,
            journal_inode: r.u64()?,
            database_device: r.u64()?,
            database_inode: r.u64()?,
        };
        r.finish()?;
        Ok(result)
    }
}
impl DurableWriter {
    /// Captures a join from a normally opened, locked, fully journal-reconciled
    /// original writer. All intents, signatures, votes, reservations, outboxes,
    /// incomplete cuts and UNKNOWN dependencies are committed by this journal.
    /// No list of aggregate duties replaces the normal complete reopen audit.
    pub fn b08_private_continuity(&self) -> Result<B08WriterContinuity, StoreError> {
        let g = self.lock()?;
        if !g.state.ledger.descriptor().dpos_b08_local()
            || g.failed
            || g.guard.pending.is_some()
            || g.state.integrity_halt
        {
            return Err(StoreError::Integrity);
        }
        let (journal_device, journal_inode) = g.guard.custody_identity()?;
        let metadata = std::fs::symlink_metadata(g.store.db.path())?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(StoreError::Layout);
        }
        Ok(B08WriterContinuity {
            key: g.guard.public_key,
            nonce: g.guard.nonce,
            sequence: g.guard.committed_seq,
            journal: g.guard.committed_hash,
            state_hash: g.state.ledger.state_hash(),
            height: g.state.ledger.height(),
            journal_device,
            journal_inode,
            database_device: metadata.dev(),
            database_inode: metadata.ino(),
        })
    }
    /// A public snapshot cannot construct a writer or satisfy this check. Open
    /// the SAME original writer through its ordinary guard first. Lost private
    /// history, a cloned DB/journal or a changed unresolved candidate refuses.
    /// Success grants no native signing, wallet custody or financial capability.
    pub fn b08_check_private_continuity(
        &self,
        expected: &B08WriterContinuity,
    ) -> Result<(), StoreError> {
        if self.b08_private_continuity()? != *expected {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(())
    }
}
