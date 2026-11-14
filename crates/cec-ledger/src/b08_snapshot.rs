//! One fresh-B08 public representation cutover. Neither decoding nor opening
//! supplies authenticated history, private material, or financial authority.
use super::*;
use cec_core::wire::Reader;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAGIC: &[u8; 8] = b"CECDPS03";
const MAX_BYTES: usize = (MAX_GENESIS_BYTES
    + MAX_GENESIS_RIGHTS_BYTES
    + cec_nam::registry::MAX_STATE_BYTES
    + crate::staking::MAX_STATE_BYTES)
    * 2
    + 128 * 1024;

/// Exact supported pair: DPoS JSON p2-v2 -> positional binary p2-v3.
/// NAM-v4 and historical operational successors are not converters' inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum B08SnapshotFormat {
    DposJsonV2,
    DposBinaryV3,
}

fn blob(out: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(raw.len())
            .map_err(|_| LedgerError::ResourceLimit)?
            .to_le_bytes(),
    );
    out.extend(raw);
    if out.len() > MAX_BYTES {
        return Err(LedgerError::ResourceLimit);
    }
    Ok(())
}
fn wire<T>(value: cec_core::Result<T>) -> Result<T> {
    value.map_err(|_| LedgerError::PublicStateCorrupt)
}

impl PagedStateDescriptor {
    fn check_b08_format(&self) -> Result<()> {
        // The selected current continuity encoding places the local profile
        // after its magic, genesis artifact, rights digest and five u64 config
        // values. This is a narrow DATA format check, not state authentication.
        // Ordinary State::decode still owns complete configuration validation.
        let staking = self
            .staking
            .as_deref()
            .ok_or(LedgerError::PublicStateCorrupt)?;
        if !staking.starts_with(b"CECSTK\x1b\x00")
            || staking.get(112..144) != Some(cec_core::pndr_dpos_b08_binding::profile().as_slice())
            || self.operational_extension.is_some()
        {
            return corrupt();
        }
        Ok(())
    }
    pub fn encode_b08(&self, format: B08SnapshotFormat) -> Result<Vec<u8>> {
        self.check_b08_format()?;
        if format == B08SnapshotFormat::DposJsonV2 {
            return self.encode();
        }
        let s = self.summary;
        let mut out = MAGIC.to_vec();
        for id in [
            self.context.network,
            self.context.config,
            self.context.profile,
            self.genesis,
            s.genesis_rights_digest,
            s.registry_digest,
            s.root,
            s.history,
            s.state_hash,
            s.fee_digest,
        ] {
            out.extend(id);
        }
        for n in [
            s.height,
            s.tree_size,
            s.spent_count,
            s.applied_count,
            s.root_count,
            s.genesis_leaves,
        ] {
            out.extend(n.to_le_bytes());
        }
        out.extend(s.issued.to_le_bytes());
        out.extend(s.fees.to_le_bytes());
        // Raw bytes replace JSON hex strings, fixed-width integers replace
        // decimal strings, and the eight index positions have a fixed order.
        for raw in [
            &self.nam_genesis,
            &self.genesis_rights,
            &self.registry,
            self.staking
                .as_ref()
                .ok_or(LedgerError::PublicStateCorrupt)?,
        ] {
            blob(&mut out, raw)?;
        }
        blob(&mut out, &self.tree.encode())?;
        for root in &self.roots {
            blob(&mut out, &root.encode())?;
        }
        for id in [
            self.native_context,
            self.native_genesis_sha,
            self.block_context.engine_hash,
        ] {
            out.push(u8::from(id.is_some()));
            if let Some(id) = id {
                out.extend(id);
            }
        }
        out.extend(self.block_context.height.to_le_bytes());
        out.push(u8::from(self.block_context.time.is_some()));
        if let Some(time) = self.block_context.time {
            out.extend(wire(time.encode())?);
        }
        let digest: Id = Sha256::digest(&out).into();
        out.extend(digest);
        Ok(out)
    }
    /// Explicit version selection: neither a version guess nor fallback is used.
    /// The binary checksum is integrity DATA, never chain authentication.
    pub fn decode_b08(raw: &[u8], format: B08SnapshotFormat) -> Result<Self> {
        if format == B08SnapshotFormat::DposJsonV2 {
            let result = Self::decode(raw)?;
            result.check_b08_format()?;
            return Ok(result);
        }
        if raw.len() < MAGIC.len() + 32 || raw.len() > MAX_BYTES {
            return corrupt();
        }
        let (body, checksum) = raw.split_at(raw.len() - 32);
        if Sha256::digest(body).as_slice() != checksum {
            return corrupt();
        }
        let mut r = wire(Reader::new(body, MAX_BYTES))?;
        if wire(r.take(MAGIC.len()))? != MAGIC {
            return corrupt();
        }
        let context = Context {
            network: wire(r.fixed())?,
            config: wire(r.fixed())?,
            profile: wire(r.fixed())?,
        };
        let genesis = wire(r.fixed())?;
        let genesis_rights_digest = wire(r.fixed())?;
        let registry_digest = wire(r.fixed())?;
        let root = wire(r.fixed())?;
        let history = wire(r.fixed())?;
        let state_hash = wire(r.fixed())?;
        let fee_digest = wire(r.fixed())?;
        let height = wire(r.u64())?;
        let tree_size = wire(r.u64())?;
        let spent_count = wire(r.u64())?;
        let applied_count = wire(r.u64())?;
        let root_count = wire(r.u64())?;
        let genesis_leaves = wire(r.u64())?;
        let issued = u128::from_le_bytes(wire(r.fixed())?);
        let fees = u128::from_le_bytes(wire(r.fixed())?);
        let nam_genesis = wire(r.bytes(MAX_GENESIS_BYTES))?.to_vec();
        let genesis_rights = wire(r.bytes(MAX_GENESIS_RIGHTS_BYTES))?.to_vec();
        let registry = wire(r.bytes(cec_nam::registry::MAX_STATE_BYTES))?.to_vec();
        let staking = Some(wire(r.bytes(crate::staking::MAX_STATE_BYTES))?.to_vec());
        let tree = TreePageDescriptor::decode(wire(r.bytes(81))?).map_err(tree_error)?;
        let mut indexes = Vec::new();
        for _ in 0..8 {
            indexes.push(Root::decode(wire(r.bytes(16 * 1024))?).map_err(storage)?);
        }
        let roots = indexes
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        fn optional(r: &mut Reader<'_>) -> Result<Option<Id>> {
            match wire(r.u8())? {
                0 => Ok(None),
                1 => Ok(Some(wire(r.fixed())?)),
                _ => corrupt(),
            }
        }
        let native_context = optional(&mut r)?;
        let native_genesis_sha = optional(&mut r)?;
        let engine_hash = optional(&mut r)?;
        let block_height = wire(r.u64())?;
        let time = match wire(r.u8())? {
            0 => None,
            1 => Some(wire(
                cec_core::block_context::ConsensusTime {
                    seconds: i64::from_le_bytes(wire(r.fixed())?),
                    nanos: wire(r.u32())?,
                }
                .validate(),
            )?),
            _ => return corrupt(),
        };
        wire(r.finish())?;
        let result = Self {
            context,
            genesis,
            nam_genesis,
            registry,
            staking,
            operational_extension: None,
            native_context,
            native_genesis_sha,
            genesis_rights,
            tree,
            roots,
            block_context: crate::BlockContext {
                height: block_height,
                engine_hash,
                time,
            },
            summary: StateSummary {
                height,
                root,
                tree_size,
                history,
                state_hash,
                issued,
                genesis_rights_digest,
                registry_digest,
                fees,
                fee_digest,
                spent_count,
                applied_count,
                root_count,
                genesis_leaves,
            },
        };
        // Reuse the complete existing canonical decoder/shape checks. No
        // arbitrary JSON or old signed root is reinterpreted as successor data.
        let checked = Self::decode(&result.encode()?)?;
        if checked.encode_b08(format)? != raw {
            return corrupt();
        }
        Ok(checked)
    }
}

impl PagedLedger {
    /// Normal successor consumer. All ordinary genesis/context, staking, root,
    /// registry and tree opening guards still apply; this opens no private state.
    pub fn open_b08_snapshot(
        directory: &Path,
        genesis: &Ledger,
        raw: &[u8],
        format: B08SnapshotFormat,
    ) -> Result<Self> {
        if !genesis.descriptor().dpos_b08_local() {
            return Err(LedgerError::Descriptor);
        }
        let head = PagedStateDescriptor::decode_b08(raw, format)?;
        let mut opened = Self::open_from_genesis(directory, genesis, &head)?;
        opened.b08_snapshot_format = Some(format);
        Ok(opened)
    }
    /// Compare EVERY selected row and complete state component with independently
    /// replayed memory state, rather than trusting aggregate counters or roots.
    /// Caller bounds traversal; a missing/corrupt page is an error, never absence.
    pub fn check_b08_complete_contents(&mut self, ledger: &Ledger, max_rows: u64) -> Result<()> {
        if !ledger.descriptor().dpos_b08_local()
            || self.context() != ledger.context()
            || self.head.genesis != ledger.genesis_hash()
            || self.head.nam_genesis != ledger.descriptor().nam_genesis().bytes()
            || self.head.genesis_rights != ledger.genesis_rights_bytes()
            || self.head.registry != ledger.registry().encode().map_err(LedgerError::Nam)?
            || self.head.staking
                != ledger
                    .staking()
                    .map(crate::staking::State::encode)
                    .transpose()
                    .map_err(LedgerError::Staking)?
            || self.head.block_context != ledger.block_context()
            || self.head.native_context != ledger.state.native_context
            || self.head.summary.state_hash != ledger.state_hash()
            || self.head.summary.history != ledger.history()
            || self.head.summary.issued != ledger.issued()
            || self.head.summary.fees != ledger.collected_fees()
            || self.head.summary.fee_digest != ledger.fee_digest()
            || self.head.summary.genesis_rights_digest != ledger.genesis_rights_digest()
            || self.tree_size() != ledger.tree_size()
            || self.root() != ledger.root()
        {
            return corrupt();
        }
        let rows = self.head.roots.iter().try_fold(self.tree_size(), |n, r| {
            n.checked_add(r.count()).ok_or(LedgerError::Arithmetic)
        })?;
        if rows > max_rows {
            return Err(LedgerError::ResourceLimit);
        }
        let expected_rows = [
            ledger.tree_size(),
            ledger.spends().len() as u64,
            ledger.applied().len() as u64,
            ledger.commitments().len() as u64,
            ledger.commitments().len() as u64,
            ledger.accepted_roots().len() as u64,
            ledger.accepted_roots().len() as u64,
            ledger.fee_holdings().len() as u64,
            ledger.committed_payments().len() as u64,
        ]
        .into_iter()
        .try_fold(0u64, |n, count| {
            n.checked_add(count).ok_or(LedgerError::Arithmetic)
        })?;
        if expected_rows > max_rows {
            return Err(LedgerError::ResourceLimit);
        }
        let mut expected: [BTreeMap<Vec<u8>, Vec<u8>>; 8] =
            std::array::from_fn(|_| BTreeMap::new());
        for (k, v) in ledger.spends() {
            expected[SPENDS].insert(k.to_vec(), v.to_vec());
        }
        for (k, (h, i)) in ledger.applied() {
            expected[APPLIED].insert(k.to_vec(), position(*h, *i));
        }
        for (i, cm) in ledger.commitments().iter().enumerate() {
            expected[COMMITMENTS].insert(key_u64(i as u64), cm.to_vec());
            expected[COMMITMENT_MEMBERSHIP].insert(cm.to_vec(), vec![1]);
        }
        for (i, root) in ledger.accepted_roots().iter().enumerate() {
            expected[ROOTS].insert(key_u64(i as u64), root.to_vec());
            expected[MEMBERSHIP].insert(root.to_vec(), vec![1]);
        }
        for (block, holding) in ledger.fee_holdings() {
            expected[FEES].insert(block.to_vec(), fee_encode(holding)?);
        }
        for (i, p) in ledger.committed_payments().iter().enumerate() {
            expected[PAYMENTS].insert(
                key_u64(i as u64),
                payment_row::encode(p.height(), p.index(), p.first_position(), p.payment())?,
            );
        }
        for (index, map) in expected.iter_mut().enumerate() {
            if map.len() as u64 != self.head.roots[index].count() {
                return corrupt();
            }
            self.visit(index, &mut |key, value| {
                if map.remove(key).as_deref() != Some(value) {
                    return corrupt();
                }
                Ok(())
            })?;
            if !map.is_empty() {
                return corrupt();
            }
        }
        // Every tree object/witness is checked against the retained commitments.
        for (position, cm) in ledger.commitments().iter().enumerate() {
            if self.commitment(position as u64)? != *cm {
                return corrupt();
            }
            self.witness(position as u64)?;
        }
        Ok(())
    }
}
