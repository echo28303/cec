//! Complete current NAM payment DATA. Predecessor rows have no reader.
use super::*;

const MAGIC: &[u8; 8] = b"CECPAY03";
const HEADER: usize = 66;
const MAX_ROW: usize = HEADER + cec_nam::operation::MAX_CANDIDATE;

pub(super) fn encode(
    height: u64,
    index: u32,
    first: u64,
    payment: &VerifiedPayment,
) -> Result<Vec<u8>> {
    if payment.nam_candidate().is_none() {
        return corrupt();
    }
    encode_parts(height, index, first, payment.tx_id(), payment.bytes())
}

fn encode_parts(height: u64, index: u32, first: u64, tx: &Id, payment: &[u8]) -> Result<Vec<u8>> {
    let candidate = current_candidate(payment)?;
    if height > cj::MAX_INTEGER
        || first > cj::MAX_INTEGER
        || candidate
            .identity()
            .map_err(|_| LedgerError::PublicStateCorrupt)?
            != *tx
        || first
            .checked_add(candidate.body.outputs.len() as u64)
            .is_none_or(|end| end > cec_crypto::TREE_CAPACITY)
    {
        return corrupt();
    }
    let size = HEADER
        .checked_add(payment.len())
        .ok_or(LedgerError::Arithmetic)?;
    if size > MAX_ROW {
        return Err(LedgerError::ResourceLimit);
    }
    let mut row = Vec::with_capacity(size);
    row.extend_from_slice(MAGIC);
    row.extend_from_slice(&height.to_le_bytes());
    row.extend_from_slice(&index.to_le_bytes());
    row.extend_from_slice(&first.to_le_bytes());
    row.extend_from_slice(tx);
    row.push(u8::try_from(candidate.body.nullifiers.len()).map_err(|_| LedgerError::Arithmetic)?);
    row.push(u8::try_from(candidate.body.outputs.len()).map_err(|_| LedgerError::Arithmetic)?);
    row.extend_from_slice(
        &u32::try_from(payment.len())
            .map_err(|_| LedgerError::Arithmetic)?
            .to_le_bytes(),
    );
    row.extend_from_slice(payment);
    Ok(row)
}

fn current_candidate(raw: &[u8]) -> Result<cec_nam::operation::Candidate> {
    let candidate =
        cec_nam::operation::Candidate::decode(raw).map_err(|_| LedgerError::PublicStateCorrupt)?;
    if !matches!(
        candidate.body.kind,
        cec_nam::operation::Kind::Transfer
            | cec_nam::operation::Kind::FeeContribution { .. }
            | cec_nam::operation::Kind::DposClaim { .. }
            | cec_nam::operation::Kind::DposAdmin { .. }
            | cec_nam::operation::Kind::Vesting { .. }
            | cec_nam::operation::Kind::Swap { .. }
            | cec_nam::operation::Kind::Register { .. }
            | cec_nam::operation::Kind::Mint { .. }
            | cec_nam::operation::Kind::Burn { .. }
            | cec_nam::operation::Kind::Rotate { .. }
    ) {
        return corrupt();
    }
    Ok(candidate)
}

impl PublicPaymentRow {
    /// Bind rooted historical DATA to its current network and exact identity.
    /// A contribution row is readable after atomic group application; this
    /// check supplies no standalone admission or application authority.
    pub fn checked_identity(&self, descriptor: &NetworkDescriptor) -> Result<Id> {
        let candidate = current_candidate(&self.payment)?;
        let id = if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::FeeContribution { .. }
        ) && descriptor.nam_fee_local()
        {
            if candidate.body.context != *descriptor.nam_context() {
                return corrupt();
            }
            candidate.identity().map_err(LedgerError::Nam)?
        } else {
            descriptor.payment_id(&self.payment)?
        };
        if id != self.tx {
            return corrupt();
        }
        Ok(id)
    }
}

pub(super) fn decode(raw: &[u8], descriptor: &NetworkDescriptor) -> Result<PublicPaymentRow> {
    let row = decode_current(raw)?;
    row.checked_identity(descriptor)?;
    Ok(row)
}

fn decode_current(raw: &[u8]) -> Result<PublicPaymentRow> {
    if raw.len() < HEADER || raw.len() > MAX_ROW || !raw.starts_with(MAGIC) {
        return corrupt();
    }
    let height = u64::from_le_bytes(
        raw[8..16]
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?,
    );
    let index = u32::from_le_bytes(
        raw[16..20]
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?,
    );
    let first_position = u64::from_le_bytes(
        raw[20..28]
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?,
    );
    let tx: Id = raw[28..60]
        .try_into()
        .map_err(|_| LedgerError::PublicStateCorrupt)?;
    let payment_len = u32::from_le_bytes(
        raw[62..66]
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?,
    ) as usize;
    if height > cj::MAX_INTEGER
        || first_position > cj::MAX_INTEGER
        || HEADER.checked_add(payment_len) != Some(raw.len())
    {
        return corrupt();
    }
    let candidate = current_candidate(&raw[HEADER..])?;
    let count = candidate.body.outputs.len();
    if usize::from(raw[60]) != candidate.body.nullifiers.len()
        || usize::from(raw[61]) != count
        || candidate
            .identity()
            .map_err(|_| LedgerError::PublicStateCorrupt)?
            != tx
        || first_position
            .checked_add(count as u64)
            .is_none_or(|end| end > cec_crypto::TREE_CAPACITY)
    {
        return corrupt();
    }
    Ok(PublicPaymentRow {
        height,
        index,
        first_position,
        tx,
        nullifiers: candidate
            .body
            .nullifiers
            .iter()
            .map(|n| n.bytes())
            .collect(),
        output_positions: (0..count).map(|i| first_position + i as u64).collect(),
        payment: raw[HEADER..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn candidate() -> cec_nam::operation::Candidate {
        use cec_nam::{
            note::FieldBytes,
            operation::{Body, Candidate, Context, Kind},
        };
        fn field(n: u8) -> FieldBytes {
            let mut b = [0; 32];
            b[0] = n;
            FieldBytes::new(b).unwrap()
        }
        Candidate {
            body: Body {
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                context: Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                root: field(1),
                nullifiers: (2..=4).map(field).collect(),
                outputs: (5..=11).map(field).collect(),
                fee: 17,
                kind: Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        }
    }
    #[test]
    fn complete_many_note_row_roundtrip_and_strict_locators() {
        let c = candidate();
        let payment = c.encode().unwrap();
        let tx = c.identity().unwrap();
        let raw = encode_parts(8, 3, 41, &tx, &payment).unwrap();
        let row = decode_current(&raw).unwrap();
        assert_eq!(
            (row.height, row.index, row.first_position, row.tx),
            (8, 3, 41, tx)
        );
        assert_eq!(row.payment, payment);
        assert_eq!(
            row.nullifiers,
            c.body
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect::<Vec<_>>()
        );
        assert_eq!(row.output_positions, (41..48).collect::<Vec<_>>());
        for n in 0..raw.len() {
            assert!(decode_current(&raw[..n]).is_err());
        }
        for offset in [0, 7, 15, 27, 28, 60, 61, 62] {
            let mut bad = raw.clone();
            bad[offset] ^= 0x80;
            assert!(decode_current(&bad).is_err(), "offset {offset}");
        }
        let mut bad = raw;
        bad.push(0);
        assert!(decode_current(&bad).is_err());
        assert!(encode_parts(1, 0, cec_crypto::TREE_CAPACITY - 6, &tx, &payment).is_err());
        assert!(encode_parts(1, 0, cec_crypto::TREE_CAPACITY - 7, &tx, &payment).is_ok());
        assert!(encode_parts(cj::MAX_INTEGER + 1, 0, 0, &tx, &payment).is_err());
        assert!(encode_parts(1, 0, 0, &[0; 32], &payment).is_err());
    }
    #[test]
    fn contribution_data_roundtrips_without_admission_authority() {
        let mut c = candidate();
        c.body.kind = cec_nam::operation::Kind::FeeContribution {
            target: [7; 32],
            exclusion: [8; 32],
        };
        // Row framing describes historical DATA, including an addition that
        // pays its entire funding and creates no note. Proof and group
        // authority are deliberately not established by this synthetic codec
        // fixture; the retained group test below checks those boundaries.
        for count in [0, 1] {
            c.body.outputs = candidate().body.outputs[..count].to_vec();
            let payment = c.encode().unwrap();
            let tx = c.identity().unwrap();
            let raw = encode_parts(1, 0, 41, &tx, &payment).unwrap();
            let row = decode_current(&raw).unwrap();
            assert_eq!(row.tx, tx);
            assert_eq!(row.payment, payment);
            assert_eq!(
                row.output_positions,
                (41..41 + count as u64).collect::<Vec<_>>()
            );
            for magic in [b"CECPAY01", b"CECPAY02"] {
                let mut predecessor = raw.clone();
                predecessor[..8].copy_from_slice(magic);
                assert!(decode_current(&predecessor).is_err());
            }
            for offset in [28, 60, 61, 62] {
                let mut malformed = raw.clone();
                malformed[offset] ^= 0x80;
                assert!(decode_current(&malformed).is_err(), "offset {offset}");
            }
            assert!(encode_parts(1, 0, 41, &[0; 32], &payment).is_err());
        }
    }

    #[test]
    #[ignore = "explicit retained public S10 group; no new proofs or native services"]
    fn retained_atomic_group_rows_keep_conditional_admission_separate() {
        use std::{path::PathBuf, sync::Arc};
        let root = PathBuf::from(std::env::var("CEC_S10_PAYMENT_ROW_ROOT").unwrap());
        let group_path = PathBuf::from(std::env::var("CEC_S10_PAYMENT_ROW_GROUP").unwrap());
        let read = |path: &std::path::Path| std::fs::read(path).unwrap();
        let profile = root.join("native/profile");
        let pins: serde_json::Value =
            serde_json::from_slice(&read(&profile.join("initialization-trust.json"))).unwrap();
        let id = |name: &str| -> Id {
            hex::decode(pins[name].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
        artifacts
            .check_material(
                &read(&profile.join("nam-parameters.bin")),
                &read(&profile.join("nam-verifier.bin")),
            )
            .unwrap();
        let trust = crate::InitializationTrust {
            genesis: cec_nam::genesis::Trust {
                artifact: id("genesis_artifact"),
                proof: id("proof"),
                policy: id("policy"),
            },
            descriptor: id("descriptor"),
        };
        let crypto = cec_crypto::NativeCrypto::new();
        let genesis = crate::Ledger::initialize_nam(
            &crypto,
            artifacts,
            &read(&root.join("native/network-descriptor.json")),
            &read(&root.join("native/nam-genesis.bin")),
            &trust,
        )
        .unwrap();
        let entry = read(&group_path);
        let mut reader =
            cec_core::wire::Reader::new(&entry, cec_core::conditional::MAX_GROUP_BYTES + 4)
                .unwrap();
        let group = cec_core::conditional::FeeGroup::decode(
            reader
                .bytes(cec_core::conditional::MAX_GROUP_BYTES)
                .unwrap(),
        )
        .unwrap();
        reader.finish().unwrap();
        assert_eq!(group.additions.len(), 1);
        let target = cec_nam::operation::Candidate::decode(&group.target).unwrap();
        let contribution =
            cec_nam::operation::Candidate::decode(&group.additions[0].payment).unwrap();
        assert_eq!(target.body.outputs.len(), 6);
        assert_eq!(contribution.body.outputs.len(), 0);
        assert!(
            genesis
                .descriptor()
                .payment_id(&group.additions[0].payment)
                .is_err()
        );
        let mut powers = genesis
            .staking()
            .unwrap()
            .current()
            .into_iter()
            .map(|p| crate::NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        powers.sort_by_key(|p| p.consensus);
        let native = crate::NativeBlockInput {
            current: powers.clone(),
            next: powers,
            evidence_hash: [32; 32],
            evidence: vec![],
        };
        let directory = std::env::temp_dir().join(format!(
            "cec-s10-rooted-payment-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        let mut paged = PagedLedger::import_genesis(&directory, &genesis).unwrap();
        // Only the engine input/height is synthetic. The common evaluator
        // verifies the exact retained target, contribution and certificates.
        let prepared = paged
            .prepare_with_native_context(
                &crypto,
                crate::BlockContext {
                    height: 1,
                    time: Some(crate::ConsensusTime {
                        seconds: 100,
                        nanos: 0,
                    }),
                    engine_hash: Some([31; 32]),
                },
                &[entry],
                &native,
            )
            .unwrap();
        paged.activate(&prepared).unwrap();
        let t = paged.payment(0).unwrap();
        let mut c = paged.payment(1).unwrap();
        assert_eq!(t.payment, group.target);
        assert_eq!(c.payment, group.additions[0].payment);
        assert_eq!(t.output_positions.len(), 6);
        assert!(c.output_positions.is_empty());
        assert_eq!(
            t.checked_identity(genesis.descriptor()).unwrap(),
            target.identity().unwrap()
        );
        assert_eq!(
            c.checked_identity(genesis.descriptor()).unwrap(),
            contribution.identity().unwrap()
        );
        c.tx[0] ^= 1;
        assert!(c.checked_identity(genesis.descriptor()).is_err());
        let mut foreign = contribution;
        foreign.body.context.genesis[0] ^= 1;
        c.payment = foreign.encode().unwrap();
        c.tx = foreign.identity().unwrap();
        assert!(c.checked_identity(genesis.descriptor()).is_err());
        eprintln!(
            "S10 rooted payment rows PASS_COMPONENT: actual retained T6/C0 group, fresh public genesis/pages, exact IDs/context, standalone C still refused; synthetic engine input, no native finality claim; pages={}",
            directory.display()
        );
    }
}
