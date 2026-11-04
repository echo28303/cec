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
            | cec_nam::operation::Kind::Register { .. }
            | cec_nam::operation::Kind::Mint { .. }
            | cec_nam::operation::Kind::Burn { .. }
            | cec_nam::operation::Kind::Rotate { .. }
    ) {
        return corrupt();
    }
    Ok(candidate)
}

pub(super) fn decode(raw: &[u8], descriptor: &NetworkDescriptor) -> Result<PublicPaymentRow> {
    let row = decode_current(raw)?;
    let candidate = current_candidate(&row.payment)?;
    let id = if matches!(
        candidate.body.kind,
        cec_nam::operation::Kind::FeeContribution { .. }
    ) && descriptor.nam_s10_local()
    {
        candidate.identity().map_err(LedgerError::Nam)?
    } else {
        descriptor.payment_id(&row.payment)?
    };
    if id != row.tx {
        return corrupt();
    }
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
    fn predecessor_rows_and_conditional_kind_refuse() {
        assert!(decode_current(b"CECPAY02").is_err());
        let mut c = candidate();
        c.body.kind = cec_nam::operation::Kind::FeeContribution {
            target: [7; 32],
            exclusion: [8; 32],
        };
        let payment = c.encode().unwrap();
        assert!(encode_parts(1, 0, 0, &c.identity().unwrap(), &payment).is_err());
    }
}
