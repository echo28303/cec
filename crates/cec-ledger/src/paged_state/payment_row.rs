//! Complete payment DATA in the sole current CECPAY02 encoding.
use super::*;

const MAGIC: &[u8; 8] = b"CECPAY02";
const HEADER: usize = 60;
const MAX_ROW: usize = 1024 * 1024;

pub(super) fn encode(
    height: u64,
    index: u32,
    first: u64,
    payment: &VerifiedPayment,
) -> Result<Vec<u8>> {
    encode_parts(height, index, first, &payment.tx_id(), payment.bytes())
}

fn encode_parts(height: u64, index: u32, first: u64, tx: &Id, payment: &[u8]) -> Result<Vec<u8>> {
    if height > cj::MAX_INTEGER || first > cj::MAX_INTEGER {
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
    row.extend_from_slice(payment);
    Ok(row)
}

pub(super) fn decode(raw: &[u8], descriptor: &NetworkDescriptor) -> Result<PublicPaymentRow> {
    decode_sized(raw, descriptor.payment_bytes())
}

fn decode_sized(raw: &[u8], expected_len: usize) -> Result<PublicPaymentRow> {
    if raw.len() > MAX_ROW
        || HEADER.checked_add(expected_len) != Some(raw.len())
        || !raw.starts_with(MAGIC)
    {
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
    if height > cj::MAX_INTEGER || first_position > cj::MAX_INTEGER {
        return corrupt();
    }
    let tx: Id = raw[28..60]
        .try_into()
        .map_err(|_| LedgerError::PublicStateCorrupt)?;
    Ok(PublicPaymentRow {
        height,
        index,
        first_position,
        tx,
        payment: raw[HEADER..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_binary_golden_and_big_endian_key() {
        let tx = [0xa5; 32];
        let payment = [0, 255, 0x7b];
        let golden = hex::decode(concat!(
            "4345435041593032",
            "0807060504030200",
            "0d0c0b0a",
            "1716151413121100",
            "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
            "00ff7b"
        ))
        .unwrap();
        let (height, index, first) = (0x02030405060708, 0x0a0b0c0d, 0x11121314151617);
        assert_eq!(
            encode_parts(height, index, first, &tx, &payment).unwrap(),
            golden
        );
        let row = decode_sized(&golden, 3).unwrap();
        assert_eq!(
            (
                row.height,
                row.index,
                row.first_position,
                row.tx,
                row.payment
            ),
            (height, index, first, tx, payment.to_vec())
        );
        assert_eq!(key_u64(height), height.to_be_bytes());
        assert!(key_u64(255) < key_u64(256));
        assert!(decode_sized(br#"{"schema":"cec-public-payment-v1"}"#, 0).is_err());
    }
    #[test]
    fn strict_lengths_numeric_domain_and_capacity() {
        let tx = [0x11; 32];
        let good =
            encode_parts(cj::MAX_INTEGER, u32::MAX, cj::MAX_INTEGER, &tx, &[0, 255]).unwrap();
        assert!(decode_sized(&good, 2).is_ok());
        for n in 0..good.len() {
            assert!(decode_sized(&good[..n], 2).is_err());
        }
        let mut bad = good.clone();
        bad.push(0);
        assert!(decode_sized(&bad, 2).is_err());
        for offset in [0, 7, 15, 27] {
            let mut bad = good.clone();
            bad[offset] = 0xff;
            assert!(decode_sized(&bad, 2).is_err());
        }
        assert!(decode_sized(&good, 3).is_err());
        assert!(decode_sized(&good, usize::MAX).is_err());
        assert!(encode_parts(cj::MAX_INTEGER + 1, 0, 0, &tx, &[]).is_err());
        assert!(encode_parts(0, 0, cj::MAX_INTEGER + 1, &tx, &[]).is_err());
        let payment = vec![0x5a; MAX_ROW - HEADER];
        let exact = encode_parts(10, 0, 0, &tx, &payment).unwrap();
        assert_eq!(exact.len(), MAX_ROW);
        assert!(decode_sized(&exact, payment.len()).is_ok());
        let mut over = payment;
        over.push(0);
        assert!(matches!(
            encode_parts(10, 0, 0, &tx, &over),
            Err(LedgerError::ResourceLimit)
        ));
        let mut raw = exact;
        raw.push(0);
        assert!(decode_sized(&raw, over.len()).is_err());
    }
}
