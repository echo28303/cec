//! Complete payment DATA. The authenticated descriptor chooses exactly one codec.
use super::*;

const MAGIC: &[u8; 8] = b"CECPAY02";
const HEADER: usize = 60;
const MAX_ROW: usize = 1024 * 1024;

fn legacy_value(height: u64, index: u32, first: u64, tx: &Id, payment: String) -> Value {
    json!({"schema":"cec-public-payment-v1","height":height,"index":index,"first_position":first,"tx":hex::encode(tx),"payment":payment})
}

// Only the tiny metadata is serialized. Preserve the old row's accepted domain.
fn virtual_legacy_len(
    height: u64,
    index: u32,
    first: u64,
    tx: &Id,
    payment_len: usize,
) -> Result<usize> {
    if height > cj::MAX_INTEGER || first > cj::MAX_INTEGER {
        return corrupt();
    }
    let small = super::encode(&legacy_value(height, index, first, tx, String::new()))?.len();
    let length = payment_len
        .checked_mul(2)
        .and_then(|n| n.checked_add(small))
        .ok_or(LedgerError::Arithmetic)?;
    if length > MAX_ROW {
        return Err(LedgerError::ResourceLimit);
    }
    Ok(length)
}

pub(super) fn encode(
    height: u64,
    index: u32,
    first: u64,
    payment: &VerifiedPayment,
    binary: bool,
) -> Result<Vec<u8>> {
    encode_parts(
        height,
        index,
        first,
        &payment.tx_id(),
        payment.bytes(),
        binary,
    )
}

fn encode_parts(
    height: u64,
    index: u32,
    first: u64,
    tx: &Id,
    payment: &[u8],
    binary: bool,
) -> Result<Vec<u8>> {
    virtual_legacy_len(height, index, first, tx, payment.len())?;
    if !binary {
        return super::encode(&legacy_value(
            height,
            index,
            first,
            tx,
            hex::encode(payment),
        ));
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

pub(super) fn decode(
    raw: &[u8],
    descriptor: &NetworkDescriptor,
    binary: bool,
) -> Result<PublicPaymentRow> {
    decode_sized(raw, descriptor.payment_bytes(), binary)
}

fn decode_sized(raw: &[u8], expected_len: usize, binary: bool) -> Result<PublicPaymentRow> {
    if binary {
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
        let tx: Id = raw[28..60]
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        virtual_legacy_len(height, index, first_position, &tx, expected_len)?;
        return Ok(PublicPaymentRow {
            height,
            index,
            first_position,
            tx,
            payment: raw[HEADER..].to_vec(),
        });
    }
    let v = super::decode(raw, MAX_ROW)?;
    fields(
        &v,
        &[
            "schema",
            "height",
            "index",
            "first_position",
            "tx",
            "payment",
        ],
    )?;
    if v["schema"] != "cec-public-payment-v1" {
        return corrupt();
    }
    let payment = bytes(&v["payment"], expected_len)?;
    if payment.len() != expected_len {
        return corrupt();
    }
    Ok(PublicPaymentRow {
        height: number(&v["height"])?,
        index: u32::try_from(number(&v["index"])?).map_err(|_| LedgerError::PublicStateCorrupt)?,
        first_position: number(&v["first_position"])?,
        tx: id(&v["tx"])?,
        payment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_binary_and_legacy_goldens() {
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
            encode_parts(height, index, first, &tx, &payment, true).unwrap(),
            golden
        );
        let row = decode_sized(&golden, 3, true).unwrap();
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
        let legacy = br#"{"first_position":2,"height":1,"index":3,"payment":"00ff7b","schema":"cec-public-payment-v1","tx":"a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"}"#;
        assert_eq!(encode_parts(1, 3, 2, &tx, &payment, false).unwrap(), legacy);
        let row = decode_sized(legacy, 3, false).unwrap();
        assert_eq!(
            encode_parts(
                row.height,
                row.index,
                row.first_position,
                &row.tx,
                &row.payment,
                false
            )
            .unwrap(),
            legacy
        );
        assert_eq!(key_u64(height), height.to_be_bytes());
        assert_eq!(virtual_legacy_len(1, 3, 2, &tx, 3).unwrap(), legacy.len());
        assert!(decode_sized(legacy, 3, true).is_err());
        assert!(decode_sized(&golden, 3, false).is_err());
    }
    #[test]
    fn strict_lengths_numeric_domain_and_virtual_capacity() {
        let tx = [0x11; 32];
        let good = encode_parts(
            cj::MAX_INTEGER,
            u32::MAX,
            cj::MAX_INTEGER,
            &tx,
            &[0, 255],
            true,
        )
        .unwrap();
        assert!(decode_sized(&good, 2, true).is_ok());
        for n in 0..good.len() {
            assert!(decode_sized(&good[..n], 2, true).is_err());
        }
        let mut bad = good.clone();
        bad.push(0);
        assert!(decode_sized(&bad, 2, true).is_err());
        for offset in [0, 7] {
            let mut bad = good.clone();
            bad[offset] = 0xff;
            assert!(decode_sized(&bad, 2, true).is_err());
        }
        // High bytes explicitly exceed the CJ integer domain.
        for offset in [15, 27] {
            let mut bad = good.clone();
            bad[offset] = 1;
            assert!(decode_sized(&bad, 2, true).is_err());
        }
        assert!(decode_sized(&good, 3, true).is_err());
        assert!(encode_parts(cj::MAX_INTEGER + 1, 0, 0, &tx, &[], true).is_err());
        assert!(virtual_legacy_len(1, 0, 0, &tx, usize::MAX).is_err());
        let small = virtual_legacy_len(1, 0, 0, &tx, 0).unwrap();
        let p = (MAX_ROW - small) / 2;
        assert!(virtual_legacy_len(1, 0, 0, &tx, p).is_ok());
        assert!(virtual_legacy_len(1, 0, 0, &tx, p + 1).is_err());
        let payment = vec![0x5a; p];
        assert_eq!(
            virtual_legacy_len(1, 0, 0, &tx, p).unwrap(),
            encode_parts(1, 0, 0, &tx, &payment, false).unwrap().len()
        );
        // Decimal metadata widths cover the exact limit and one byte over it.
        assert_eq!(virtual_legacy_len(10, 0, 0, &tx, p).unwrap(), MAX_ROW);
        assert_eq!(
            encode_parts(10, 0, 0, &tx, &payment, false).unwrap().len(),
            MAX_ROW
        );
        let exact = encode_parts(10, 0, 0, &tx, &payment, true).unwrap();
        assert!(decode_sized(&exact, p, true).is_ok());
        assert!(virtual_legacy_len(100, 0, 0, &tx, p).is_err());
        assert!(encode_parts(100, 0, 0, &tx, &payment, true).is_err());
        let mut one_over = exact;
        one_over[8..16].copy_from_slice(&100u64.to_le_bytes());
        assert!(decode_sized(&one_over, p, true).is_err());
        for raw in [
            br#"{"height":1,"height":1}"#.as_slice(),
            br#"{}"#,
            br#" {"first_position":0}"#,
        ] {
            assert!(decode_sized(raw, 0, false).is_err());
        }
    }
}
