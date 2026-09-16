//! The explicitly non-Zcash CEC test receiver encoding from document 08.
use crate::{Result, WalletError};
use cec_core::{Id, wire::hash};
use orchard::Address;

pub const CEC_ADDRESS_BYTES: usize = 173;

pub fn encode_address(network: &Id, receiver: &Address) -> Result<String> {
    let raw = receiver.to_raw_address_bytes();
    let checksum = hash("NETWORK", &[network, &raw]).map_err(|_| WalletError::Address)?;
    Ok(format!(
        "cec0:{}:{}:{}",
        hex::encode(network),
        hex::encode(raw),
        hex::encode(&checksum[..8])
    ))
}

pub fn decode_address(text: &str, expected_network: &Id) -> Result<Address> {
    if text.len() != CEC_ADDRESS_BYTES || !text.is_ascii() {
        return Err(WalletError::Address);
    }
    let parts: Vec<_> = text.split(':').collect();
    if parts.len() != 4 || parts[0] != "cec0" {
        return Err(WalletError::Address);
    }
    let network = decode_hex::<32>(parts[1])?;
    if network != *expected_network {
        return Err(WalletError::Network);
    }
    let raw = decode_hex::<43>(parts[2])?;
    let checksum = decode_hex::<8>(parts[3])?;
    if hash("NETWORK", &[&network, &raw]).map_err(|_| WalletError::Address)?[..8] != checksum {
        return Err(WalletError::Address);
    }
    Option::from(Address::from_raw_address_bytes(&raw)).ok_or(WalletError::Address)
}

fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(WalletError::Address);
    }
    let mut out = [0; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| WalletError::Address)?;
    Ok(out)
}
