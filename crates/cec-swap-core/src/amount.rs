//! Lossless JSON amounts for the native ETH additions. Legacy quote encodings
//! are deliberately untouched. Raw tokens also preserve existing large numeric
//! status/archive values without routing them through floating point.
use serde::{Deserialize, Deserializer, Serializer, de::Error};

pub(crate) fn serialize<S: Serializer>(amount: &u128, serializer: S) -> Result<S::Ok, S::Error> {
    match u64::try_from(*amount) {
        Ok(value) => serializer.serialize_u64(value),
        Err(_) => serializer.serialize_str(&amount.to_string()),
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    let token = raw.get();
    let decoded;
    let digits = if token.starts_with('"') {
        decoded = serde_json::from_str::<String>(token).map_err(D::Error::custom)?;
        decoded.as_str()
    } else {
        token
    };
    if digits.is_empty()
        || digits.len() > 39
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(D::Error::custom("SWAP_INVALID_UNSIGNED_AMOUNT"));
    }
    digits
        .parse()
        .map_err(|_| D::Error::custom("SWAP_INVALID_UNSIGNED_AMOUNT"))
}
