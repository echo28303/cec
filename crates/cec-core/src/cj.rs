//! CJ-CEC canonical metadata, including duplicate-key rejection at parse time.
use crate::{Error, Result};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

pub const MAX_INTEGER: u64 = (1 << 53) - 1;
pub const MAX_DEPTH: usize = 64;

fn string(value: &str, out: &mut Vec<u8>) -> Result<()> {
    if !value.is_ascii() {
        return Err(Error::Malformed);
    }
    out.push(b'"');
    for c in value.bytes() {
        match c {
            b'"' => out.extend(b"\\\""),
            b'\\' => out.extend(b"\\\\"),
            8 => out.extend(b"\\b"),
            9 => out.extend(b"\\t"),
            10 => out.extend(b"\\n"),
            12 => out.extend(b"\\f"),
            13 => out.extend(b"\\r"),
            0..=31 => {
                out.extend(b"\\u00");
                out.push(b"0123456789abcdef"[(c >> 4) as usize]);
                out.push(b"0123456789abcdef"[(c & 15) as usize]);
            }
            _ => out.push(c),
        }
    }
    out.push(b'"');
    Ok(())
}

fn write(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::LimitExceeded);
    }
    match value {
        Value::Null => out.extend(b"null"),
        Value::Bool(b) => out.extend(if *b {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        }),
        Value::Number(n) => {
            let valid = n.as_i64().is_some_and(|x| x.unsigned_abs() <= MAX_INTEGER)
                || n.as_u64().is_some_and(|x| x <= MAX_INTEGER);
            if !valid || n.is_f64() {
                return Err(Error::Malformed);
            }
            out.extend(n.to_string().bytes());
        }
        Value::String(s) => string(s, out)?,
        Value::Array(a) => {
            out.push(b'[');
            for (i, v) in a.iter().enumerate() {
                if i != 0 {
                    out.push(b',');
                }
                write(v, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, key) in keys.into_iter().enumerate() {
                if i != 0 {
                    out.push(b',');
                }
                string(key, out)?;
                out.push(b':');
                write(&map[key], out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

pub fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write(value, &mut out, 0)?;
    Ok(out)
}

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("CJ-CEC value")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, b: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Bool(b)))
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> std::result::Result<Unique, E> {
                if n.unsigned_abs() > MAX_INTEGER {
                    return Err(E::custom("integer range"));
                }
                Ok(Unique(Value::Number(n.into())))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> std::result::Result<Unique, E> {
                if n > MAX_INTEGER {
                    return Err(E::custom("integer range"));
                }
                Ok(Unique(Value::Number(Number::from(n))))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Unique, E> {
                Err(E::custom("float forbidden"))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> std::result::Result<Unique, E> {
                if !s.is_ascii() {
                    return Err(E::custom("ASCII required"));
                }
                Ok(Unique(Value::String(s.into())))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut v = Vec::new();
                while let Some(Unique(x)) = a.next_element()? {
                    v.push(x);
                }
                Ok(Unique(Value::Array(v)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut map = Map::new();
                while let Some(key) = a.next_key::<String>()? {
                    if !key.is_ascii() || map.contains_key(&key) {
                        return Err(de::Error::custom("invalid or duplicate key"));
                    }
                    let Unique(v) = a.next_value()?;
                    map.insert(key, v);
                }
                Ok(Unique(Value::Object(map)))
            }
        }
        d.deserialize_any(V)
    }
}

fn decode_unique(raw: &[u8], max_bytes: usize) -> Result<Value> {
    if raw.len() > max_bytes {
        return Err(Error::LimitExceeded);
    }
    if !raw.is_ascii() {
        return Err(Error::Malformed);
    }
    let Unique(value) = serde_json::from_slice::<Unique>(raw).map_err(|_| Error::Malformed)?;
    Ok(value)
}

pub fn parse(raw: &[u8], max_bytes: usize) -> Result<Value> {
    let value = decode_unique(raw, max_bytes)?;
    if encode(&value)? != raw {
        return Err(Error::Malformed);
    }
    Ok(value)
}

/// Bounded, duplicate-free noncanonical DATA only. This preserves CJ-CEC's
/// ASCII, integer and depth limits without granting canonical-format admission
/// or converting the received bytes into a different retained representation.
pub fn parse_unique(raw: &[u8], max_bytes: usize) -> Result<Value> {
    let value = decode_unique(raw, max_bytes)?;
    // Reuse the maintained value/depth validation. Canonical parse separately
    // retains its one encode and exact original-byte comparison above.
    let _ = encode(&value)?;
    Ok(value)
}

/// Descriptor callers enforce their exact prescribed key set separately from
/// generic canonical JSON validity.
pub fn exact_fields<'a>(value: &'a Value, fields: &[&str]) -> Result<&'a Map<String, Value>> {
    let map = value.as_object().ok_or(Error::Malformed)?;
    if map.len() != fields.len() || fields.iter().any(|key| !map.contains_key(*key)) {
        return Err(Error::Malformed);
    }
    Ok(map)
}

pub fn decimal_amount(s: &str, maximum: u64) -> Result<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Malformed);
    }
    let n = s.parse::<u64>().map_err(|_| Error::Malformed)?;
    if n > maximum {
        return Err(Error::LimitExceeded);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_unique_accepts_data_without_changing_canonical_admission() {
        let canonical = br#"{"a":"a","z":1}"#;
        let data = br#" { "z" : 1, "a" : "\u0061" } "#;
        let value = parse_unique(data, data.len()).unwrap();
        assert_eq!(encode(&value).unwrap(), canonical);
        assert_eq!(parse(canonical, canonical.len()).unwrap(), value);
        assert_eq!(parse_unique(canonical, canonical.len()).unwrap(), value);
        assert!(matches!(parse(data, data.len()), Err(Error::Malformed)));
        assert!(matches!(
            parse_unique(data, data.len() - 1),
            Err(Error::LimitExceeded)
        ));
    }

    #[test]
    fn parse_unique_rejects_duplicate_malformed_non_ascii_and_non_integer_data() {
        for raw in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            br#"{"a":{"x":1,"x":2}}"#.as_slice(),
            br#"[{"a":1,"a":2}]"#.as_slice(),
            br#"{"a":1}{}"#.as_slice(),
            br#"{"a":1,}"#.as_slice(),
            br#"{"a":"\u00e9"}"#.as_slice(),
            br#"{"\u00e9":1}"#.as_slice(),
            "{\"a\":\"é\"}".as_bytes(),
            b"1.0".as_slice(),
            b"1e0".as_slice(),
            b"9007199254740992".as_slice(),
            b"-9007199254740992".as_slice(),
        ] {
            assert!(parse_unique(raw, 4096).is_err());
            assert!(parse(raw, 4096).is_err());
        }
    }

    #[test]
    fn parse_unique_keeps_existing_depth_integer_and_size_bounds() {
        for raw in [
            b"9007199254740991".as_slice(),
            b"-9007199254740991".as_slice(),
        ] {
            assert_eq!(parse_unique(raw, 64).unwrap(), parse(raw, 64).unwrap());
        }
        let accepted = format!("{}0{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse_unique(accepted.as_bytes(), 1024).is_ok());
        assert!(parse(accepted.as_bytes(), 1024).is_ok());
        let refused = format!("[{accepted}]");
        assert!(matches!(
            parse_unique(refused.as_bytes(), 1024),
            Err(Error::LimitExceeded)
        ));
        assert!(matches!(
            parse(refused.as_bytes(), 1024),
            Err(Error::LimitExceeded)
        ));
        assert!(matches!(
            parse_unique(b"null", 3),
            Err(Error::LimitExceeded)
        ));
    }
}
