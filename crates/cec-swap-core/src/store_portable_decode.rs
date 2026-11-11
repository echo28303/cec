//! Bound allocations while parsing untrusted recovery input, before validation.
use super::*;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::fmt;

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    Version,
    Domain,
    Identity,
    Head,
    Entries,
    Orphans,
}

struct Budget {
    bytes: usize,
    entries: usize,
}
struct Text(usize);
impl<'de> DeserializeSeed<'de> for Text {
    type Value = String;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<String, D::Error> {
        struct Bounded(usize);
        impl Visitor<'_> for Bounded {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("bounded journal text")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<String, E> {
                if value.len() > self.0 {
                    return Err(E::custom("journal text limit"));
                }
                Ok(value.to_owned())
            }
            fn visit_string<E: de::Error>(
                self,
                mut value: String,
            ) -> std::result::Result<String, E> {
                if value.len() > self.0 {
                    value.zeroize();
                    return Err(E::custom("journal text limit"));
                }
                Ok(value)
            }
        }
        d.deserialize_str(Bounded(self.0))
    }
}
struct Bytes<'a> {
    limit: usize,
    total: &'a mut usize,
    total_limit: usize,
}
impl<'de> DeserializeSeed<'de> for Bytes<'_> {
    type Value = Vec<u8>;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        struct Bounded<'a>(Bytes<'a>);
        impl<'de> Visitor<'de> for Bounded<'_> {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("bounded journal bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Vec<u8>, A::Error> {
                let mut bytes = Vec::new(); // Never reserve an untrusted size_hint.
                while let Some(byte) = seq.next_element::<u8>()? {
                    if bytes.len() >= self.0.limit || *self.0.total >= self.0.total_limit {
                        return Err(de::Error::custom("journal byte limit"));
                    }
                    *self.0.total += 1;
                    bytes.push(byte);
                }
                Ok(bytes)
            }
        }
        d.deserialize_seq(Bounded(self))
    }
}
struct Cipher<'a>(&'a mut Budget);
impl<'de> DeserializeSeed<'de> for Cipher<'_> {
    type Value = Vec<u8>;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        if self.0.entries >= MAX_ENTRIES {
            return Err(de::Error::custom("journal entry limit"));
        }
        self.0.entries += 1;
        Bytes {
            limit: MAX_CIPHER,
            total: &mut self.0.bytes,
            total_limit: MAX_TOTAL_BYTES,
        }
        .deserialize(d)
    }
}
struct Ciphertexts<'a>(&'a mut Budget);
impl<'de> DeserializeSeed<'de> for Ciphertexts<'_> {
    type Value = Vec<Vec<u8>>;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct Bounded<'a>(&'a mut Budget);
        impl<'de> Visitor<'de> for Bounded<'_> {
            type Value = Vec<Vec<u8>>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("bounded journal ciphertexts")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(cipher) = seq.next_element_seed(Cipher(self.0))? {
                    entries.push(cipher);
                }
                Ok(entries)
            }
        }
        d.deserialize_seq(Bounded(self.0))
    }
}
impl<'de> Deserialize<'de> for PortableJournal {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Journal;
        impl<'de> Visitor<'de> for Journal {
            type Value = PortableJournal;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("complete bounded portable journal")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let (mut version, mut domain, mut identity, mut head, mut entries, mut orphans) =
                    (None, None, None, None, None, None);
                let mut budget = Budget {
                    bytes: 0,
                    entries: 0,
                };
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Version => {
                            if version.is_some() {
                                return Err(de::Error::duplicate_field("version"));
                            }
                            version = Some(map.next_value::<u32>()?);
                        }
                        Field::Domain => {
                            if domain.is_some() {
                                return Err(de::Error::duplicate_field("domain"));
                            }
                            domain = Some(map.next_value_seed(Text(64))?);
                        }
                        Field::Identity => {
                            if identity.is_some() {
                                return Err(de::Error::duplicate_field("identity"));
                            }
                            identity = Some(Zeroizing::new(map.next_value_seed(Text(256))?));
                        }
                        Field::Head => {
                            if head.is_some() {
                                return Err(de::Error::duplicate_field("head"));
                            }
                            let mut size = 0;
                            head = Some(map.next_value_seed(Bytes {
                                limit: PREFIX.len() + 40,
                                total: &mut size,
                                total_limit: PREFIX.len() + 40,
                            })?);
                        }
                        Field::Entries => {
                            if entries.is_some() {
                                return Err(de::Error::duplicate_field("entries"));
                            }
                            entries = Some(map.next_value_seed(Ciphertexts(&mut budget))?);
                        }
                        Field::Orphans => {
                            if orphans.is_some() {
                                return Err(de::Error::duplicate_field("orphans"));
                            }
                            orphans = Some(map.next_value_seed(Ciphertexts(&mut budget))?);
                        }
                    }
                }
                let version = version.ok_or_else(|| de::Error::missing_field("version"))?;
                let domain = domain.ok_or_else(|| de::Error::missing_field("domain"))?;
                let head = head.ok_or_else(|| de::Error::missing_field("head"))?;
                let entries = entries.ok_or_else(|| de::Error::missing_field("entries"))?;
                let orphans = orphans.ok_or_else(|| de::Error::missing_field("orphans"))?;
                let mut identity = identity.ok_or_else(|| de::Error::missing_field("identity"))?;
                Ok(PortableJournal {
                    version,
                    domain,
                    identity: std::mem::take(&mut *identity),
                    head,
                    entries,
                    orphans,
                })
            }
        }
        d.deserialize_map(Journal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_entry_flood_before_parsing_oversized_following_entry() {
        let mut raw = String::from(
            "{\"version\":1,\"domain\":\"CEC-SWAP-JOURNAL-v1\",\"identity\":\"x\",\"head\":[],\"entries\":[",
        );
        raw.push_str(&vec!["[]"; MAX_ENTRIES].join(","));
        raw.push_str("],\"orphans\":[[THIS_MUST_NOT_BE_PARSED]]}");
        let error = serde_json::from_str::<PortableJournal>(&raw).err().unwrap();
        assert!(error.to_string().contains("journal entry limit"));
        for (name, value) in [
            ("domain", format!("\"{}\"", "x".repeat(65))),
            ("identity", format!("\"{}\"", "x".repeat(257))),
            (
                "head",
                format!("[{}]", vec!["0"; PREFIX.len() + 41].join(",")),
            ),
        ] {
            let error =
                serde_json::from_str::<PortableJournal>(&format!("{{\"{}\":{}}}", name, value))
                    .err()
                    .unwrap();
            assert!(error.to_string().contains("limit"));
        }
    }
    #[test]
    fn shared_byte_budget_and_per_entry_budget_refuse_before_growth() {
        let mut total = MAX_TOTAL_BYTES - 1;
        let mut d = serde_json::Deserializer::from_str("[1,2,3]");
        let error = Bytes {
            limit: MAX_CIPHER,
            total: &mut total,
            total_limit: MAX_TOTAL_BYTES,
        }
        .deserialize(&mut d)
        .unwrap_err();
        assert!(error.to_string().contains("journal byte limit"));
        assert_eq!(total, MAX_TOTAL_BYTES);
        let mut total = 0;
        let mut d = serde_json::Deserializer::from_str("[1,2,3]");
        assert!(
            Bytes {
                limit: 2,
                total: &mut total,
                total_limit: MAX_TOTAL_BYTES
            }
            .deserialize(&mut d)
            .is_err()
        );
        assert_eq!(total, 2);
    }
}
