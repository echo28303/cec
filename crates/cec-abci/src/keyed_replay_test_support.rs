//! Fault checks over a genuine selected record supplied by an owning fixture.
//! This module creates no positive history, selection, replay token or effects.
use super::*;
use crate::{genesis::ApplicationGenesis, observer::NativePrefix};
use serde_json::{Value, json};

/// Exercise the real canonical decoder and genesis-aware prefix restorer using
/// an already authenticated selected v7 record. The caller must separately
/// demonstrate durable close/reopen through its normal owning path. The return
/// value counts rejected mutations, not signed fixtures or restored authorities.
pub fn test_only_keyed_replay_record_refusals(
    head: &OpenedJointHead,
    genesis: &ApplicationGenesis,
) -> Result<usize> {
    head.check_current()?;
    let Selected::Joint(_, record) = &head.selected else {
        return Err(Error::InitializationRequired);
    };
    if record.version != 7 || record.height == 0 {
        return Err(Error::Unsupported);
    }
    record.validate()?;
    let expected = record.b06_keyed_prefix.as_ref().ok_or(Error::Corrupt)?;
    let raw = canonical(record, MAX_RECORD)?;
    let decoded: ReplayRecord = decode(&raw, MAX_RECORD)?;
    let restored = NativePrefix::from_retained(&decoded.retained_data(), genesis)
        .map_err(|_| Error::Corrupt)?;
    if decoded != *record || restored != *expected {
        return Err(Error::Corrupt);
    }

    let original = serde_json::to_value(record).map_err(|_| Error::Codec)?;
    let flip = |value: &mut Value| -> Result<()> {
        let first = value.get_mut(0).ok_or(Error::Codec)?;
        *first = json!(first.as_u64().ok_or(Error::Codec)? ^ 1);
        Ok(())
    };
    for change in 0..19 {
        let mut value = original.clone();
        match change {
            0 => value["b06_keyed_prefix"] = Value::Null,
            1 => value["version"] = json!(6),
            2 => value["current_powers"] = json!([1]),
            3 => flip(&mut value["context"]["network"])?,
            4 => flip(&mut value["engine_genesis_sha"])?,
            5 => flip(&mut value["native_block_hash"])?,
            6 => value["height"] = json!(record.height - 1),
            7 => value["b06_keyed_prefix"]["current_validators"] = json!([]),
            8 => value["b06_keyed_prefix"]["next_validators"] = json!([]),
            9 => value["b06_keyed_prefix"]["previous_validators"] = json!([]),
            10 => {
                value["b06_keyed_prefix"]["current_validators"][0]["consensus_key_hex"] =
                    json!("malformed");
            }
            11 => value["b06_keyed_prefix"]["next_validators"][0]["power"] = json!(0),
            12 => {
                // A key substitution absent from the retained authorized history.
                let used = value["b06_keyed_prefix"]["rotation_used_keys_hex"]
                    .as_array()
                    .ok_or(Error::Codec)?;
                let foreign = (1u8..=255)
                    .map(|byte| hex::encode([byte; 32]))
                    .find(|key| !used.iter().any(|used| used.as_str() == Some(key.as_str())))
                    .ok_or(Error::Codec)?;
                let rows = value["b06_keyed_prefix"]["previous_validators"]
                    .as_array_mut()
                    .ok_or(Error::Codec)?;
                rows[0]["consensus_key_hex"] = json!(foreign);
                rows.sort_by(|a, b| {
                    a["consensus_key_hex"]
                        .as_str()
                        .cmp(&b["consensus_key_hex"].as_str())
                });
            }
            13 => value["b06_keyed_prefix"]["rotation_used_keys_hex"] = json!([]),
            14 => flip(&mut value["app_hash"])?,
            15 => value["block_evidence_descriptor"] = json!([]),
            16 => flip(&mut value["state_roots"][0]["root"])?,
            17 => value["header_time_nanos"] = json!(1_000_000_000u32),
            18 => flip(&mut value["context"]["genesis"])?,
            _ => unreachable!(),
        }
        // Serialize through the typed record so key order itself cannot make
        // every negative fail the canonical decoder before its owning check.
        let bad: ReplayRecord = serde_json::from_value(value).map_err(|_| Error::Codec)?;
        let bad_raw = canonical(&bad, MAX_RECORD)?;
        let bad: ReplayRecord = decode(&bad_raw, MAX_RECORD)?;
        if bad.validate().is_ok() {
            return Err(Error::Corrupt);
        }
        // State/roots/evidence are owned by ReplayRecord and full public restore;
        // NativePrefix owns native metadata, context and keyed membership only.
        if !matches!(change, 1 | 14 | 15 | 16)
            && NativePrefix::from_retained(&bad.retained_data(), genesis).is_ok()
        {
            return Err(Error::Corrupt);
        }
    }
    let mut noncanonical = raw;
    noncanonical.push(b'\n');
    if decode::<ReplayRecord>(&noncanonical, MAX_RECORD).is_ok() {
        return Err(Error::Corrupt);
    }
    head.check_current()?;
    Ok(20)
}
