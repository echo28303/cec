//! Private fixture assembly. These codecs convey data; live writers independently
//! authenticate every report, installation and release against committed state.
use crate::{Result, id, load_genesis, write_new};
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition},
    wire::Phase,
};
use serde_json::{Value, json};
use std::path::Path;

fn raw(value: &Value) -> Result<Vec<u8>> {
    let value = value.as_str().ok_or("P5_HEX")?;
    let bytes = hex::decode(value)?;
    if hex::encode(&bytes) != value {
        return Err("P5_HEX".into());
    }
    Ok(bytes)
}
fn rows(value: &Value) -> Result<&Vec<Value>> {
    Ok(value.as_array().ok_or("P5_ROWS")?)
}

fn swaps_s04_members(transition: &Transition, original: &[cec_core::Id]) -> Result<()> {
    if original.len() != 4
        || transition
            .old
            .members
            .iter()
            .map(|(key, _)| key)
            .ne(original.iter())
        || transition
            .target
            .members
            .iter()
            .map(|(key, _)| key)
            .ne(original.iter())
    {
        return Err("S04_HANDOVER_ORIGINAL_MEMBERS".into());
    }
    Ok(())
}

pub fn assemble(
    run: &Path,
    blocks: &Path,
    height: u64,
    input: &Path,
    output: &Path,
) -> Result<Value> {
    let root = run.parent().ok_or("P5_ROOT")?;
    let p6 = root
        == Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01",
        );
    let p7 = root == Path::new(cec_core::pndr_p7_binding::RUN_ROOT);
    let p9 = root == Path::new(cec_core::pndr_p9_binding::RUN_ROOT);
    let p10 = root == Path::new(cec_core::pndr_p10_binding::RUN_ROOT);
    let p11 = root == Path::new(cec_core::pndr_p11_binding::RUN_ROOT);
    let s10 = cec_core::pndr_nam_s10_binding::is_fixture_root(root);
    let s12 = cec_core::pndr_nam_s12_binding::is_fixture_root(root);
    let s06 = cec_core::pndr_dpos_s06_binding::is_fixture_root(root);
    let s04 = cec_core::pndr_swaps_s04_binding::is_fixture_root(root);
    if (!p6
        && !p7
        && !p9
        && !p10
        && !p11
        && !s10
        && !s12
        && !s06
        && !s04
        && root
            != Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P5/run-01",
            ))
        || !input.starts_with(root)
        || !output.starts_with(root)
        || !blocks.starts_with(root)
        || (s04 && run != root.join("native"))
    {
        return Err("P5_PRIVATE_SCOPE".into());
    }
    // Only the independently admitted native descriptor selects capacity.
    // Neither root matching nor report/context/request bytes can widen it.
    let genesis = load_genesis(run)?;
    let descriptor = genesis.ledger().descriptor();
    let original_keys = descriptor
        .members()
        .iter()
        .map(|member| member.cec_public_key)
        .collect::<Vec<_>>();
    let capacity = if descriptor.dpos_s06_local() {
        Capacity::DposS06Local
    } else {
        Capacity::Legacy
    };
    // Hex JSON expands the admitted complete transport envelopes by two.
    // Keep this one private assembly boundary separate from generic lab input.
    let slack = if capacity == Capacity::DposS06Local { 64 * 1024 } else { 16 * 1024 };
    let bound = 2 * capacity.max_completion_bytes() + slack;
    let metadata = std::fs::symlink_metadata(input)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > bound as u64 {
        return Err("P5_ASSEMBLY_INPUT_BOUND".into());
    }
    let request: Value = serde_json::from_slice(&std::fs::read(input)?)?;
    let operation = request["operation"]
        .as_str()
        .ok_or("P5_ASSEMBLY_OPERATION")?;
    // P6 and P7 relay handover data only. Its payments use normal owner submission.
    if p6 || p7 || p9 || p10 || p11 || s10 || s12 || s06 || s04 {
        if !matches!(operation, "manifest" | "completion") || {
            !(if s04 {
                descriptor.swaps_s04_local()
            } else if s06 {
                genesis.ledger().descriptor().dpos_s06_local()
            } else if s12 {
                genesis.ledger().descriptor().nam_s12_local()
            } else if s10 {
                genesis.ledger().descriptor().nam_s10_local()
            } else if p11 {
                genesis.ledger().descriptor().dpos_share_recovery()
            } else if p10 {
                genesis.ledger().descriptor().dpos_reserve_recovery()
            } else if p9 {
                genesis.ledger().descriptor().dpos_reserve_capture()
            } else if p7 {
                genesis.ledger().descriptor().dpos_commission_share()
            } else {
                genesis.ledger().descriptor().dpos_owner_transfer()
            })
        } {
            return Err("P6_HANDOVER_ASSEMBLY_ONLY".into());
        }
    }
    let result = match operation {
        "manifest" => {
            let mut reports = rows(&request["reports_hex"])?
                .iter()
                .map(|v| {
                    let report = Report::decode_with_capacity(&raw(v)?, capacity)?;
                    if report.transition.context != genesis.ledger().context() {
                        return Err("P5_HANDOVER_CONTEXT".into());
                    }
                    if s04 {
                        swaps_s04_members(&report.transition, &original_keys)?;
                    }
                    Ok(report)
                })
                .collect::<Result<Vec<_>>>()?;
            reports.sort_by_key(|r| r.signer);
            let manifest = Manifest { reports };
            let encoded = manifest.encode_with_capacity(capacity)?;
            // Complete-object decoding verifies signatures, signer slots and the
            // selected projection bound. It grants no live roster authority.
            let manifest = Manifest::decode_with_capacity(&encoded, capacity)?;
            json!({"manifest_hex":hex::encode(&encoded),"root_hex":hex::encode(manifest.root_with_capacity(capacity)?),
                "old_authority":manifest.transition()?.old.tag,"target_authority":manifest.transition()?.target.tag,
                "old_members":manifest.transition()?.old.members.iter().map(|(key,power)|json!({"cec_key_hex":hex::encode(key),"power":power})).collect::<Vec<_>>(),
                "target_members":manifest.transition()?.target.members.iter().map(|(key,power)|json!({"cec_key_hex":hex::encode(key),"power":power})).collect::<Vec<_>>()})
        }
        "completion" => {
            let manifest = Manifest::decode_with_capacity(&raw(&request["manifest_hex"])?, capacity)?;
            if manifest.transition()?.context != genesis.ledger().context() {
                return Err("P5_HANDOVER_CONTEXT".into());
            }
            if s04 {
                swaps_s04_members(manifest.transition()?, &original_keys)?;
            }
            let mut acks = rows(&request["acks_hex"])?
                .iter()
                .map(|v| Ok(InstallAck::decode(&raw(v)?)?))
                .collect::<Result<Vec<_>>>()?;
            acks.sort_by_key(|a| a.signer);
            let completion = Completion { manifest, acks };
            let encoded = completion.encode_with_capacity(capacity)?;
            // Include every acknowledgement's signature and exact manifest-root
            // binding in the selected complete-object checks before emission.
            let completion = Completion::decode_with_capacity(&encoded, capacity)?;
            json!({"completion_hex":hex::encode(&encoded),"root_hex":hex::encode(completion.root_with_capacity(capacity)?)})
        }
        "certificate" | "receipt" => {
            if !genesis.ledger().descriptor().dpos_native_financial() {
                return Err("P5_PROFILE".into());
            }
            let history = VerifiedReplay::replay(
                &genesis,
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                blocks,
                height,
            )?;
            let ledger = history.ledger();
            if operation == "certificate" {
                let authority_height =
                    request["authority_height"].as_u64().ok_or("P5_AUTHORITY")?;
                let roster = ledger.cec_roster_at(authority_height)?;
                let votes = rows(&request["votes_hex"])?
                    .iter()
                    .map(|v| Ok(Vote::decode(&raw(v)?)?))
                    .collect::<Result<Vec<_>>>()?;
                let phase = match request["phase"].as_str() {
                    Some("reserve") => Phase::Reserve,
                    Some("publish") => Phase::Publish,
                    _ => return Err("P5_PHASE".into()),
                };
                let certificate = Certificate::collect(
                    &ledger.context(),
                    &roster,
                    phase,
                    id(request["tx_id_hex"].as_str().ok_or("P5_TX")?)?,
                    &votes,
                )?;
                json!({"certificate_hex":hex::encode(certificate.encode()?),"signature_count":certificate.signature_count(),"authority":certificate.authority_tag()})
            } else {
                let reserve_raw = raw(&request["reserve_hex"])?;
                let publish_raw = raw(&request["publish_hex"])?;
                let reserve_tag =
                    Certificate::authority_tag_from_bytes(&reserve_raw)?.ok_or("P5_AUTHORITY")?;
                let publish_tag =
                    Certificate::authority_tag_from_bytes(&publish_raw)?.ok_or("P5_AUTHORITY")?;
                let reserve_roster = ledger.cec_roster_at(reserve_tag.effective_height)?;
                let publish_roster = ledger.cec_roster_at(publish_tag.effective_height)?;
                let reserve = Certificate::decode(&reserve_raw, &reserve_roster)?;
                let publish = Certificate::decode(&publish_raw, &publish_roster)?;
                reserve.verify(&ledger.context(), &reserve_roster)?;
                publish.verify(&ledger.context(), &publish_roster)?;
                let receipt = Receipt::encode_selected(
                    &raw(&request["candidate_hex"])?,
                    &reserve,
                    &publish,
                    ReceiptProfile::Nam,
                )?;
                json!({"receipt_hex":hex::encode(receipt)})
            }
        }
        _ => return Err("P5_ASSEMBLY_OPERATION".into()),
    };
    let encoded = serde_json::to_vec(&result)?;
    if encoded.len() > bound {
        return Err("P5_ASSEMBLY_OUTPUT_BOUND".into());
    }
    write_new(output, &encoded)?;
    Ok(
        json!({"status":if s04 { "S04_HANDOVER_DATA_ASSEMBLED" } else if s06 { "S06_HANDOVER_DATA_ASSEMBLED" } else if s12 { "S12_HANDOVER_DATA_ASSEMBLED" } else if s10 { "S10_HANDOVER_DATA_ASSEMBLED" } else if p9 { "P9_HANDOVER_DATA_ASSEMBLED" } else if p7 { "P7_HANDOVER_DATA_ASSEMBLED" } else if p6 { "P6_HANDOVER_DATA_ASSEMBLED" } else { "P5_DATA_ASSEMBLED" },"operation":operation,"output_bytes":std::fs::metadata(output)?.len()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swaps_s04_handover_keeps_original_slots_without_freezing_reward_powers() {
        let keys = (1..=4).map(|n| [n; 32]).collect::<Vec<_>>();
        // Only the member-key boundary is tested here. Assembly independently
        // decodes complete signed reports, and live writers validate authority.
        let mut transition = Transition {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            old: cec_core::handover::Snapshot {
                tag: cec_core::certificate::AuthorityTag {
                    effective_height: 1,
                    identity: [4; 32],
                },
                members: keys.iter().map(|key| (*key, 10)).collect(),
            },
            target: cec_core::handover::Snapshot {
                tag: cec_core::certificate::AuthorityTag {
                    effective_height: 241,
                    identity: [5; 32],
                },
                members: keys
                    .iter()
                    .enumerate()
                    .map(|(i, key)| (*key, 11 + i as u64))
                    .collect(),
            },
            reference: [6; 32],
        };
        assert!(swaps_s04_members(&transition, &keys).is_ok());
        assert!(swaps_s04_members(&transition, &keys[..3]).is_err());
        transition.target.members.swap(0, 1);
        assert!(swaps_s04_members(&transition, &keys).is_err());
        transition.target.members.swap(0, 1);
        transition.old.members[0].0 = [7; 32];
        assert!(swaps_s04_members(&transition, &keys).is_err());
        transition.old.members[0].0 = keys[0];
        transition.target.members[3].0 = [8; 32];
        assert!(swaps_s04_members(&transition, &keys).is_err());
    }
}
