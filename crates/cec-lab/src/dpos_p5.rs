//! Private fixture assembly. These codecs convey data; live writers independently
//! authenticate every report, installation and release against committed state.
use crate::{Result, id, load_genesis, write_new};
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    handover::{Completion, InstallAck, Manifest, Report},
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
    if (!p6
        && !p7
        && !p9
        && !p10
        && !p11
        && !s10
        && !s12
        && !s06
        && root
            != Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P5/run-01",
            ))
        || !input.starts_with(root)
        || !output.starts_with(root)
        || !blocks.starts_with(root)
    {
        return Err("P5_PRIVATE_SCOPE".into());
    }
    // Hex JSON expands the admitted complete transport envelopes by two.
    // Keep this one private assembly boundary separate from generic lab input.
    let bound = 2 * cec_core::handover::MAX_COMPLETION_BYTES + 16 * 1024;
    let metadata = std::fs::symlink_metadata(input)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > bound as u64 {
        return Err("P5_ASSEMBLY_INPUT_BOUND".into());
    }
    let request: Value = serde_json::from_slice(&std::fs::read(input)?)?;
    let operation = request["operation"]
        .as_str()
        .ok_or("P5_ASSEMBLY_OPERATION")?;
    // P6 and P7 relay handover data only. Its payments use normal owner submission.
    if p6 || p7 || p9 || p10 || p11 || s10 || s12 || s06 {
        if !matches!(operation, "manifest" | "completion") || {
            let genesis = load_genesis(run)?;
            !(if s06 {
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
                .map(|v| Ok(Report::decode(&raw(v)?)?))
                .collect::<Result<Vec<_>>>()?;
            reports.sort_by_key(|r| r.signer);
            let manifest = Manifest { reports };
            json!({"manifest_hex":hex::encode(manifest.encode()?),"root_hex":hex::encode(manifest.root()?),
                "old_authority":manifest.transition()?.old.tag,"target_authority":manifest.transition()?.target.tag,
                "old_members":manifest.transition()?.old.members.iter().map(|(key,power)|json!({"cec_key_hex":hex::encode(key),"power":power})).collect::<Vec<_>>(),
                "target_members":manifest.transition()?.target.members.iter().map(|(key,power)|json!({"cec_key_hex":hex::encode(key),"power":power})).collect::<Vec<_>>()})
        }
        "completion" => {
            let manifest = Manifest::decode(&raw(&request["manifest_hex"])?)?;
            let mut acks = rows(&request["acks_hex"])?
                .iter()
                .map(|v| Ok(InstallAck::decode(&raw(v)?)?))
                .collect::<Result<Vec<_>>>()?;
            acks.sort_by_key(|a| a.signer);
            let completion = Completion { manifest, acks };
            json!({"completion_hex":hex::encode(completion.encode()?),"root_hex":hex::encode(completion.root()?)})
        }
        "certificate" | "receipt" => {
            let genesis = load_genesis(run)?;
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
    write_new(output, &serde_json::to_vec(&result)?)?;
    Ok(
        json!({"status":if s06 { "S06_HANDOVER_DATA_ASSEMBLED" } else if s12 { "S12_HANDOVER_DATA_ASSEMBLED" } else if s10 { "S10_HANDOVER_DATA_ASSEMBLED" } else if p9 { "P9_HANDOVER_DATA_ASSEMBLED" } else if p7 { "P7_HANDOVER_DATA_ASSEMBLED" } else if p6 { "P6_HANDOVER_DATA_ASSEMBLED" } else { "P5_DATA_ASSEMBLED" },"operation":operation,"output_bytes":std::fs::metadata(output)?.len()}),
    )
}
