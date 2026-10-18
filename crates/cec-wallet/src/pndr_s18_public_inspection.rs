//! Exact, bounded public-surface inspection. Private comparisons stay local.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateCorpus {
    schema: String,
    payment_sha256: Option<[u8; 32]>,
    values: Vec<Vec<u8>>,
}
fn capture(path: &Path, payment: Option<&[u8]>, values: Vec<Vec<u8>>) -> Check {
    need(
        !values.is_empty()
            && values.len() <= 128
            && values.iter().all(|v| (32..=8192).contains(&v.len())),
        "S18_PRIVACY_CORPUS_BOUND",
    )?;
    let value = PrivateCorpus {
        schema: "cec-pndr-s18-private-comparisons-v1".into(),
        payment_sha256: payment.map(|v| Sha256::digest(v).into()),
        values,
    };
    let raw = Zeroizing::new(serde_json::to_vec(&value).map_err(|_| "S18_PRIVACY_CORPUS_CODEC")?);
    need(raw.len() <= 512 * 1024, "S18_PRIVACY_CORPUS_BOUND")?;
    write_private_new(path, &raw)
}
pub(super) fn capture_enrollment(path: &Path, values: Vec<Vec<u8>>) -> Check {
    capture(path, None, values)
}
pub(super) fn capture_sender(a: &Adapter, r: &mut Receiver, h: usize, command: [u8; 32]) -> Check {
    let outbox = r
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S18_PRIVACY_OUTBOX")?
        .ok_or("S18_PRIVACY_OUTBOX")?;
    let request = r
        .wallet
        .store
        .pndr_send_request(&command)
        .map_err(|_| "S18_PRIVACY_REQUEST")?
        .ok_or("S18_PRIVACY_REQUEST")?;
    let frames = r
        .wallet
        .store
        .pndr_frames(&command)
        .map_err(|_| "S18_PRIVACY_FRAMES")?
        .ok_or("S18_PRIVACY_FRAMES")?;
    let mut values = vec![
        request.recipient_policy,
        request.sender_policy,
        request.recipient_key,
        request.sender_key,
        request.recipient_context,
        request.change_context,
    ];
    for reference in [
        request.recipient_directory,
        request.recipient_arrangement,
        request.recipient_receiving_policy,
        request.sender_directory,
        request.sender_arrangement,
        request.sender_receiving_policy,
        request.recipient_recovery_locator,
        request.sender_recovery_locator,
    ] {
        values.push(reference.to_vec());
    }
    for frame in frames {
        values.push(frame.note.clone());
        values.push(frame.reference.clone());
    }
    for raw in &outbox.packages {
        let package =
            cec_crypto::pndr_nd1::Package::decode(raw).map_err(|_| "S18_PRIVACY_PACKAGE")?;
        let opening = &package.opening;
        let mut full = vec![opening.version];
        full.extend(opening.cmx);
        full.extend(opening.address);
        full.extend(opening.value.to_le_bytes());
        full.extend(opening.rho);
        full.extend(opening.rseed);
        full.extend(opening.memo);
        values.extend([
            raw.clone(),
            full,
            opening.address.to_vec(),
            opening.rseed.to_vec(),
            opening.memo.to_vec(),
        ]);
    }
    for reference in &outbox.references {
        values.push(reference.clone());
    }
    capture(
        &a.f.cases.join(format!("privacy-send-{h}.json")),
        Some(&outbox.bytes),
        values,
    )
}
fn base64(raw: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(raw.len().div_ceil(3) * 4);
    for c in raw.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | (c.get(2).copied().unwrap_or(0) as u32);
        out.extend([
            ALPHABET[((n >> 18) & 63) as usize],
            ALPHABET[((n >> 12) & 63) as usize],
            if c.len() > 1 {
                ALPHABET[((n >> 6) & 63) as usize]
            } else {
                b'='
            },
            if c.len() > 2 {
                ALPHABET[(n & 63) as usize]
            } else {
                b'='
            },
        ]);
    }
    out
}
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|v| v == needle)
}
fn scan_bytes(raw: &[u8], values: &[Vec<u8>]) -> Check {
    for value in values {
        for needle in [
            value.clone(),
            hex::encode(value).into_bytes(),
            hex::encode_upper(value).into_bytes(),
            base64(value),
            serde_json::to_vec(value).map_err(|_| "S18_PRIVACY_COMPARE_CODEC")?,
        ] {
            need(
                !contains(raw, &needle),
                "S18_PRIVATE_MATERIAL_IN_PUBLIC_SURFACE",
            )?;
        }
    }
    Ok(())
}
fn scan_json(value: &serde_json::Value, values: &[Vec<u8>]) -> Check {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                let key = key.to_ascii_lowercase().replace(['_', '-'], "");
                need(
                    !matches!(
                        key.as_str(),
                        "memo"
                            | "memos"
                            | "opening"
                            | "openings"
                            | "rseed"
                            | "spendingkey"
                            | "viewingkey"
                            | "deliverykey"
                            | "deliveryseed"
                            | "walletseed"
                            | "grant"
                            | "grants"
                            | "receivingpolicy"
                            | "recipientaddress"
                            | "changeaddress"
                            | "recoverykey"
                            | "witness"
                            | "witnesses"
                            | "notepackage"
                            | "privateopening"
                            | "recoverycapacity"
                            | "recoverycapacityprofile"
                            | "publicationstatement"
                            | "publicationintent"
                    ),
                    "S18_PRIVATE_FIELD_IN_PUBLIC_SCHEMA",
                )?;
                scan_json(value, values)?;
            }
        }
        serde_json::Value::Array(array) => {
            if array.len() >= 32 && array.iter().all(|v| v.as_u64().is_some_and(|v| v <= 255)) {
                let bytes = array
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u8)
                    .collect::<Vec<_>>();
                scan_bytes(&bytes, values)?;
            }
            for value in array {
                scan_json(value, values)?;
            }
        }
        serde_json::Value::String(value) => scan_bytes(value.as_bytes(), values)?,
        _ => (),
    }
    Ok(())
}
pub(super) fn inspect(a: &Adapter) -> Check {
    inspect_selected(a, 3, 2, Vec::new())
}
pub(super) fn inspect_selected(
    a: &Adapter,
    owners: usize,
    hops: usize,
    extra_controls: Vec<Vec<u8>>,
) -> Check {
    need(
        (owners == 3 && hops == 2) || (owners == 2 && hops == 1),
        "S18_PUBLIC_SELECTED_SCOPE",
    )?;
    let root = env_path("CEC_PNDR_S18_PUBLIC_SURFACES")?;
    private_dir(&root)?;
    need(
        extra_controls.len() <= 16 && extra_controls.iter().all(|v| v.len() == 32),
        "S18_PUBLIC_EXTRA_CONTROL_BOUND",
    )?;
    let mut values = extra_controls;
    let mut payments = Vec::new();
    // Exactly these current-run comparison records; no tree walks or old runs.
    let paths = (1..=owners)
        .map(|n| a.owner(n).join("privacy-enrollment.json"))
        .chain((0..hops).map(|h| a.f.cases.join(format!("privacy-send-{h}.json"))))
        .collect::<Vec<_>>();
    for (i, path) in paths.iter().enumerate() {
        let raw = read_private(path, 512 * 1024)?;
        let corpus: PrivateCorpus =
            serde_json::from_slice(&raw).map_err(|_| "S18_PRIVACY_CORPUS_CODEC")?;
        need(
            corpus.schema == "cec-pndr-s18-private-comparisons-v1"
                && !corpus.values.is_empty()
                && corpus.values.len() <= 128
                && corpus.values.iter().all(|v| (32..=8192).contains(&v.len())),
            "S18_PRIVACY_CORPUS_BOUND",
        )?;
        if i >= owners {
            payments.push(corpus.payment_sha256.ok_or("S18_PRIVACY_PAYMENT_BINDING")?)
        } else {
            need(
                corpus.payment_sha256.is_none(),
                "S18_PRIVACY_ENROLLMENT_BINDING",
            )?;
        }
        values.extend(corpus.values);
    }
    // Inspect the actually selected new recovery context as well as the
    // original payment corpus. Exact bounded current-run paths only; prefixes
    // keep ciphertext comparisons finite without exporting private controls.
    for h in 0..hops {
        let enrollment = read_private(&a.hop(h).join("enrollment"), 16384)?;
        let (pair, _, _) = protect::enrollment_context(&enrollment)
            .map_err(|_| "S18_PUBLIC_RECOVERY_ENROLLMENT")?;
        if pair.capacity == cec_core::pndr_publication::Capacity::S18LabV1 {
            values.push(pair.capacity.identity().to_vec());
            for tag in [
                b"PNDRPUBP\x02",
                b"PNDRPUBT\x02",
                b"PNDRPUBI\x02",
                b"PNDRS12V\x03",
            ] {
                values.push(tag.to_vec());
            }
            for serial in 1..=6 {
                let path = a.hop(h).join(format!("send/native-{serial}/control"));
                match fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return Err("S18_PUBLIC_CONTROL_METADATA"),
                    Ok(_) => (),
                }
                let control = read_private(&path, 61129)?;
                need(
                    control.len() >= 32 && control.starts_with(b"PNDRS12V\x03"),
                    "S18_PUBLIC_SELECTED_CONTROL",
                )?;
                values.push(control[..32].to_vec());
            }
        }
    }
    let mut total = 0usize;
    for h in 0..hops {
        let candidate = read_private(
            &root.join(format!("released-{h}.bin")),
            cec_crypto::pndr_public::T_LEN,
        )?;
        cec_crypto::pndr_public::parse(&candidate).map_err(|_| "S18_PUBLIC_CANONICAL_PAYMENT")?;
        need(
            <[u8; 32]>::from(Sha256::digest(candidate.as_slice())) == payments[h],
            "S18_PUBLIC_EXACT_RELEASED_PAYMENT",
        )?;
        scan_bytes(&candidate, &values)?;
        total += candidate.len();
        let receipt = read_private(&root.join(format!("receipt-{h}.bin")), 65536)?;
        let decoded = cec_core::certificate::Receipt::decode_selected(
            &receipt,
            &a.f.genesis.ledger().context(),
            a.f.genesis.ledger().descriptor().roster(),
            cec_crypto::pndr_public::T_LEN,
            cec_core::certificate::ReceiptProfile::PndrPublic,
        )
        .map_err(|_| "S18_PUBLIC_SELECTED_RECEIPT")?;
        need(
            decoded.payment == candidate.as_slice(),
            "S18_PUBLIC_EXACT_RECEIPT_PAYMENT",
        )?;
        scan_bytes(&receipt, &values)?;
        total += receipt.len();
        let raw = read_private(&root.join(format!("api-{h}.json")), 32 * 1024 * 1024)?;
        let json: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| "S18_PUBLIC_API_JSON")?;
        need(json.is_array(), "S18_PUBLIC_API_RESPONSE_ARRAY")?;
        scan_bytes(&raw, &values)?;
        scan_json(&json, &values)?;
        total += raw.len();
    }
    for h in 0..4 {
        for name in [format!("checkpoint-{h}.json"), format!("replay-{h}.json")] {
            let raw = read_private(&root.join(name), 32 * 1024 * 1024)?;
            let json: serde_json::Value =
                serde_json::from_slice(&raw).map_err(|_| "S18_PUBLIC_HISTORY_JSON")?;
            scan_bytes(&raw, &values)?;
            scan_json(&json, &values)?;
            total += raw.len();
            need(total <= 128 * 1024 * 1024, "S18_PUBLIC_SURFACE_TOTAL_BOUND")?;
        }
        let raw = read_private(&root.join(format!("diagnostics-{h}.log")), 32 * 1024 * 1024)?;
        scan_bytes(&raw, &values)?;
        total += raw.len();
        need(total <= 128 * 1024 * 1024, "S18_PUBLIC_SURFACE_TOTAL_BOUND")?;
    }
    // Legacy encrypted genesis allocations are separately identified. They are
    // permitted historical ciphertext, never classified as ND1 public payloads.
    let genesis = read_private(&root.join("engine-genesis.json"), 32 * 1024 * 1024)?;
    need(
        <[u8; 32]>::from(Sha256::digest(genesis.as_slice())) == a.f.genesis.engine_sha256(),
        "S18_PUBLIC_ORIGINAL_ENGINE_GENESIS",
    )?;
    let _: serde_json::Value =
        serde_json::from_slice(&genesis).map_err(|_| "S18_PUBLIC_GENESIS_JSON")?;
    scan_bytes(&genesis, &values)?;
    total += genesis.len();
    need(total <= 128 * 1024 * 1024, "S18_PUBLIC_SURFACE_TOTAL_BOUND")?;
    write_private_new(&a.f.cases.join("public-inspection.json"),&serde_json::to_vec(&serde_json::json!({"schema":"cec-pndr-s18-public-inspection-v1","surface_count":13+3*hops,"canonical_payments_checked":hops,"selected_receipts_checked":hops,"private_material_absent":true,"private_schema_fields_absent":true,"legacy_genesis_ciphertext_separately_allowed":true})).map_err(|_|"S18_PUBLIC_REPORT")?)?;
    Ok(())
}
