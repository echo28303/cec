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
const CORPUS_LIMIT: usize = 512 * 1024;
#[derive(Clone, Copy)]
enum CorpusPolicy {
    Fresh,
    Retained,
    ExistingOnly,
}
fn corpus_bytes(payment: Option<&[u8]>, values: Vec<Vec<u8>>) -> Check<Zeroizing<Vec<u8>>> {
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
    need(raw.len() <= CORPUS_LIMIT, "S18_PRIVACY_CORPUS_BOUND")?;
    Ok(raw)
}
fn persist_corpus(path: &Path, raw: &[u8], policy: CorpusPolicy) -> Check {
    need(raw.len() <= CORPUS_LIMIT, "S18_PRIVACY_CORPUS_BOUND")?;
    if matches!(policy, CorpusPolicy::Fresh) {
        return write_private_new(path, raw);
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match policy {
                CorpusPolicy::Retained => write_private_new(path, raw),
                _ => Err("S18_PRIVACY_CORPUS_REQUIRED"),
            };
        }
        Err(_) => return Err("S18_PRIVACY_CORPUS_METADATA"),
        Ok(_) => (),
    }
    let parent = path.parent().ok_or("S18_PRIVACY_CORPUS_PARENT")?;
    private_dir(parent)?;
    need(
        parent
            .canonicalize()
            .map_err(|_| "S18_PRIVACY_CORPUS_PARENT")?
            == parent,
        "S18_PRIVACY_CORPUS_PARENT",
    )?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "S18_PRIVACY_CORPUS_READ")?;
    let before = file.metadata().map_err(|_| "S18_PRIVACY_CORPUS_METADATA")?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o600
            && before.nlink() == 1
            && before.len() <= CORPUS_LIMIT as u64
            && before.len() == raw.len() as u64,
        "S18_PRIVACY_CORPUS_METADATA",
    )?;
    let mut existing = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(CORPUS_LIMIT as u64 + 1)
        .read_to_end(&mut existing)
        .map_err(|_| "S18_PRIVACY_CORPUS_READ")?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.uid(),
            m.mode(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let after = file.metadata().map_err(|_| "S18_PRIVACY_CORPUS_METADATA")?;
    let named = fs::symlink_metadata(path).map_err(|_| "S18_PRIVACY_CORPUS_METADATA")?;
    need(
        stamp(&before) == stamp(&after)
            && stamp(&before) == stamp(&named)
            && existing.as_slice() == raw,
        "S18_PRIVACY_CORPUS_CHANGED",
    )
}
pub(super) fn capture_enrollment(path: &Path, values: Vec<Vec<u8>>) -> Check {
    persist_corpus(path, &corpus_bytes(None, values)?, CorpusPolicy::Fresh)
}
pub(super) fn retained_sender_scope(cases: &Path, providers: &Path, h: usize) -> bool {
    let root = Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01");
    (cases == root.join("devices") && providers == root.join("p2") && h == 0)
        || rescue_sender_scope(cases, providers, h)
}
fn rescue_sender_scope(cases: &Path, providers: &Path, h: usize) -> bool {
    let root =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01");
    cases == root.join("devices") && providers == root.join("p") && h == 0
}
fn sender_corpus_root(cases: &Path, providers: &Path, h: usize) -> PathBuf {
    let historical =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/devices");
    if cases == historical || rescue_sender_scope(cases, providers, h) {
        cases.join(format!("owner-{}", h + 1))
    } else {
        cases.to_path_buf()
    }
}
pub(crate) fn capture_sender(a: &Adapter, r: &mut Receiver, h: usize, command: [u8; 32]) -> Check {
    let policy = if retained_sender_scope(&a.f.cases, &a.providers, h) {
        CorpusPolicy::Retained
    } else {
        CorpusPolicy::Fresh
    };
    sender_corpus(a, &mut r.wallet.store, h, command, policy).map(|_| ())
}
/// Same retained S28 successor only. Existing comparisons must remain exactly
/// equal; a partial earlier capture is never replaced or relabelled.
pub(crate) fn capture_retained_s28_sender(
    a: &Adapter,
    r: &mut Receiver,
    command: [u8; 32],
) -> Check {
    let root = Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04");
    need(
        a.f.cases == root.join("w") && a.providers == root,
        "S28_RETAINED_CORPUS_SCOPE",
    )?;
    sender_corpus(a, &mut r.wallet.store, 1, command, CorpusPolicy::Retained).map(|_| ())
}

impl Adapter {
    /// Canonical diagnostic DATA from the existing signed rows; no corpus file
    /// or financial row is created by this read-only inspection.
    pub(crate) fn rescue_sender_corpus_hash(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        command: [u8; 32],
    ) -> Check<[u8; 32]> {
        need(
            rescue_sender_scope(&self.f.cases, &self.providers, 0),
            "S23_RESCUE_CORPUS_SCOPE",
        )?;
        Ok(Sha256::digest(sender_corpus_bytes(store, command)?.as_slice()).into())
    }
    pub(crate) fn require_rescue_sender_corpus_absent(&self) -> Check {
        need(
            rescue_sender_scope(&self.f.cases, &self.providers, 0),
            "S23_RESCUE_CORPUS_SCOPE",
        )?;
        let path = self.owner(1).join("privacy-send-0.json");
        need(
            matches!(fs::symlink_metadata(path), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound),
            "S23_RESCUE_ORIGINAL_CORPUS_NOT_ABSENT",
        )
    }
    /// First continuation only, after the frozen signed-state admission. This
    /// is a NEW diagnostic, never reconstructed evidence of an earlier capture.
    pub(crate) fn capture_rescue_continuation_corpus(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        command: [u8; 32],
        expected: [u8; 32],
    ) -> Check {
        self.require_rescue_sender_corpus_absent()?;
        let raw = sender_corpus_bytes(store, command)?;
        need(
            <[u8; 32]>::from(Sha256::digest(raw.as_slice())) == expected,
            "S23_RESCUE_DIAGNOSTIC_CORPUS_CHANGED",
        )?;
        persist_corpus(
            &self.owner(1).join("privacy-send-0.json"),
            &raw,
            CorpusPolicy::Fresh,
        )
    }
    /// Existing exact corpus DATA only: this read-only inspection cannot create
    /// or repair a missing corpus, nor mutate the wallet or grant authority.
    pub(crate) fn audit_retained_sender_corpus(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        command: [u8; 32],
    ) -> Check<[u8; 32]> {
        need(
            retained_sender_scope(&self.f.cases, &self.providers, 0),
            "S18_PRIVACY_RETAINED_SCOPE",
        )?;
        sender_corpus(self, store, 0, command, CorpusPolicy::ExistingOnly)
    }
    /// Continuation two reuses only the exact diagnostic retained by the first
    /// continuation. A missing or different file is never recreated/repaired.
    pub(crate) fn require_rescue_existing_diagnostic(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        command: [u8; 32],
        expected: [u8; 32],
    ) -> Check {
        need(
            rescue_sender_scope(&self.f.cases, &self.providers, 0),
            "S23_RESCUE_CORPUS_SCOPE",
        )?;
        need(
            self.audit_retained_sender_corpus(store, command)? == expected,
            "S23_RESCUE_EXISTING_DIAGNOSTIC_CHANGED",
        )
    }
}
fn sender_corpus_bytes(
    store: &mut crate::wallet_store::WalletStore,
    command: [u8; 32],
) -> Check<Zeroizing<Vec<u8>>> {
    let outbox = store
        .pndr_outbox(&command)
        .map_err(|_| "S18_PRIVACY_OUTBOX")?
        .ok_or("S18_PRIVACY_OUTBOX")?;
    let request = store
        .pndr_send_request(&command)
        .map_err(|_| "S18_PRIVACY_REQUEST")?
        .ok_or("S18_PRIVACY_REQUEST")?;
    let frames = store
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
    corpus_bytes(Some(&outbox.bytes), values)
}
fn sender_corpus(
    a: &Adapter,
    store: &mut crate::wallet_store::WalletStore,
    h: usize,
    command: [u8; 32],
    policy: CorpusPolicy,
) -> Check<[u8; 32]> {
    // Only this sender's persistent owner directory is mounted in S23. Never
    // write a diagnostic into the synthetic parent or expose all other owners.
    let corpus_root = sender_corpus_root(&a.f.cases, &a.providers, h);
    let raw = sender_corpus_bytes(store, command)?;
    persist_corpus(
        &corpus_root.join(format!("privacy-send-{h}.json")),
        &raw,
        policy,
    )?;
    Ok(Sha256::digest(raw.as_slice()).into())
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
pub(crate) fn scan_bytes(raw: &[u8], values: &[Vec<u8>]) -> Check {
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
pub(crate) fn scan_json(value: &serde_json::Value, values: &[Vec<u8>]) -> Check {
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

#[cfg(test)]
mod corpus_tests {
    use super::*;
    use std::{
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = PathBuf::from(format!(
                "/tmp/cec-sender-corpus-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            for name in ["corpus", "link", "symlink", "too-large"] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }
    #[test]
    fn retained_sender_corpus_is_exact_idempotent_and_fresh_capture_stays_create_only() {
        let scratch = Scratch::new();
        let path = scratch.0.join("corpus");
        let raw = corpus_bytes(Some(b"public-component-payment"), vec![vec![42; 32]]).unwrap();
        persist_corpus(&path, &raw, CorpusPolicy::Fresh).unwrap();
        let before = fs::metadata(&path).unwrap();
        persist_corpus(&path, &raw, CorpusPolicy::Retained).unwrap();
        persist_corpus(&path, &raw, CorpusPolicy::ExistingOnly).unwrap();
        let after = fs::metadata(&path).unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            )
        );
        assert_eq!(fs::read(&path).unwrap(), raw.as_slice());
        assert!(persist_corpus(&path, &raw, CorpusPolicy::Fresh).is_err());
        let root = Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01");
        assert!(retained_sender_scope(
            &root.join("devices"),
            &root.join("p2"),
            0
        ));
        assert!(!retained_sender_scope(
            &root.join("devices"),
            &root.join("p"),
            0
        ));
        assert!(!retained_sender_scope(
            &root.join("devices"),
            &root.join("p2"),
            1
        ));
    }
    #[test]
    fn rescue_sender_scope_and_persistent_owner_corpus_are_exact() {
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01",
        );
        let cases = root.join("devices");
        let providers = root.join("p");
        assert!(retained_sender_scope(&cases, &providers, 0));
        assert_eq!(
            sender_corpus_root(&cases, &providers, 0),
            cases.join("owner-1")
        );
        for (wrong_cases, wrong_providers, hop) in [
            (root.join("r"), providers.clone(), 0),
            (cases.clone(), root.join("p2"), 0),
            (cases.clone(), providers.clone(), 1),
            (root.join("devices/extra"), providers.clone(), 0),
        ] {
            assert!(!retained_sender_scope(&wrong_cases, &wrong_providers, hop));
        }
    }
    #[test]
    fn new_diagnostic_capture_is_create_only_then_canonical_comparison_never_rewrites() {
        let scratch = Scratch::new();
        let path = scratch.0.join("corpus");
        let original = corpus_bytes(
            Some(b"already-signed-component-candidate"),
            vec![vec![71; 32]],
        )
        .unwrap();
        persist_corpus(&path, &original, CorpusPolicy::Fresh).unwrap();
        let before = fs::metadata(&path).unwrap();
        persist_corpus(&path, &original, CorpusPolicy::Retained).unwrap();
        let changed =
            corpus_bytes(Some(b"different-component-candidate"), vec![vec![71; 32]]).unwrap();
        assert!(persist_corpus(&path, &changed, CorpusPolicy::Retained).is_err());
        assert!(persist_corpus(&path, &original, CorpusPolicy::Fresh).is_err());
        let after = fs::metadata(&path).unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            )
        );
        assert_eq!(fs::read(&path).unwrap(), original.as_slice());
    }
    #[test]
    fn second_continuation_existing_only_never_creates_or_overwrites_diagnostic() {
        let scratch = Scratch::new();
        let path = scratch.0.join("existing-diagnostic");
        let raw = corpus_bytes(Some(b"same-signed-candidate"), vec![vec![81; 32]]).unwrap();
        assert!(persist_corpus(&path, &raw, CorpusPolicy::ExistingOnly).is_err());
        assert!(!path.exists());
        persist_corpus(&path, &raw, CorpusPolicy::Fresh).unwrap();
        let before = fs::metadata(&path).unwrap();
        persist_corpus(&path, &raw, CorpusPolicy::ExistingOnly).unwrap();
        let changed = corpus_bytes(Some(b"different-candidate"), vec![vec![81; 32]]).unwrap();
        assert!(persist_corpus(&path, &changed, CorpusPolicy::ExistingOnly).is_err());
        let after = fs::metadata(&path).unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime_nsec(),
                before.ctime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime_nsec(),
                after.ctime_nsec()
            )
        );
        assert_eq!(fs::read(&path).unwrap(), raw.as_slice());
    }
    #[test]
    fn retained_sender_corpus_rejects_missing_unsafe_or_changed_inputs() {
        let scratch = Scratch::new();
        let path = scratch.0.join("corpus");
        let raw = corpus_bytes(Some(b"public-component-payment"), vec![vec![42; 32]]).unwrap();
        assert!(persist_corpus(&path, &raw, CorpusPolicy::ExistingOnly).is_err());
        assert!(!path.exists());
        persist_corpus(&path, &raw, CorpusPolicy::Retained).unwrap();
        let changed = corpus_bytes(Some(b"public-component-payment"), vec![vec![43; 32]]).unwrap();
        assert!(persist_corpus(&path, &changed, CorpusPolicy::Retained).is_err());
        assert_eq!(fs::read(&path).unwrap(), raw.as_slice());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(persist_corpus(&path, &raw, CorpusPolicy::Retained).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, scratch.0.join("link")).unwrap();
        assert!(persist_corpus(&path, &raw, CorpusPolicy::ExistingOnly).is_err());
        fs::remove_file(scratch.0.join("link")).unwrap();
        symlink(&path, scratch.0.join("symlink")).unwrap();
        assert!(
            persist_corpus(&scratch.0.join("symlink"), &raw, CorpusPolicy::ExistingOnly).is_err()
        );
        let too_large = scratch.0.join("too-large");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&too_large)
            .unwrap();
        file.set_len(CORPUS_LIMIT as u64 + 1).unwrap();
        assert!(persist_corpus(&too_large, &raw, CorpusPolicy::ExistingOnly).is_err());
        assert_eq!(fs::read(&path).unwrap(), raw.as_slice());
    }
}
