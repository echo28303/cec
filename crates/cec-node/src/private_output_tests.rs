//! Real Node.api serialization, native payment and durable certificate fixture.
//! No engine/network finality is invented. Checkpoint calls exercise missing
//! data errors and empty streams; prior live HTTP evidence remains separate.
use super::*;
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_core::{
    certificate::{Certificate, Receipt},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    generate_spending_key,
};
use cec_ledger::{Ledger, generate_genesis};
use cec_network::fixed;
use cec_store::{ProvisionedIdentity, VoteOutcome, WriterConfig};
use libp2p::{Multiaddr, identity, multiaddr::Protocol};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    ops::Deref,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::compiler_fence,
};

type Check<T = ()> = std::result::Result<T, &'static str>;
fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Check<T> {
    result.map_err(|_| code)
}
fn need(value: bool, code: &'static str) -> Check {
    if value { Ok(()) } else { Err(code) }
}

// No manifest change: this cfg(test)-only buffer wipes matcher allocations with
// volatile writes. It is not a claim about every upstream key copy or process
// memory, and it has deliberately no Debug, Display, Clone or serialization.
struct PrivateBytes(Vec<u8>);
impl Deref for PrivateBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for PrivateBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: each exclusive reference names an initialized byte within
            // this owned allocation; no alias is read while it is being wiped.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}
struct Scan {
    patterns: Vec<PrivateBytes>,
    bytes: usize,
    responses: usize,
}
impl Scan {
    fn new() -> Self {
        Self {
            patterns: Vec::new(),
            bytes: 0,
            responses: 0,
        }
    }
    fn pattern(&mut self, bytes: Vec<u8>) -> Check {
        let bytes = PrivateBytes(bytes);
        if !self.patterns.iter().any(|p| p.0 == bytes.0) {
            need(
                self.patterns.len() < 2048
                    && self.patterns.iter().map(|p| p.len()).sum::<usize>() + bytes.len()
                        <= 2 * 1024 * 1024,
                "MATCHER_BOUND",
            )?;
            self.patterns.push(bytes);
        }
        Ok(())
    }
    fn b64(&mut self, raw: &[u8]) -> Check {
        let standard = PrivateBytes(cec_api::encode(raw).into_bytes());
        self.pattern(standard.to_vec())?;
        let end = standard
            .iter()
            .rposition(|b| *b != b'=')
            .map_or(0, |n| n + 1);
        self.pattern(standard[..end].to_vec())?;
        let mut url = PrivateBytes(standard.to_vec());
        for b in &mut url.0 {
            *b = match *b {
                b'+' => b'-',
                b'/' => b'_',
                x => x,
            };
        }
        self.pattern(url.to_vec())?;
        self.pattern(url[..end].to_vec())
    }
    fn add(&mut self, raw: &[u8]) -> Check {
        need((32..=2048).contains(&raw.len()), "CANARY_LENGTH")?;
        self.pattern(raw.to_vec())?;
        self.pattern(hex::encode(raw).into_bytes())?;
        self.pattern(hex::encode_upper(raw).into_bytes())?;
        self.b64(raw)?;
        for skip in 0..3 {
            self.b64(&raw[skip..skip + (raw.len() - skip) / 3 * 3])?;
        }
        self.pattern(checked(serde_json::to_vec(raw), "CANARY_JSON")?)
    }
    fn matches(&self, raw: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|p| raw.windows(p.len()).any(|w| w == p.deref()))
    }
    fn key(&mut self, key: &cec_crypto::SpendingKey) -> Check {
        self.add(key.to_bytes())?;
        let fvk = FullViewingKey::from(key);
        self.add(&fvk.to_bytes())?;
        for scope in [Scope::External, Scope::Internal] {
            self.add(&fvk.to_ivk(scope).to_bytes())?;
            self.add(fvk.to_ovk(scope).as_ref())?;
        }
        Ok(())
    }
    fn witness(&mut self, path: &cec_crypto::MerklePath) -> Check {
        let mut raw = PrivateBytes(Vec::with_capacity(1028));
        raw.0.extend(path.position().to_le_bytes());
        for sibling in path.auth_path() {
            raw.0.extend(sibling.to_bytes());
        }
        self.add(&raw)
    }
    fn raw(&mut self, raw: &[u8]) -> Check {
        need(raw.len() <= 1024 * 1024, "RESPONSE_BOUND")?;
        self.bytes = self.bytes.checked_add(raw.len()).ok_or("RESPONSE_BOUND")?;
        need(
            self.bytes <= 16 * 1024 * 1024 && !self.matches(raw),
            "PUBLIC_OUTPUT_CANARY",
        )
    }
    fn checkpoint_response(
        &mut self,
        operation: cec_api::checkpoints::Operation,
        result: cec_api::Result<cec_api::checkpoints::Page>,
    ) -> Check<cec_api::Result<cec_api::checkpoints::Page>> {
        self.responses += 1;
        need(self.responses <= 48, "RESPONSE_COUNT")?;
        let raw = checked(
            cec_api::checkpoints::encode(operation, result),
            "CHECKPOINT_RESPONSE_SERIALIZATION",
        )?;
        self.raw(&raw)?;
        checked(
            cec_api::checkpoints::decode(raw.into(), operation),
            "CHECKPOINT_RESPONSE_FRAME",
        )
    }
    fn response(&mut self, response: &Response) -> Check {
        self.responses += 1;
        need(self.responses <= 48, "RESPONSE_COUNT")?;
        let raw = PrivateBytes(checked(
            serde_json::to_vec(response),
            "RESPONSE_SERIALIZATION",
        )?);
        // Scan the exact production serialization immediately, before keeping
        // any derived assertion result. Raw bodies never enter test evidence.
        self.raw(&raw)?;
        let decoded: Value = checked(serde_json::from_slice(&raw), "RESPONSE_JSON")?;
        shape(&decoded, &["ok", "code", "data"])?;
        need(
            if response.ok {
                response.code.is_none() && response.data.as_ref().is_some_and(Value::is_object)
            } else {
                response.code.is_some() && response.data.is_none()
            },
            "RESPONSE_ENVELOPE",
        )
    }
}
fn shape(value: &Value, fields: &[&str]) -> Check {
    let object = value.as_object().ok_or("OUTPUT_OBJECT")?;
    need(
        object.len() == fields.len() && fields.iter().all(|f| object.contains_key(*f)),
        "OUTPUT_FIELDS",
    )
}
// Closed aggregate schemas: the exact serialized response is scanned before
// these semantic checks; additional fields cannot become an unreviewed channel.
fn metric_counts(value: &Value, fields: &[&str]) -> Check {
    for field in fields {
        need(value[*field].as_u64().is_some(), "METRIC_AGGREGATE_COUNT")?;
    }
    Ok(())
}
const CANDIDATE_CACHE_COUNTS: &[&str] = &[
    "live_caches",
    "retained_count",
    "charged_bytes",
    "count_peak",
    "charged_bytes_peak",
    "count_limit_per_cache",
    "byte_limit_per_cache",
    "hits",
    "misses",
    "capacity_evictions",
    "obsolete_parent_removals",
    "clear_removals",
    "drop_removals",
    "overcharge_refusals",
    "charge_overflow_refusals",
];
fn nsr_candidate_cache_aggregates(cache: &Value, enabled: bool) -> Check {
    let mut fields = CANDIDATE_CACHE_COUNTS.to_vec();
    fields.push("scope");
    shape(cache, &fields)?;
    metric_counts(cache, CANDIDATE_CACHE_COUNTS)?;
    need(
        cache["scope"]
            == "process aggregate across live candidate caches; limits are per cache; atomic fields sampled independently; charged bytes are conservative accounting, not RSS"
            && cache["count_limit_per_cache"] == 4
            && cache["byte_limit_per_cache"] == 512 * 1024 * 1024,
        "CANDIDATE_CACHE_AGGREGATE_SCOPE",
    )?;
    // Aggregate atomics are sampled independently: peaks are historical and
    // limits apply per cache, so no current-process transactional bound is claimed.
    if !enabled {
        for field in CANDIDATE_CACHE_COUNTS {
            if !matches!(*field, "count_limit_per_cache" | "byte_limit_per_cache") {
                need(cache[*field] == 0, "CANDIDATE_CACHE_DISABLED_DEFAULT")?;
            }
        }
    }
    Ok(())
}
fn nsr_bench_event_metric_aggregates(events: &Value) -> Check {
    shape(
        events,
        &[
            "schema",
            "enabled",
            "complete",
            "events_written",
            "last_sequence",
            "event_failures",
            "write_failures",
            "lock_losses",
            "failure",
            "clock",
            "scope",
        ],
    )?;
    metric_counts(
        events,
        &[
            "events_written",
            "last_sequence",
            "event_failures",
            "write_failures",
            "lock_losses",
        ],
    )?;
    need(
        events["schema"] == "cec-bench-node-events-v1"
            && events["enabled"] == true
            && events["complete"] == true
            && events["failure"].is_null()
            && events["clock"] == "CLOCK_MONOTONIC"
            && events["scope"]
                == "private append-only observations; instrumentation overhead unquantified; receipt retention is COMPLETE availability, engine submission is not native finality"
            && events["events_written"]
                .as_u64()
                .is_some_and(|count| count > 0)
            && events["events_written"] == events["last_sequence"]
            && events["event_failures"] == 0
            && events["write_failures"] == 0
            && events["lock_losses"] == 0,
        "BENCH_EVENT_AGGREGATE_SCOPE",
    )
}

// Scan the actual opt-in bytes with this fixture's private wallet material,
// rather than extending the API-response oracle to an unexamined event file.
// No raw event, path, identifier or matched pattern is printed or retained here.
fn scan_private_bench_events(scan: &Scan, events: &Value) -> Check<(usize, usize, usize)> {
    nsr_bench_event_metric_aggregates(events)?;
    let path = std::env::var_os("CEC_BENCH_NODE_EVENTS").ok_or("BENCH_EVENT_PATH")?;
    let path = Path::new(&path);
    need(path.is_absolute(), "BENCH_EVENT_PATH")?;
    let fd = checked(
        rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ),
        "BENCH_EVENT_OPEN",
    )?;
    let file = fs::File::from(fd);
    let before = checked(file.metadata(), "BENCH_EVENT_METADATA")?;
    need(
        before.is_file()
            && before.mode() & 0o777 == 0o600
            && before.uid() == checked(fs::metadata("/proc/self"), "OWNER_UID")?.uid()
            && before.nlink() == 1
            && (1..=1024 * 1024).contains(&before.len()),
        "BENCH_EVENT_PRIVATE_BOUND",
    )?;
    let mut raw = PrivateBytes(Vec::new());
    checked(
        (&file).take(1024 * 1024 + 1).read_to_end(&mut raw.0),
        "BENCH_EVENT_READ",
    )?;
    let after = checked(file.metadata(), "BENCH_EVENT_METADATA")?;
    let named = checked(fs::symlink_metadata(path), "BENCH_EVENT_METADATA")?;
    need(
        raw.len() as u64 == before.len()
            && after.len() == before.len()
            && named.is_file()
            && named.dev() == before.dev()
            && named.ino() == before.ino()
            && named.mode() == before.mode()
            && named.len() == before.len()
            && raw.last() == Some(&b'\n'),
        "BENCH_EVENT_STABLE_COMPLETE_FILE",
    )?;
    need(!scan.matches(&raw), "BENCH_EVENT_CANARY")?;
    let fields = [
        "schema",
        "sequence",
        "process_id",
        "clock",
        "monotonic_ns",
        "tx_id_hex",
        "stage",
        "origin",
        "outcome",
        "code",
        "attempt",
        "peer_index",
        "verified_votes",
        "quorum",
        "tx_bytes",
        "receipt_bytes",
        "proof_bytes",
    ];
    let mut count = 0_usize;
    let mut cold_started = 0_usize;
    let mut cold_finished = 0_usize;
    for line in raw[..raw.len() - 1].split(|byte| *byte == b'\n') {
        need(
            !line.is_empty() && line.len() <= 8192 && count < 4096,
            "BENCH_EVENT_RECORD_BOUND",
        )?;
        let value: Value = checked(serde_json::from_slice(line), "BENCH_EVENT_JSON")?;
        shape(&value, &fields)?;
        count += 1;
        need(
            value["schema"] == "cec-bench-node-events-v1"
                && value["clock"] == "CLOCK_MONOTONIC"
                && value["sequence"].as_u64() == Some(count as u64)
                && value["process_id"].as_u64() == Some(u64::from(std::process::id()))
                && value["monotonic_ns"].as_u64().is_some()
                && value["proof_bytes"].is_null(),
            "BENCH_EVENT_RECORD_SCHEMA",
        )?;
        if value["stage"] == "COLD_VERIFICATION" {
            need(value["origin"] == "VALIDATION", "BENCH_EVENT_COLD_ORIGIN")?;
            match value["outcome"].as_str() {
                Some("STARTED") => cold_started += 1,
                Some("SUCCESS" | "ERROR") => cold_finished += 1,
                _ => return Err("BENCH_EVENT_COLD_OUTCOME"),
            }
        }
    }
    need(
        events["events_written"].as_u64() == Some(count as u64)
            && cold_started > 0
            && cold_started == cold_finished,
        "BENCH_EVENT_EXACT_COVERAGE",
    )?;
    Ok((raw.len(), count, cold_started + cold_finished))
}
fn nsr_metric_aggregates(metrics: &Value, enabled: bool) -> Check {
    let verification = &metrics["verification"];
    let verification_counts = &[
        "requests",
        "parses",
        "cold_reparses",
        "input_copies",
        "state_rechecks",
        "proof_checks",
        "authorization_checks",
        "proof_ns",
        "authorization_ns",
        "hits",
        "misses",
        "joins",
        "priority_fallbacks",
        "evictions",
        "queue_waits",
        "queue_wait_ns",
        "busy",
        "active",
        "queued",
        "consensus_waiting",
        "max_concurrency",
        "cache_items",
        "cache_bytes",
        "inflight_bytes",
        "retained_bytes",
        "fallback_bytes",
        "waiter_bytes",
        "retained_limit",
        "inflight",
        "waiters",
    ];
    let mut fields = verification_counts.to_vec();
    fields.extend(["verifier_duration_clock", "retention_scope"]);
    shape(verification, &fields)?;
    metric_counts(verification, verification_counts)?;
    need(
        verification["verifier_duration_clock"] == "monotonic_wall_ns"
            && verification["retention_scope"]
                == "conservative charges for positive/flight buffers, active uncached buffers and waiter-retained shared results; caller-owned inputs and pre-admission temporary parsing excluded; waiter result reservations may overlap shared backing",
        "VERIFICATION_AGGREGATE_SCOPE",
    )?;
    let certificates = &metrics["certificates"];
    let certificate_counts = &[
        "strict_signature_calls",
        "strict_signature_ns",
        "positive_hits",
        "misses",
        "evictions",
        "items",
        "bytes",
        "item_limit",
        "byte_limit",
    ];
    let mut fields = certificate_counts.to_vec();
    fields.push("duration_scope");
    shape(certificates, &fields)?;
    metric_counts(certificates, certificate_counts)?;
    need(
        certificates["duration_scope"]
            == "upstream strict verifier monotonic wall nanoseconds, including failed calls"
            && certificates["item_limit"] == 256
            && certificates["byte_limit"] == 2 * 1024 * 1024
            && certificates["items"].as_u64() <= certificates["item_limit"].as_u64()
            && certificates["bytes"].as_u64() <= certificates["byte_limit"].as_u64(),
        "CERTIFICATE_AGGREGATE_SCOPE",
    )?;
    let abci = &metrics["abci"];
    shape(
        abci,
        &[
            "schema",
            "enabled",
            "scope",
            "calls",
            "candidate_hits",
            "candidate_misses",
            "state_rechecks",
            "prepare_proposal_native_limit",
            "candidate_cache",
        ],
    )?;
    metric_counts(
        abci,
        &["candidate_hits", "candidate_misses", "state_rechecks"],
    )?;
    need(
        abci["schema"] == "cec-p1-abci-metrics-v1"
            && abci["enabled"] == enabled
            && abci["scope"]
                == "process CEC callback service spans; excludes native queue and mempool lock; snapshot overlaps caller spans",
        "ABCI_AGGREGATE_SCOPE",
    )?;
    let callback_names = &[
        "check_tx_new",
        "check_tx_recheck",
        "prepare_proposal",
        "process_proposal",
        "finalize_block",
        "commit",
        "snapshot",
        "query",
    ];
    shape(&abci["calls"], callback_names)?;
    for name in callback_names {
        let call = &abci["calls"][*name];
        shape(call, &["count", "total_ns", "max_ns"])?;
        metric_counts(call, &["count", "total_ns", "max_ns"])?;
        if !enabled {
            need(
                call["count"] == 0 && call["total_ns"] == 0 && call["max_ns"] == 0,
                "ABCI_DISABLED_DEFAULT",
            )?;
        }
    }
    nsr_candidate_cache_aggregates(&abci["candidate_cache"], enabled)?;
    let native_limit = &abci["prepare_proposal_native_limit"];
    shape(native_limit, &["observations", "min_bytes", "max_bytes"])?;
    let observations = native_limit["observations"]
        .as_u64()
        .ok_or("METRIC_AGGREGATE_COUNT")?;
    if observations == 0 {
        need(
            native_limit["min_bytes"].is_null() && native_limit["max_bytes"].is_null(),
            "ABCI_NATIVE_LIMIT_UNOBSERVED",
        )?;
    } else {
        metric_counts(native_limit, &["min_bytes", "max_bytes"])?;
        need(
            native_limit["min_bytes"].as_u64() <= native_limit["max_bytes"].as_u64(),
            "ABCI_NATIVE_LIMIT_OBSERVATION",
        )?;
    }
    if !enabled {
        need(
            abci["candidate_hits"] == 0
                && abci["candidate_misses"] == 0
                && abci["state_rechecks"] == 0
                && observations == 0,
            "ABCI_DISABLED_DEFAULT",
        )?;
    }
    let writer = &metrics["writer"];
    shape(
        writer,
        &[
            "schema",
            "enabled",
            "counters",
            "timings",
            "scope",
            "record_generation_scope",
            "snapshot_consistency",
            "durability_measurement",
        ],
    )?;
    need(
        writer["schema"] == "cec-p1-writer-metrics-v1"
            && writer["enabled"] == enabled
            && writer["scope"] == "first-party writer calls and synchronous persistence brackets"
            && writer["record_generation_scope"]
                == "State::apply current-state checks, transition planning, event encoding and logical record generation"
            && writer["snapshot_consistency"]
                == "individual atomic observations, not one transactional census"
            && writer["durability_measurement"]
                == "method elapsed time; not isolated physical fsync or power-loss proof",
        "WRITER_AGGREGATE_SCOPE",
    )?;
    let counter_names = &[
        "snapshot_calls",
        "persist_state_clone_calls",
        "ledger_keys_visited",
        "ledger_records_emitted",
        "durable_records_emitted",
        "stage_calls",
        "commit_calls",
    ];
    shape(&writer["counters"], counter_names)?;
    metric_counts(&writer["counters"], counter_names)?;
    let timing_names = &[
        "writer_lock_wait",
        "writer_lock_hold",
        "record_generation",
        "guard_prepare",
        "database_write",
        "guard_commit",
    ];
    shape(&writer["timings"], timing_names)?;
    for name in timing_names {
        let timing = &writer["timings"][*name];
        shape(timing, &["calls", "total_ns"])?;
        metric_counts(timing, &["calls", "total_ns"])?;
        if !enabled {
            need(
                timing["calls"] == 0 && timing["total_ns"] == 0,
                "WRITER_DISABLED_DEFAULT",
            )?;
        }
    }
    if !enabled {
        for name in counter_names {
            need(writer["counters"][*name] == 0, "WRITER_DISABLED_DEFAULT")?;
        }
    }
    Ok(())
}
const HEALTH_FIELDS: &[&str] = &[
    "ready",
    "height",
    "state_hash_hex",
    "config_hash_hex",
    "profile_id_hex",
    "signing_halted",
    "reserve_count",
    "recovery_count",
    "recovery_budget",
    "reserve_budget",
    "durable_sequence",
    "backlog",
    "payment_backlog",
    "verification_active",
    "verification_queued",
    "version",
    "version_hashes",
    "disk",
    "minimum_free_disk_bytes",
];
fn payment_backlog(value: &Value) -> Check {
    if value["schema"] == "cec-local-payment-backlog-v2" {
        shape(
            value,
            &[
                "schema",
                "scope",
                "state",
                "observation",
                "pending_total",
                "final_total",
                "retained_total",
                "scanned_keys",
                "unavailable_reason",
            ],
        )?;
        need(
            value["scope"] == "local_retained_cec_payments"
                && value["observation"] == "durable_aggregate"
                && value["scanned_keys"] == 0,
            "PAYMENT_BACKLOG_IDENTITY",
        )?;
        return match value["state"].as_str() {
            Some("complete") => {
                let pending = value["pending_total"]
                    .as_u64()
                    .ok_or("PAYMENT_BACKLOG_COUNT")?;
                let finalized = value["final_total"]
                    .as_u64()
                    .ok_or("PAYMENT_BACKLOG_COUNT")?;
                let retained = value["retained_total"]
                    .as_u64()
                    .ok_or("PAYMENT_BACKLOG_COUNT")?;
                need(
                    pending
                        .checked_add(finalized)
                        .is_some_and(|count| count <= retained)
                        && value["unavailable_reason"].is_null(),
                    "PAYMENT_BACKLOG_COMPLETE",
                )
            }
            Some("unavailable") => need(
                value["pending_total"].is_null()
                    && value["final_total"].is_null()
                    && value["retained_total"].is_null()
                    && matches!(
                        value["unavailable_reason"].as_str(),
                        Some("SIGNING_HALTED" | "STORAGE_FAILURE" | "STORE_INTEGRITY_FAILURE")
                    ),
                "PAYMENT_BACKLOG_UNAVAILABLE",
            ),
            Some("not_applicable") => need(
                value["pending_total"].is_null()
                    && value["final_total"].is_null()
                    && value["retained_total"].is_null()
                    && value["unavailable_reason"] == "BFT_CONTROL_NO_CEC_FAST_PATH",
                "PAYMENT_BACKLOG_BFT_SCOPE",
            ),
            _ => Err("PAYMENT_BACKLOG_STATE"),
        };
    }
    shape(
        value,
        &[
            "schema",
            "scope",
            "state",
            "pending_total",
            "final_total",
            "pending_observed",
            "final_observed",
            "examined",
            "limit",
            "unavailable_reason",
        ],
    )?;
    need(
        value["schema"] == "cec-local-payment-backlog-v1"
            && value["scope"] == "local_retained_cec_payments"
            && value["limit"] == 64,
        "PAYMENT_BACKLOG_IDENTITY",
    )?;
    let count = |name: &str| value[name].as_u64();
    match value["state"].as_str() {
        Some("complete") => {
            let pending = count("pending_total").ok_or("PAYMENT_BACKLOG_COUNT")?;
            let final_count = count("final_total").ok_or("PAYMENT_BACKLOG_COUNT")?;
            let examined = count("examined").ok_or("PAYMENT_BACKLOG_COUNT")?;
            need(
                count("pending_observed") == Some(pending)
                    && count("final_observed") == Some(final_count)
                    && pending
                        .checked_add(final_count)
                        .is_some_and(|total| total <= examined)
                    && examined <= 64
                    && value["unavailable_reason"].is_null(),
                "PAYMENT_BACKLOG_COMPLETE",
            )
        }
        Some("truncated") => {
            let pending = count("pending_observed").ok_or("PAYMENT_BACKLOG_COUNT")?;
            let final_count = count("final_observed").ok_or("PAYMENT_BACKLOG_COUNT")?;
            need(
                value["pending_total"].is_null()
                    && value["final_total"].is_null()
                    && count("examined") == Some(64)
                    && pending
                        .checked_add(final_count)
                        .is_some_and(|total| total <= 64)
                    && value["unavailable_reason"].is_null(),
                "PAYMENT_BACKLOG_TRUNCATED",
            )
        }
        Some("unavailable") => need(
            value["pending_total"].is_null()
                && value["final_total"].is_null()
                && value["pending_observed"].is_null()
                && value["final_observed"].is_null()
                && value["examined"].is_null()
                && matches!(
                    value["unavailable_reason"].as_str(),
                    Some("SIGNING_HALTED" | "STORAGE_FAILURE" | "STORE_INTEGRITY_FAILURE")
                ),
            "PAYMENT_BACKLOG_UNAVAILABLE",
        ),
        Some("not_applicable") => need(
            value["pending_total"].is_null()
                && value["final_total"].is_null()
                && value["pending_observed"].is_null()
                && value["final_observed"].is_null()
                && count("examined") == Some(0)
                && value["unavailable_reason"] == "BFT_CONTROL_NO_CEC_FAST_PATH",
            "PAYMENT_BACKLOG_BFT_SCOPE",
        ),
        _ => Err("PAYMENT_BACKLOG_STATE"),
    }
}
fn complete_payment_backlog(value: &Value, pending: u64, final_count: u64, examined: u64) -> Check {
    payment_backlog(value)?;
    if value["schema"] == "cec-local-payment-backlog-v2" {
        return need(
            value["state"] == "complete"
                && value["pending_total"] == pending
                && value["final_total"] == final_count
                && value["retained_total"] == examined
                && value["scanned_keys"] == 0,
            "PAYMENT_BACKLOG_LIFECYCLE",
        );
    }
    need(
        value["state"] == "complete"
            && value["pending_total"] == pending
            && value["final_total"] == final_count
            && value["pending_observed"] == pending
            && value["final_observed"] == final_count
            && value["examined"] == examined,
        "PAYMENT_BACKLOG_LIFECYCLE",
    )
}
async fn success(
    node: &Arc<Node>,
    scan: &mut Scan,
    request: Request,
    auth: Option<String>,
    fields: &[&str],
) -> Check<Value> {
    let response = crate::assert_json_response(node.clone().api(request, auth).await);
    scan.response(&response)?;
    need(response.ok, "EXPECTED_SUCCESS")?;
    let value = response.data.ok_or("EXPECTED_DATA")?;
    shape(&value, fields)?;
    Ok(value)
}
async fn get_health(node: &Arc<Node>, scan: &mut Scan) -> Check<Value> {
    let value = success(node, scan, Request::GetHealth, None, HEALTH_FIELDS).await?;
    metric_counts(
        &value,
        &[
            "reserve_count",
            "reserve_budget",
            "recovery_count",
            "recovery_budget",
        ],
    )?;
    // The genuine legacy fixture has no recovery allocation. Normal reserve
    // capacity remains distinct from the aggregate durable-intent budget.
    need(
        value["recovery_count"] == 0 && value["recovery_budget"] == 0,
        "LEGACY_RECOVERY_CAPACITY",
    )?;
    let reserve_count = value["reserve_count"].as_u64().ok_or("HEALTH_COUNT")?;
    let recovery_count = value["recovery_count"].as_u64().ok_or("HEALTH_COUNT")?;
    let reserve_budget = value["reserve_budget"].as_u64().ok_or("HEALTH_COUNT")?;
    need(
        reserve_count
            .checked_add(recovery_count)
            .is_some_and(|used| used <= reserve_budget),
        "COMBINED_RESERVATION_CAPACITY",
    )?;
    Ok(value)
}
async fn error_response(node: &Arc<Node>, scan: &mut Scan, request: Request, code: Code) -> Check {
    match node.clone().api(request, None).await {
        cec_api::http::ServerResponse::Json(response) => {
            scan.response(&response)?;
            need(
                !response.ok && response.code == Some(code) && response.data.is_none(),
                "EXPECTED_ERROR",
            )
        }
        cec_api::http::ServerResponse::Checkpoints { operation, result } => need(
            scan.checkpoint_response(operation, result)? == Err(code),
            "EXPECTED_CHECKPOINT_ERROR",
        ),
    }
}
fn write_private(path: &Path, bytes: &[u8]) -> Check {
    let mut file = checked(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path),
        "PRIVATE_CREATE",
    )?;
    checked(file.write_all(bytes), "PRIVATE_WRITE")?;
    checked(file.sync_all(), "PRIVATE_SYNC")
}
fn scratch() -> Check<PathBuf> {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/private-output-node-tests");
    checked(
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent),
        "PRIVATE_PARENT",
    )?;
    let parent = checked(parent.canonicalize(), "PRIVATE_PARENT")?;
    let meta = checked(fs::metadata(&parent), "PRIVATE_PARENT")?;
    need(
        meta.mode() & 0o077 == 0
            && meta.uid() == checked(fs::metadata("/proc/self"), "OWNER_UID")?.uid(),
        "PRIVATE_PARENT_MODE",
    )?;
    let mut nonce = [0; 16];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let root = parent.join(hex::encode(nonce));
    checked(
        fs::DirBuilder::new().mode(0o700).create(&root),
        "PRIVATE_ROOT",
    )?;
    Ok(root)
}
fn genesis(root: &Path, ledger: &Ledger, comet: Id) -> Check<ApplicationGenesis> {
    let profile = ProfileArtifacts::embedded();
    let wrapper = EngineAppState {
        network_descriptor: ledger.descriptor().bytes().to_vec(),
        crypto_profile_descriptor: profile.profile.ok_or("PROFILE_MISSING")?.to_vec(),
        genesis_metadata: ledger.genesis_artifacts().metadata.clone(),
        genesis_bundles: ledger.genesis_artifacts().bundles.clone(),
        config_hash: ledger.context().config,
    };
    let state: Value = checked(
        serde_json::from_slice(&checked(wrapper.encode(), "APP_STATE")?),
        "APP_STATE",
    )?;
    let value = json!({"genesis_time":"2026-09-16T00:00:00Z", "chain_id":ledger.chain_id(),"initial_height":"1","app_hash":"","app_state":state,
        "validators":[{"address":hex::encode_upper(&Sha256::digest(comet)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&comet)},"power":"1","name":"component"}],
        "consensus_params":{"block":{"max_bytes":"262144","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}}});
    let bytes = checked(serde_json::to_vec(&value), "ENGINE_GENESIS")?;
    let file = root.join("engine-genesis.json");
    write_private(&file, &bytes)?;
    checked(
        ApplicationGenesis::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/bin/cec-engine-observer"),
            &file,
            Sha256::digest(&bytes).into(),
            ledger.context().config,
            profile,
        ),
        "NATIVE_GENESIS_CONTRACT",
    )
}
fn vote(outcome: VoteOutcome) -> Check<cec_core::certificate::Vote> {
    match outcome {
        VoteOutcome::Vote(pending) => Ok(pending.vote),
        _ => Err("DURABLE_VOTE"),
    }
}

async fn run_case(compact_relay_only: bool) -> Check {
    let started = Instant::now();
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "CRYPTO_PROFILE")?;
    let identity = checked(
        ProvisionedIdentity::provision(&root.join("identity")),
        "FRESH_SIGNER",
    )?;
    let transport = identity::Keypair::generate_ed25519();
    let own_peer = transport.public().to_peer_id();
    let comet = checked(
        identity::Keypair::generate_ed25519()
            .public()
            .try_into_ed25519(),
        "COMET_PUBLIC_KEY",
    )?
    .to_bytes();
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let raw = checked(
        cj::encode(
            &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":[{"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":hex::encode(comet),"transport_peer_id":own_peer.to_string()}],"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":65536,"max_checkpoint_transactions":16}}),
        ),
        "DESCRIPTOR",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "DESCRIPTOR")?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sf = FullViewingKey::from(&sender);
    let rf = FullViewingKey::from(&recipient);
    let mut scan = Scan::new();
    scan.key(&sender)?;
    scan.key(&recipient)?;
    let mut random = PrivateBytes(vec![0; 64]);
    checked(getrandom::fill(&mut random.0), "OS_RNG")?;
    let amount = 1_000_000_000_u64
        + (u64::from_le_bytes(random[..8].try_into().map_err(|_| "AMOUNT")?) & ((1 << 40) - 1));
    let change = 1_000_000_u64
        + (u64::from_le_bytes(random[8..16].try_into().map_err(|_| "AMOUNT")?) & ((1 << 32) - 1));
    let funding = amount
        .checked_add(change)
        .and_then(|v| v.checked_add(1))
        .ok_or("AMOUNT")?;
    let canary = PrivateBytes(hex::encode(&random[16..64]).into_bytes());
    let mut memo = PrivateBytes(vec![b' '; 512]);
    memo.0[..96].copy_from_slice(&canary);
    scan.add(&memo)?;
    scan.add(&canary)?;
    need(scan.matches(&canary), "MATCHER_RAW_POSITIVE")?;
    for prefix in 0..3 {
        let mut enclosure = PrivateBytes(vec![0x81; prefix]);
        enclosure.0.extend_from_slice(&memo);
        enclosure.0.extend([0x82; 5]);
        let encoded = PrivateBytes(cec_api::encode(&enclosure).into_bytes());
        need(scan.matches(&encoded), "MATCHER_BASE64_POSITIVE")?;
    }
    let artifacts = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                sf.address_at(0_u32, Scope::External),
                funding,
            )],
        ),
        "GENESIS_PROOF",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "GENESIS_VERIFY",
    )?;
    let application_genesis = Arc::new(genesis(&root, &ledger, comet)?);
    let mut notes = ledger.genesis_entries()[0].trial_decrypt(&sf.to_ivk(Scope::External));
    need(notes.len() == 1, "GENESIS_DECRYPT_COUNT")?;
    let note = notes.pop().ok_or("GENESIS_DECRYPT")?;
    scan.add(note.note.rseed().as_bytes())?;
    let path = checked(
        ledger.tree().witness(note.action_index as u64),
        "ACTUAL_INPUT_PATH",
    )?;
    need(
        path.root(note.note.commitment().into()) == ledger.tree().root(),
        "ACTUAL_INPUT_ROOT",
    )?;
    scan.witness(&path)?;
    let payment = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: sender,
                note: note.note,
                path,
            }],
            &[
                PaymentOutput {
                    address: rf.address_at(0_u32, Scope::External),
                    value: amount,
                    memo: memo.deref().try_into().map_err(|_| "MEMO_LENGTH")?,
                },
                PaymentOutput::new(sf.address_at(1_u32, Scope::External), change),
            ],
            ledger.tree().root(),
        ),
        "PAYMENT_PROOF",
    )?;
    let verified = checked(
        crypto.verify_payment(&payment, &ledger.payment_context(), ledger.accepted_roots()),
        "PAYMENT_VERIFY",
    )?;
    let tx = *verified.tx_id();
    let received = verified.trial_decrypt(&rf.to_ivk(Scope::External));
    need(
        received.len() == 1
            && received[0].memo.as_slice() == memo.deref()
            && received[0].note.value().inner() == amount,
        "NONZERO_MEMO_DECRYPT",
    )?;
    scan.add(received[0].note.rseed().as_bytes())?;
    for scope in [Scope::External, Scope::Internal] {
        for change_note in verified.trial_decrypt(&sf.to_ivk(scope)) {
            scan.add(change_note.note.rseed().as_bytes())?;
        }
    }
    let writer = Arc::new(checked(
        DurableWriter::create(
            WriterConfig {
                database: root.join("database"),
                identity: root.join("identity"),
            },
            identity,
            ledger.clone(),
            ProfileArtifacts::embedded(),
        ),
        "DURABLE_WRITER",
    )?);
    let loopback: Multiaddr = checked("/ip4/127.0.0.1/tcp/0".parse(), "LOOPBACK")?;
    let network = checked(
        fixed::start(
            transport,
            fixed::NetworkConfig {
                context: ledger.context(),
                peers: BTreeMap::from([(own_peer, loopback.clone())]),
                max_frame: 65536,
                max_inflight: 2,
                max_per_peer: 1,
                request_timeout: Duration::from_secs(1),
            },
        )
        .await,
        "TRANSIENT_TRANSPORT",
    )?;
    let listen = network.listen_address.clone();
    let handle = network.handle.clone();
    network.shutdown().await;
    need(
        matches!(
            handle.set_route(own_peer, loopback),
            Err(fixed::NetworkError::Busy)
        ),
        "TRANSPORT_STOPPED",
    )?;
    let address = match listen.iter().collect::<Vec<_>>().as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if ip.is_loopback() && *port != 0 => {
            SocketAddr::from((*ip, *port))
        }
        _ => return Err("LOOPBACK_LISTENER"),
    };
    drop(checked(TcpListener::bind(address), "LISTENER_RELEASED")?);
    let (queue, mut submitted) = mpsc::channel(2);
    let authorization = PrivateBytes(hex::encode(&random[..32]).into_bytes());
    scan.add(&authorization)?;
    let token = checked(std::str::from_utf8(&authorization), "AUTH_ENCODING")?;
    let node = Arc::new(Node {
        writer: writer.clone(),
        genesis: application_genesis,
        descriptor: descriptor.clone(),
        context: ledger.context(),
        own_peer,
        network: handle,
        engine: engine::Engine {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_response: 1024 * 1024,
            expected_chain_id: ledger.chain_id(),
            expected_node_id: String::new(),
        },
        ready: AtomicBool::new(true),
        workers: Arc::new(Semaphore::new(1)),
        recovery_collectors: Arc::new(Semaphore::new(1)),
        readers: Arc::new(Semaphore::new(1)),
        queue,
        collecting: Mutex::new(BTreeSet::new()),
        failures: Mutex::new(BTreeMap::new()),
        metrics: metrics::Metrics::default(),
        metrics_authorization: format!("Bearer {token}"),
        // Public fixture identifier only; no native run or live HTTP is claimed.
        run_id: "00000000000000000000000000000001".to_owned(),
        provenance: checked(health::provenance(), "PROVENANCE")?,
        database: root.join("database"),
        minimum_free_disk_bytes: 0,
        anchor_sync: checked(crate::anchor_sync::Shared::new(), "ANCHOR_SYNC_STATE")?,
    });
    checked(work::register(&node.workers, 1), "VERIFY_POOL_REGISTER")?;
    // Admission diagnostics are observed at actual API boundaries, with no
    // additional native proofs and no retained state changes on rejection.
    node.ready.store(false, Ordering::Release);
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        Code::NotReady,
    )
    .await?;
    node.ready.store(true, Ordering::Release);
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: "?".into(),
        },
        Code::Malformed,
    )
    .await?;
    let held = checked(node.readers.clone().try_acquire_owned(), "DIAG_READ_HOLD")?;
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        Code::Busy,
    )
    .await?;
    drop(held);
    let held = checked(node.workers.clone().try_acquire_owned(), "DIAG_VERIFY_HOLD")?;
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        Code::Busy,
    )
    .await?;
    drop(held);
    let diagnostics = node.metrics.snapshot();
    let events = diagnostics["diagnostics"]["events"]
        .as_array()
        .ok_or("DIAG_EVENTS")?;
    need(events.len() == 4, "DIAG_COUNT")?;
    for (index, origin) in [
        "READINESS_FLAG",
        "DECODE",
        "STORAGE_READ_PERMIT",
        "VERIFICATION_PERMIT",
    ]
    .iter()
    .enumerate()
    {
        need(
            events[index]["origin"] == *origin
                && events[index]["stage"] == "ADMISSION"
                && events[index]["outcome"] == "ERROR",
            "DIAG_ORIGIN",
        )?;
        need(
            if index == 1 {
                events[index]["tx_id_hex"].is_null()
            } else {
                events[index]["tx_id_hex"] == hex::encode(tx)
            },
            "DIAG_ID",
        )?;
    }
    // Recovery is opt-in and the ordinary endpoint never accepts kind2.
    // These rejected public-header substitutions must not reach a signing
    // transition or queue admission on a legacy descriptor.
    let before_kind = checked(writer.status(), "KIND_BEFORE")?.durable_sequence;
    let mut substituted = payment.clone();
    substituted[114] = 2;
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&substituted),
        },
        Code::Malformed,
    )
    .await?;
    for bytes in [&payment, &substituted] {
        error_response(
            &node,
            &mut scan,
            Request::SubmitRecovery {
                payment_b64: cec_api::encode(bytes),
            },
            Code::FastPathDisabled,
        )
        .await?;
    }
    need(
        checked(writer.status(), "KIND_AFTER")?.durable_sequence == before_kind
            && matches!(submitted.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "KIND_REJECTION_NO_STATE",
    )?;
    let network = success(
        &node,
        &mut scan,
        Request::GetNetwork,
        None,
        &[
            "network_descriptor_b64",
            "crypto_profile_b64",
            "network_id_hex",
            "config_hash_hex",
            "profile_id_hex",
            "genesis_hash_hex",
            "engine_genesis_sha256_hex",
            "mode",
        ],
    )
    .await?;
    need(
        checked(
            cec_api::decode(
                network["network_descriptor_b64"]
                    .as_str()
                    .ok_or("NETWORK_DESCRIPTOR")?,
                65536,
            ),
            "NETWORK_DESCRIPTOR",
        )? == raw,
        "NETWORK_DESCRIPTOR_BYTES",
    )?;
    let fields = &[
        "tx_id_hex",
        "status",
        "receipt_b64",
        "checkpoint_height",
        "last_error",
    ];
    let initial = success(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
        None,
        fields,
    )
    .await?;
    need(
        initial["status"] == "UNKNOWN" && initial["receipt_b64"].is_null(),
        "INITIAL_STATUS",
    )?;
    let initial_health = get_health(&node, &mut scan).await?;
    complete_payment_backlog(&initial_health["payment_backlog"], 0, 0, 0)?;
    // Operational hint regression on the real API and native parser. Mutating
    // an anchor does not create a valid proof: it must remain rejected, cause
    // no writer/queue change, and retain only one coalesced advisory root.
    let before_unknown = checked(writer.status(), "UNKNOWN_ANCHOR_BEFORE")?.durable_sequence;
    let unknown_root = cec_crypto::Anchor::empty_tree().to_bytes();
    need(
        !ledger.accepted_roots().contains(&unknown_root),
        "UNKNOWN_FIXTURE_ROOT",
    )?;
    let mut unknown_payment = payment.clone();
    unknown_payment[cec_crypto::HEADER_BYTES + 9..cec_crypto::HEADER_BYTES + 41]
        .copy_from_slice(&unknown_root);
    for request in [
        Request::DryRun {
            payment_b64: cec_api::encode(&unknown_payment),
        },
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&unknown_payment),
        },
    ] {
        error_response(&node, &mut scan, request, Code::UnknownAnchor).await?;
    }
    need(
        node.anchor_sync.queued_roots() == vec![unknown_root],
        "UNKNOWN_HINT_COALESCED",
    )?;
    need(
        checked(writer.status(), "UNKNOWN_ANCHOR_AFTER")?.durable_sequence == before_unknown
            && matches!(submitted.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "UNKNOWN_NO_ADMISSION_OR_SIGNING",
    )?;
    let dry = success(
        &node,
        &mut scan,
        Request::DryRun {
            payment_b64: cec_api::encode(&payment),
        },
        None,
        &["tx_id_hex", "status"],
    )
    .await?;
    need(dry["status"] == "VALID_NOT_RESERVED", "DRY_STATUS")?;
    let queued = success(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        None,
        &["tx_id_hex", "status"],
    )
    .await?;
    need(
        queued["status"] == "PENDING_UNKNOWN"
            && checked(submitted.try_recv(), "QUEUED_BYTES")? == payment,
        "QUEUED_EXACT_BYTES",
    )?;
    if compact_relay_only {
        return crate::receipt_relay::tests::genuine_handler(node.clone(), &payment).await;
    }
    let reserve = vote(checked(writer.reserve(&payment), "DURABLE_RESERVE")?)?;
    let pending_health = get_health(&node, &mut scan).await?;
    complete_payment_backlog(&pending_health["payment_backlog"], 1, 0, 1)?;
    // The real one-member collector exercises reserve and publish diagnostics
    // with genuine checked votes. The fixture has no live transport or engine.
    checked(
        collector::collect(node.clone(), payment.clone()).await,
        "DIAG_COLLECTOR",
    )?;
    let collector_metrics = node.metrics.snapshot();
    let events = collector_metrics["diagnostics"]["events"]
        .as_array()
        .ok_or("DIAG_COLLECTOR_EVENTS")?;
    for stage in ["RESERVE", "PUBLISH"] {
        need(
            events.iter().any(|event| {
                event["tx_id_hex"] == hex::encode(tx)
                    && event["stage"] == stage
                    && event["origin"] == "COLLECTOR"
                    && event["outcome"] == "SUCCESS"
                    && event["verified_votes"] == 1
                    && event["quorum"] == 1
                    && event["attempt"] == 0
            }),
            "DIAG_QUORUM",
        )?;
    }
    need(
        collector_metrics["collector_completed"] == 1
            && events.iter().any(|event| {
                event["stage"] == "RECEIPT_RETENTION" && event["outcome"] == "SUCCESS"
            })
            && events
                .iter()
                .any(|event| event["stage"] == "ENGINE_SUBMIT" && event["outcome"] == "ERROR"),
        "DIAG_COLLECTOR_LIMITS",
    )?;
    let context = ledger.context();
    let roster = descriptor.roster();
    let rc = checked(
        Certificate::collect(&context, roster, Phase::Reserve, tx, &[reserve]),
        "RC_VERIFY",
    )?;
    let rc_bytes = checked(rc.encode(), "RC_ENCODE")?;
    let publish = vote(checked(
        writer.publish(&payment, &rc_bytes),
        "DURABLE_PUBLISH",
    )?)?;
    let publish_bytes = publish.encode();
    let pc = checked(
        Certificate::collect(&context, roster, Phase::Publish, tx, &[publish]),
        "PC_VERIFY",
    )?;
    let receipt = checked(Receipt::encode(&payment, &rc, &pc), "RECEIPT_ENCODE")?;
    checked(
        Receipt::decode(&receipt, &context, roster, 10000),
        "RECEIPT_VERIFY",
    )?;
    checked(writer.learn_receipt(&receipt), "DURABLE_RECEIPT")?;
    let final_status = success(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
        None,
        fields,
    )
    .await?;
    need(
        final_status["status"] == "FINAL_NOT_YET_SPENDABLE"
            && checked(
                cec_api::decode(
                    final_status["receipt_b64"]
                        .as_str()
                        .ok_or("FINAL_RECEIPT")?,
                    65536,
                ),
                "FINAL_RECEIPT",
            )? == receipt,
        "FINAL_STATUS",
    )?;
    for (kind, expected) in [
        (cec_api::ArtifactKind::Payment, payment.as_slice()),
        (
            cec_api::ArtifactKind::ReservationCertificate,
            rc_bytes.as_slice(),
        ),
        (cec_api::ArtifactKind::PublishVote, publish_bytes.as_slice()),
        (cec_api::ArtifactKind::Receipt, receipt.as_slice()),
    ] {
        let value = success(
            &node,
            &mut scan,
            Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind,
            },
            None,
            &["tx_id_hex", "kind", "artifact_b64"],
        )
        .await?;
        need(
            value["tx_id_hex"] == hex::encode(tx)
                && checked(
                    cec_api::decode(value["artifact_b64"].as_str().ok_or("ARTIFACT")?, 65536),
                    "ARTIFACT",
                )? == expected,
            "ARTIFACT_EXACT_BYTES",
        )?;
    }
    let health = get_health(&node, &mut scan).await?;
    need(
        health["height"] == 0 && health["ready"] == true,
        "HEALTH_STATE",
    )?;
    complete_payment_backlog(&health["payment_backlog"], 0, 1, 1)?;
    let before_metrics_head = checked(writer.committed_head(), "METRICS_HEAD_BEFORE")?;
    let before_metrics_sequence =
        checked(writer.status(), "METRICS_STATUS_BEFORE")?.durable_sequence;
    let mut metric_fields = vec![
        "diagnostics",
        "submitted",
        "rejected",
        "collector_completed",
        "collector_unresolved",
        "reserve",
        "publish",
        "recover",
        "collector",
        "verify",
        "timing_scope",
        "transport",
        "network_admission",
        "verification_work_pool",
        "abci",
        "verification",
        "certificates",
        "writer",
        "storage",
    ];
    // The genuine fixture can be qualified with the production opt-in in a
    // separate process. Disabled runs retain their exact original public shape.
    let bench_events_enabled = node.metrics.bench_enabled();
    if bench_events_enabled {
        metric_fields.push("bench_events");
    }
    let metrics = success(
        &node,
        &mut scan,
        Request::GetMetrics,
        Some(format!("Bearer {token}")),
        &metric_fields,
    )
    .await?;
    nsr_metric_aggregates(
        &metrics,
        std::env::var_os("CEC_P1_METRICS").is_some_and(|value| value == "1"),
    )?;
    if bench_events_enabled {
        nsr_bench_event_metric_aggregates(&metrics["bench_events"])?;
    }
    for field in ["reserve", "publish", "recover", "collector", "verify"] {
        shape(&metrics[field], &["samples", "p50_us", "p95_us", "p99_us"])?;
    }
    shape(
        &metrics["transport"],
        &[
            "logical_frame_bytes_sent",
            "logical_frame_bytes_received",
            "rejected",
            "scope",
        ],
    )?;
    let admission = &metrics["network_admission"];
    shape(
        admission,
        &[
            "schema",
            "scope",
            "queued_bytes",
            "queued_bytes_peak",
            "queued_bytes_limit",
            "byte_budget_refused",
            "active_read_streams",
            "read_streams_peak",
            "read_streams_limit",
            "admitted_requests",
            "admitted_requests_peak",
            "admitted_requests_limit",
            "per_peer_requests_peak",
            "per_peer_requests_limit",
        ],
    )?;
    need(
        admission["schema"] == "cec-network-admission-v1"
            && admission["scope"]
                == "aggregate CEC frame allocations and codec read streams since transport start; counters sampled independently; excludes kernel/Noise/Yamux buffers and caller-owned bytes"
            && admission["queued_bytes_limit"] == 512 * 1024 * 1024
            && admission["read_streams_limit"] == 2
            && admission["admitted_requests_limit"] == 2
            && admission["per_peer_requests_limit"] == 1,
        "NETWORK_ADMISSION_CONFIG",
    )?;
    for field in [
        "queued_bytes",
        "queued_bytes_peak",
        "byte_budget_refused",
        "active_read_streams",
        "read_streams_peak",
        "admitted_requests",
        "admitted_requests_peak",
        "per_peer_requests_peak",
    ] {
        need(admission[field] == 0, "NETWORK_ADMISSION_STOPPED_IDLE")?;
    }
    let work_pool = &metrics["verification_work_pool"];
    shape(
        work_pool,
        &[
            "schema",
            "scope",
            "active",
            "active_peak",
            "available",
            "limit",
            "admission_refused",
        ],
    )?;
    need(
        work_pool["schema"] == "cec-node-verification-work-pool-v1"
            && work_pool["scope"]
                == "bounded blocking proof and durable work submitted by this node; active, active_peak, and available are sampled independently; excludes the writer verification gate"
            && work_pool["active"] == 0
            && work_pool["active_peak"] == 1
            && work_pool["available"] == 1
            && work_pool["limit"] == 1
            && work_pool["admission_refused"] == 1,
        "VERIFICATION_WORK_POOL_OBSERVATION",
    )?;
    let diagnostics = &metrics["diagnostics"];
    need(
        diagnostics["schema_version"] == "cec-node-diagnostics-v1"
            && diagnostics["available"] == true
            && diagnostics["context"] == metrics["storage"]["context"]
            && diagnostics["db_open_epoch_hex"] == metrics["storage"]["db_open_epoch_hex"],
        "DIAG_CONTEXT",
    )?;
    let storage = &metrics["storage"];
    shape(
        storage,
        &[
            "schema_version",
            "scope",
            "context",
            "db_open_epoch_hex",
            "sample_started_ns",
            "sample_finished_ns",
            "clock_scope",
            "statistics_available",
            "configured_statistics_level",
            "collection_scope",
            "counter_scope",
            "counter_units",
            "counters",
            "db_gauge_scope",
            "db_gauges",
            "column_family_gauge_units",
            "column_families",
        ],
    )?;
    shape(
        &storage["context"],
        &[
            "run_id",
            "mode",
            "network_id_hex",
            "config_hash_hex",
            "profile_id_hex",
            "transport_peer_id",
            "native_engine_node_id",
        ],
    )?;
    need(
        storage["schema_version"] == cec_store::STORAGE_METRICS_SCHEMA
            && storage["statistics_available"] == true
            && storage["context"]["run_id"] == node.run_id
            && storage["context"]["mode"] == "cec"
            && storage["context"]["network_id_hex"] == hex::encode(node.descriptor.network_id())
            && storage["context"]["config_hash_hex"] == hex::encode(node.context.config)
            && storage["context"]["profile_id_hex"] == hex::encode(node.context.profile)
            && storage["context"]["transport_peer_id"] == node.own_peer.to_string()
            && storage["context"]["native_engine_node_id"] == node.engine.expected_node_id,
        "METRICS_CONTEXT",
    )?;
    let decimal = |value: &Value| -> Check<u64> {
        let text = value.as_str().ok_or("METRIC_DECIMAL_STRING")?;
        let value: u64 = checked(text.parse(), "METRIC_U64")?;
        need(value.to_string() == text, "METRIC_CANONICAL_DECIMAL")?;
        Ok(value)
    };
    let metric_value = |value: &Value| -> Check {
        shape(value, &["value", "unavailable_reason"])?;
        decimal(&value["value"])?;
        need(value["unavailable_reason"].is_null(), "METRIC_AVAILABLE")
    };
    let epoch = storage["db_open_epoch_hex"]
        .as_str()
        .ok_or("METRICS_EPOCH")?;
    need(
        epoch.len() == 32
            && epoch
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && decimal(&storage["sample_started_ns"])? <= decimal(&storage["sample_finished_ns"])?,
        "METRICS_BRACKET",
    )?;
    let counters = storage["counters"].as_object().ok_or("METRICS_COUNTERS")?;
    need(counters.len() == 8, "METRICS_COUNTER_BOUND")?;
    for value in counters.values() {
        metric_value(value)?;
    }
    shape(
        &storage["db_gauges"],
        &["running_compactions", "running_flushes"],
    )?;
    for name in ["running_compactions", "running_flushes"] {
        metric_value(&storage["db_gauges"][name])?;
    }
    let families = storage["column_families"].as_array().ok_or("METRICS_CFS")?;
    need(families.len() == 17, "METRICS_CF_BOUND")?;
    for (family, name) in families
        .iter()
        .zip(std::iter::once("default").chain(cec_store::COLUMN_FAMILIES.iter().copied()))
    {
        shape(
            family,
            &[
                "name",
                "compaction_pending",
                "mem_table_flush_pending",
                "immutable_memtables",
                "estimated_pending_compaction_bytes",
                "background_errors",
            ],
        )?;
        need(family["name"] == name, "METRICS_CF_NAME")?;
        for field in [
            "compaction_pending",
            "mem_table_flush_pending",
            "immutable_memtables",
            "estimated_pending_compaction_bytes",
            "background_errors",
        ] {
            metric_value(&family[field])?;
        }
    }
    // Authentication must precede the bounded disk-read permit acquisition.
    let held_reader = checked(
        node.readers.clone().try_acquire_owned(),
        "METRICS_READER_HOLD",
    )?;
    for (authorization, code) in [
        (None, Code::LocalAuthRequired),
        (
            Some("Bearer deliberately-invalid".to_owned()),
            Code::LocalAuthRequired,
        ),
        (Some(format!("Bearer {token}")), Code::Busy),
    ] {
        let response =
            crate::assert_json_response(node.clone().api(Request::GetMetrics, authorization).await);
        scan.response(&response)?;
        need(
            !response.ok && response.code == Some(code) && response.data.is_none(),
            "METRICS_AUTH_OR_BOUND",
        )?;
    }
    drop(held_reader);
    let next_metrics = success(
        &node,
        &mut scan,
        Request::GetMetrics,
        Some(format!("Bearer {token}")),
        &metric_fields,
    )
    .await?;
    need(
        next_metrics["storage"]["db_open_epoch_hex"] == storage["db_open_epoch_hex"]
            && next_metrics["storage"]["context"] == storage["context"]
            && decimal(&next_metrics["storage"]["sample_started_ns"])?
                >= decimal(&storage["sample_finished_ns"])?
            && checked(writer.committed_head(), "METRICS_HEAD_AFTER")? == before_metrics_head
            && checked(writer.status(), "METRICS_STATUS_AFTER")?.durable_sequence
                == before_metrics_sequence,
        "METRICS_READ_ONLY_EPOCH",
    )?;
    let cec_api::http::ServerResponse::Checkpoints { operation, result } = node
        .clone()
        .api(
            Request::StreamCheckpoints {
                from_height: 1,
                limit: 1,
            },
            None,
        )
        .await
    else {
        return Err("CHECKPOINT_RESPONSE_FORMAT");
    };
    let stream = checked(scan.checkpoint_response(operation, result)?, "EMPTY_STREAM")?;
    need(
        stream.checkpoints.is_empty() && stream.tip_height == 0 && stream.next_height == 1,
        "EMPTY_STREAM",
    )?;
    error_response(
        &node,
        &mut scan,
        Request::GetCheckpoint { height: 1 },
        Code::NotFound,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetMetrics,
        Code::LocalAuthRequired,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: "invalid".into(),
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::DryRun {
            payment_b64: cec_api::encode(&memo),
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::StreamCheckpoints {
            from_height: 0,
            limit: 1,
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetArtifact {
            tx_id_hex: hex::encode([0; 32]),
            kind: cec_api::ArtifactKind::Receipt,
        },
        Code::NotFound,
    )
    .await?;
    let mut entry = Vec::new();
    checked(put_bytes(&mut entry, &receipt), "APPLICATION_ENTRY")?;
    let checkpoint = checked(
        writer.prepare_checkpoint(1, &[entry], [0x71; 32]),
        "APPLICATION_PREPARE",
    )?;
    checked(
        writer.commit_checkpoint(1, checkpoint.input_hash),
        "APPLICATION_COMMIT",
    )?;
    let included = success(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
        None,
        fields,
    )
    .await?;
    need(
        included["status"] == "CHECKPOINTED" && included["checkpoint_height"] == 1,
        "APPLICATION_INCLUDED",
    )?;
    let checkpointed_health = get_health(&node, &mut scan).await?;
    complete_payment_backlog(&checkpointed_health["payment_backlog"], 0, 0, 1)?;
    let retry = success(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        None,
        fields,
    )
    .await?;
    need(retry["status"] == "CHECKPOINTED", "EXACT_RETRY")?;
    error_response(
        &node,
        &mut scan,
        Request::DryRun {
            payment_b64: cec_api::encode(&payment),
        },
        Code::AlreadyCheckpointed,
    )
    .await?;
    // No block RPC server is created. The application-only checkpoint cannot
    // be marketed as a native signed block or a successful checkpoint response.
    need(
        node.network.counters().bytes_sent == 0 && node.network.counters().bytes_received == 0,
        "NO_PEER_TRAFFIC",
    )?;
    need(
        scan.responses == 37 && started.elapsed().as_secs() < 180,
        "CASE_BOUND",
    )?;
    need(
        bench_events_enabled == std::env::var_os("CEC_BENCH_NODE_EVENTS").is_some(),
        "BENCH_EVENT_OPT_IN",
    )?;
    let (bench_bytes, bench_records, cold_records) = if bench_events_enabled {
        let before = node.metrics.snapshot();
        let coverage = scan_private_bench_events(&scan, &before["bench_events"])?;
        need(
            node.metrics.snapshot()["bench_events"] == before["bench_events"],
            "BENCH_EVENT_SCAN_CHANGED_OBSERVATIONS",
        )?;
        coverage
    } else {
        need(
            node.metrics.snapshot().get("bench_events").is_none(),
            "BENCH_EVENT_DISABLED_SURFACE",
        )?;
        (0, 0, 0)
    };
    println!(
        "NODE_PRIVATE_OUTPUT_BENCH_SCAN enabled={} bytes={bench_bytes} records={bench_records} cold_records={cold_records} raw_hex_base64_json_patterns={}",
        u8::from(bench_events_enabled),
        u8::from(bench_events_enabled)
    );
    println!(
        "NODE_PRIVATE_OUTPUT_BENCH_METRICS enabled={}",
        u8::from(bench_events_enabled)
    );
    println!(
        "NODE_PRIVATE_OUTPUT_NATIVE_PASS proofs=2 response_bodies=37 admission_origin_cases=4 api_operations=10 recovery_disabled_rejections=2 ordinary_wrongkind_rejections=1 unknown_anchor_rejections=2 coalesced_hint=1 unknown_anchor_admission=0 durable_receipt=1 actual_input_path=1 ovk_scopes=4 payment_backlog_snapshots=4 payment_backlog_pending=1 payment_backlog_final=1 payment_backlog_checkpointed=1 storage_samples=2 metrics_auth_rejections=2 metrics_reader_busy=1 metrics_durable_mutations=0 application_checkpoint=1 live_http=0 native_signed_blocks=0"
    );
    Ok(())
}

#[test]
fn nsr_metrics_closed_aggregates_reject_unknown_fields_and_disabled_work() {
    let mut abci = cec_abci::callback_metrics::snapshot();
    abci["enabled"] = json!(false);
    for name in ["candidate_hits", "candidate_misses", "state_rechecks"] {
        abci[name] = json!(0);
    }
    for call in abci["calls"].as_object_mut().unwrap().values_mut() {
        *call = json!({"count":0,"total_ns":0,"max_ns":0});
    }
    abci["prepare_proposal_native_limit"] =
        json!({"observations":0,"min_bytes":null,"max_bytes":null});
    for field in CANDIDATE_CACHE_COUNTS {
        if !matches!(*field, "count_limit_per_cache" | "byte_limit_per_cache") {
            abci["candidate_cache"][*field] = json!(0);
        }
    }
    let zero_counters = [
        "snapshot_calls",
        "persist_state_clone_calls",
        "ledger_keys_visited",
        "ledger_records_emitted",
        "durable_records_emitted",
        "stage_calls",
        "commit_calls",
    ]
    .into_iter()
    .map(|name| (name.to_owned(), json!(0)))
    .collect::<serde_json::Map<_, _>>();
    let zero_timings = [
        "writer_lock_wait",
        "writer_lock_hold",
        "record_generation",
        "guard_prepare",
        "database_write",
        "guard_commit",
    ]
    .into_iter()
    .map(|name| (name.to_owned(), json!({"calls":0,"total_ns":0})))
    .collect::<serde_json::Map<_, _>>();
    let metrics = json!({
        "verification":cec_crypto::VerificationStats::default().as_json(),
        "certificates":{
            "strict_signature_calls":0,"strict_signature_ns":0,"positive_hits":0,"misses":0,
            "evictions":0,"items":0,"bytes":0,"item_limit":256,"byte_limit":2*1024*1024,
            "duration_scope":"upstream strict verifier monotonic wall nanoseconds, including failed calls",
        },
        "abci":abci,
        "writer":{
            "schema":"cec-p1-writer-metrics-v1","enabled":false,"counters":zero_counters,"timings":zero_timings,
            "scope":"first-party writer calls and synchronous persistence brackets",
            "record_generation_scope":"State::apply current-state checks, transition planning, event encoding and logical record generation",
            "snapshot_consistency":"individual atomic observations, not one transactional census",
            "durability_measurement":"method elapsed time; not isolated physical fsync or power-loss proof",
        },
    });
    nsr_metric_aggregates(&metrics, false).unwrap();
    for group in ["verification", "certificates", "abci", "writer"] {
        let mut invalid = metrics.clone();
        invalid[group]["payment_details"] = json!([]);
        assert_eq!(nsr_metric_aggregates(&invalid, false), Err("OUTPUT_FIELDS"));
    }
    for (pointer, value, error) in [
        (
            "/abci/candidate_cache/payment_details",
            json!({"secret":"private"}),
            "OUTPUT_FIELDS",
        ),
        (
            "/abci/candidate_cache/charged_bytes",
            json!({"private_path":"private"}),
            "METRIC_AGGREGATE_COUNT",
        ),
        (
            "/abci/candidate_cache/scope",
            json!("RSS or transaction identifiers"),
            "CANDIDATE_CACHE_AGGREGATE_SCOPE",
        ),
        (
            "/abci/candidate_cache/count_limit_per_cache",
            json!(5),
            "CANDIDATE_CACHE_AGGREGATE_SCOPE",
        ),
        (
            "/abci/candidate_cache/byte_limit_per_cache",
            json!(0),
            "CANDIDATE_CACHE_AGGREGATE_SCOPE",
        ),
        (
            "/abci/candidate_cache/retained_count",
            json!(1),
            "CANDIDATE_CACHE_DISABLED_DEFAULT",
        ),
        (
            "/verification/proof_checks",
            json!("1"),
            "METRIC_AGGREGATE_COUNT",
        ),
        (
            "/certificates/items",
            json!(257),
            "CERTIFICATE_AGGREGATE_SCOPE",
        ),
        (
            "/abci/calls/commit/payment_details",
            json!([]),
            "OUTPUT_FIELDS",
        ),
        (
            "/writer/timings/database_write/payment_details",
            json!([]),
            "OUTPUT_FIELDS",
        ),
        (
            "/writer/scope",
            json!("physical fsync proof"),
            "WRITER_AGGREGATE_SCOPE",
        ),
        ("/abci/candidate_hits", json!(1), "ABCI_DISABLED_DEFAULT"),
        (
            "/writer/counters/snapshot_calls",
            json!(1),
            "WRITER_DISABLED_DEFAULT",
        ),
        (
            "/writer/timings/database_write/total_ns",
            json!(1),
            "WRITER_DISABLED_DEFAULT",
        ),
        (
            "/abci/prepare_proposal_native_limit/min_bytes",
            json!(0),
            "ABCI_NATIVE_LIMIT_UNOBSERVED",
        ),
    ] {
        let mut invalid = metrics.clone();
        // Unknown fields are introduced deliberately into an existing closed object.
        if let Some((object, field)) = pointer.rsplit_once("/payment_details") {
            assert!(field.is_empty());
            invalid.pointer_mut(object).unwrap()["payment_details"] = value;
        } else {
            *invalid.pointer_mut(pointer).unwrap() = value;
        }
        assert_eq!(nsr_metric_aggregates(&invalid, false), Err(error));
    }
    let mut opted_in = metrics;
    opted_in["abci"]["enabled"] = json!(true);
    opted_in["writer"]["enabled"] = json!(true);
    opted_in["abci"]["candidate_hits"] = json!(1);
    opted_in["writer"]["counters"]["snapshot_calls"] = json!(1);
    opted_in["writer"]["timings"]["database_write"] = json!({"calls":1,"total_ns":1});
    opted_in["abci"]["prepare_proposal_native_limit"] =
        json!({"observations":1,"min_bytes":32*1024*1024,"max_bytes":32*1024*1024});
    opted_in["abci"]["candidate_cache"]["live_caches"] = json!(1);
    opted_in["abci"]["candidate_cache"]["retained_count"] = json!(1);
    opted_in["abci"]["candidate_cache"]["charged_bytes"] = json!(1024);
    nsr_metric_aggregates(&opted_in, true).unwrap();
    for field in ["tx_id_hex", "path", "private_records"] {
        let mut invalid = opted_in.clone();
        invalid["abci"]["candidate_cache"][field] = json!(["private"]);
        assert_eq!(nsr_metric_aggregates(&invalid, true), Err("OUTPUT_FIELDS"));
    }
}

#[test]
fn nsr_bench_event_metric_surface_is_closed_and_canary_scanned() {
    let events = json!({"schema":"cec-bench-node-events-v1", "enabled":true, "complete":true,
        "events_written":1,"last_sequence":1,"event_failures":0,"write_failures":0,"lock_losses":0,
        "failure":null,"clock":"CLOCK_MONOTONIC",
        "scope":"private append-only observations; instrumentation overhead unquantified; receipt retention is COMPLETE availability, engine submission is not native finality"});
    nsr_bench_event_metric_aggregates(&events).unwrap();
    let canary = [0x9du8; 32];
    let mut scan = Scan::new();
    scan.add(&canary).unwrap();
    scan.raw(&serde_json::to_vec(&events).unwrap()).unwrap();
    for field in ["tx_id_hex", "path", "private_records"] {
        let mut invalid = events.clone();
        invalid[field] = json!(hex::encode(canary));
        assert_eq!(
            nsr_bench_event_metric_aggregates(&invalid),
            Err("OUTPUT_FIELDS")
        );
        assert_eq!(
            scan.raw(&serde_json::to_vec(&invalid).unwrap()),
            Err("PUBLIC_OUTPUT_CANARY")
        );
    }
    let mut nested = events.clone();
    nested["events_written"] = json!({"private_records":hex::encode(canary)});
    assert_eq!(
        nsr_bench_event_metric_aggregates(&nested),
        Err("METRIC_AGGREGATE_COUNT")
    );
    let mut incomplete = events.clone();
    incomplete["complete"] = json!(false);
    assert_eq!(
        nsr_bench_event_metric_aggregates(&incomplete),
        Err("BENCH_EVENT_AGGREGATE_SCOPE")
    );
}

#[test]
fn nsr_payment_backlog_durable_aggregate_public_shape_and_null_contract() {
    let value = json!({
        "schema":"cec-local-payment-backlog-v2", "scope":"local_retained_cec_payments",
        "state":"complete", "observation":"durable_aggregate", "pending_total":300,
        "final_total":150, "retained_total":1450, "scanned_keys":0, "unavailable_reason":null,
    });
    payment_backlog(&value).unwrap();
    complete_payment_backlog(&value, 300, 150, 1450).unwrap();
    for (field, replacement) in [
        ("retained_total", json!(449)),
        ("pending_total", json!(null)),
        ("scanned_keys", json!(1)),
        ("state", json!("truncated")),
        ("pending_total", json!(u64::MAX)),
        ("observation", json!("global_finality")),
    ] {
        let mut invalid = value.clone();
        invalid[field] = replacement;
        assert!(payment_backlog(&invalid).is_err());
    }
    for reason in [
        "SIGNING_HALTED",
        "STORAGE_FAILURE",
        "STORE_INTEGRITY_FAILURE",
    ] {
        let mut unavailable = value.clone();
        unavailable["state"] = json!("unavailable");
        unavailable["unavailable_reason"] = json!(reason);
        for field in ["pending_total", "final_total", "retained_total"] {
            unavailable[field] = Value::Null;
        }
        payment_backlog(&unavailable).unwrap();
        unavailable["pending_total"] = json!(0);
        assert!(payment_backlog(&unavailable).is_err());
    }
}

#[test]
fn payment_backlog_public_shape_contract() {
    let backlog = |state: &str,
                   pending_total: Value,
                   final_total: Value,
                   pending_observed: Value,
                   final_observed: Value,
                   examined: Value,
                   unavailable_reason: Value| {
        json!({
            "schema":"cec-local-payment-backlog-v1",
            "scope":"local_retained_cec_payments",
            "state":state,
            "pending_total":pending_total,
            "final_total":final_total,
            "pending_observed":pending_observed,
            "final_observed":final_observed,
            "examined":examined,
            "limit":64,
            "unavailable_reason":unavailable_reason,
        })
    };
    for value in [
        backlog(
            "complete",
            json!(2),
            json!(1),
            json!(2),
            json!(1),
            json!(7),
            Value::Null,
        ),
        backlog(
            "complete",
            json!(0),
            json!(0),
            json!(0),
            json!(0),
            json!(64),
            Value::Null,
        ),
        backlog(
            "truncated",
            Value::Null,
            Value::Null,
            json!(0),
            json!(0),
            json!(64),
            Value::Null,
        ),
        backlog(
            "unavailable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("SIGNING_HALTED"),
        ),
        backlog(
            "unavailable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("STORAGE_FAILURE"),
        ),
        backlog(
            "unavailable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("STORE_INTEGRITY_FAILURE"),
        ),
        backlog(
            "not_applicable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!(0),
            json!("BFT_CONTROL_NO_CEC_FAST_PATH"),
        ),
    ] {
        payment_backlog(&value).expect("approved aggregate shape");
    }
    let mut extra = backlog(
        "complete",
        json!(0),
        json!(0),
        json!(0),
        json!(0),
        json!(0),
        Value::Null,
    );
    extra["payments"] = json!([]);
    assert_eq!(payment_backlog(&extra), Err("OUTPUT_FIELDS"));
    let unknown = backlog(
        "unknown",
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    );
    assert_eq!(payment_backlog(&unknown), Err("PAYMENT_BACKLOG_STATE"));
    let over_limit = backlog(
        "complete",
        json!(0),
        json!(0),
        json!(0),
        json!(0),
        json!(65),
        Value::Null,
    );
    assert_eq!(
        payment_backlog(&over_limit),
        Err("PAYMENT_BACKLOG_COMPLETE")
    );
}

#[test]
#[ignore = "explicit real native Node.api serialization fixture; release, Rayon2, one test thread, 180s bound"]
fn native_node_api_private_output_serialization() {
    native_serialization_case(false)
}

#[test]
#[ignore = "fresh genuine proof, durable writer and compact relay handlers; release, Rayon2, no engine"]
fn native_compact_receipt_ack_durable_lost_reply_full_retrieval() {
    native_serialization_case(true)
}

fn native_serialization_case(compact_relay_only: bool) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {
        eprintln!("NODE_PRIVATE_OUTPUT_PANIC_REDACTED")
    }));
    let result = std::panic::catch_unwind(|| {
        let runtime = checked(
            tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(2)
                .enable_all()
                .build(),
            "TEST_RUNTIME",
        )?;
        runtime.block_on(run_case(compact_relay_only))
    });
    std::panic::set_hook(previous);
    match result {
        Ok(Ok(())) => (),
        Ok(Err(code)) => panic!("NODE_PRIVATE_OUTPUT_{code}"),
        Err(_) => panic!("NODE_PRIVATE_OUTPUT_NATIVE_PANIC"),
    }
}

/// Fresh v2 component genesis, independently inspected with the existing pinned
/// helper. This creates no CometBFT service or signed-block acceptance claim.
fn v2_private_genesis(root: &Path, ledger: &Ledger) -> Check<ApplicationGenesis> {
    let profile = ProfileArtifacts::embedded();
    let wrapper = EngineAppState {
        network_descriptor: ledger.descriptor().bytes().to_vec(),
        crypto_profile_descriptor: profile.profile.ok_or("PROFILE_MISSING")?.to_vec(),
        genesis_metadata: ledger.genesis_artifacts().metadata.clone(),
        genesis_bundles: ledger.genesis_artifacts().bundles.clone(),
        config_hash: ledger.context().config,
    };
    let state: Value = checked(
        serde_json::from_slice(&checked(wrapper.encode(), "V2_APP_STATE")?),
        "V2_APP_STATE",
    )?;
    let validators = ledger
        .descriptor()
        .members()
        .iter()
        .enumerate()
        .map(|(i, member)| {
            let key = member.comet_public_key;
            json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),
            "pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},
            "power":"1","name":format!("component-{i}")})
        })
        .collect::<Vec<_>>();
    let value = json!({"genesis_time":"2026-10-05T00:00:00Z", "chain_id":ledger.chain_id(),
        "initial_height":"1","app_hash":"","app_state":state,"validators":validators,
        "consensus_params":{"block":{"max_bytes":"33554432","max_gas":"-1"},
        "evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},
        "validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},
        "abci":{"vote_extensions_enable_height":"0"}}});
    let raw = checked(serde_json::to_vec(&value), "V2_ENGINE_GENESIS")?;
    let file = root.join("v2-engine-genesis.json");
    write_private(&file, &raw)?;
    checked(
        ApplicationGenesis::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/bin/cec-engine-observer"),
            &file,
            Sha256::digest(&raw).into(),
            ledger.context().config,
            profile,
        ),
        "V2_NATIVE_GENESIS_CONTRACT",
    )
}

async fn run_v2_private_case() -> Check {
    use cec_core::recovery_v2::{Control, Disposition, Report, Seal};
    use cec_crypto::SpendingKey;

    let started = Instant::now();
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "V2_CRYPTO")?;
    let identities = (0..4)
        .map(|i| {
            checked(
                ProvisionedIdentity::provision(&root.join(format!("identity-{i}"))),
                "V2_FRESH_SIGNER",
            )
        })
        .collect::<Check<Vec<_>>>()?;
    let transports = (0..4)
        .map(|_| identity::Keypair::generate_ed25519())
        .collect::<Vec<_>>();
    let members = identities.iter().zip(&transports).map(|(id, transport)| {
        let comet = checked(identity::Keypair::generate_ed25519().public().try_into_ed25519(), "V2_COMET_KEY")?.to_bytes();
        Ok(json!({"cec_public_key_hex":hex::encode(id.public_key()),
            "comet_public_key_hex":hex::encode(comet),"transport_peer_id":transport.public().to_peer_id().to_string()}))
    }).collect::<Check<Vec<_>>>()?;
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "V2_OS_RNG")?;
    let raw = checked(
        cj::encode(&json!({
            "schema_version":"cec-network-descriptor-v2","protocol_version":0,"epoch":0,
            "recovery_contract":"cec-recovery-convergence-v2","network_nonce_hex":hex::encode(nonce),
            "mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
            "roster":members,"fixed_fee_atomic":"1","consensus_limits":{
                "max_transaction_bytes":10000,"max_frame_bytes":1048576,
                "max_checkpoint_bytes":16777216,"max_checkpoint_transactions":1024}
        })),
        "V2_DESCRIPTOR",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "V2_DESCRIPTOR")?;
    need(descriptor.roster().quorum() == 3, "V2_EXACT_QUORUM")?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sf = FullViewingKey::from(&sender);
    let rf = FullViewingKey::from(&recipient);
    let funding_address = sf.address_at(0_u32, Scope::External);
    let return_address = sf.address_at(1_u32, Scope::Internal);
    let recipient_address = rf.address_at(0_u32, Scope::External);
    let blinding_address = rf.address_at(1_u32, Scope::External);
    let mut scan = Scan::new();
    scan.key(&sender)?;
    scan.key(&recipient)?;
    for address in [
        &funding_address,
        &return_address,
        &recipient_address,
        &blinding_address,
    ] {
        scan.add(&address.to_raw_address_bytes())?;
        scan.add(
            checked(
                cec_wallet::address::encode_address(&descriptor.network_id(), address),
                "V2_PRIVATE_ADDRESS",
            )?
            .as_bytes(),
        )?;
    }
    let mut random = PrivateBytes(vec![0; 64]);
    checked(getrandom::fill(&mut random.0), "V2_OS_RNG")?;
    let funding = 9_000_000_000_u64
        + (u64::from_le_bytes(random[..8].try_into().map_err(|_| "V2_AMOUNT")?) & ((1 << 40) - 1));
    let amount = funding.checked_sub(1).ok_or("V2_AMOUNT")?;
    let blinding_value = 7_000_000_000_u64
        + (u64::from_le_bytes(random[8..16].try_into().map_err(|_| "V2_AMOUNT")?)
            & ((1 << 40) - 1));
    // Actual private amounts use random wide patterns; universal short values
    // such as the public fee and zero are intentionally not treated as secrets.
    for value in [funding, amount, blinding_value] {
        let decimal = PrivateBytes(value.to_string().into_bytes());
        need(decimal.len() >= 8, "V2_AMOUNT_PATTERN_WIDTH")?;
        scan.pattern(decimal.to_vec())?;
        scan.pattern(value.to_le_bytes().to_vec())?;
        scan.pattern(hex::encode(value.to_le_bytes()).into_bytes())?;
    }
    let canary = PrivateBytes(hex::encode(&random[16..64]).into_bytes());
    let mut memo = PrivateBytes(vec![b' '; 512]);
    memo.0[..96].copy_from_slice(&canary);
    scan.add(&memo)?;
    scan.add(&canary)?;
    need(scan.matches(&canary), "V2_MATCHER_RAW_POSITIVE")?;
    need(
        scan.matches(&funding.to_string().into_bytes()),
        "V2_MATCHER_AMOUNT_POSITIVE",
    )?;
    for prefix in 0..3 {
        let mut enclosing = PrivateBytes(vec![0x81; prefix]);
        enclosing.0.extend_from_slice(&memo);
        enclosing.0.extend([0x82; 5]);
        need(
            scan.matches(cec_api::encode(&enclosing).as_bytes()),
            "V2_MATCHER_BASE64_POSITIVE",
        )?;
    }
    let artifacts = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            // Genesis publishes aggregate issuance, an existing public protocol
            // fact. Two private output values prevent confusing that legitimate
            // aggregate with a forbidden plaintext individual note amount.
            &[
                PaymentOutput::new(funding_address, funding),
                PaymentOutput::new(blinding_address, blinding_value),
            ],
        ),
        "V2_GENESIS_PROOF",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "V2_GENESIS_VERIFY",
    )?;
    let application_genesis = Arc::new(v2_private_genesis(&root, &ledger)?);
    let notes = ledger.genesis_entries()[0].trial_decrypt(&sf.to_ivk(Scope::External));
    need(notes.len() == 1, "V2_GENESIS_NOTE")?;
    let note = &notes[0];
    scan.add(note.note.rseed().as_bytes())?;
    let blinding_notes = ledger.genesis_entries()[0].trial_decrypt(&rf.to_ivk(Scope::External));
    need(blinding_notes.len() == 1, "V2_BLINDING_NOTE")?;
    scan.add(blinding_notes[0].note.rseed().as_bytes())?;
    let path = checked(
        ledger.tree().witness(note.action_index as u64),
        "V2_ACTUAL_PATH",
    )?;
    need(
        path.root(note.note.commitment().into()) == ledger.tree().root(),
        "V2_ACTUAL_PATH_ROOT",
    )?;
    scan.witness(&path)?;
    let spend = || -> Check<SpendInput> {
        Ok(SpendInput {
            spending_key: SpendingKey::from_bytes(*sender.to_bytes()).unwrap(),
            note: note.note.clone(),
            path: checked(
                ledger.tree().witness(note.action_index as u64),
                "V2_ACTUAL_PATH",
            )?,
        })
    };
    let payment = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[spend()?],
            &[PaymentOutput {
                address: recipient_address,
                value: amount,
                memo: memo.deref().try_into().map_err(|_| "V2_MEMO")?,
            }],
            ledger.tree().root(),
        ),
        "V2_ORDINARY_PROOF",
    )?;
    let recovery = checked(
        crypto.build_recovery_payment(
            &ledger.payment_context(),
            &[spend()?],
            &[PaymentOutput {
                address: return_address,
                value: amount,
                memo: memo.deref().try_into().map_err(|_| "V2_MEMO")?,
            }],
            ledger.tree().root(),
        ),
        "V2_RECOVERY_PROOF",
    )?;
    let original = checked(
        crypto.verify_payment(&payment, &ledger.payment_context(), ledger.accepted_roots()),
        "V2_ORDINARY_VERIFY",
    )?;
    let child = checked(
        crypto.verify_payment(
            &recovery,
            &ledger.payment_context(),
            ledger.accepted_roots(),
        ),
        "V2_RECOVERY_VERIFY",
    )?;
    for (verified, viewing, scope) in [
        (&original, &rf, Scope::External),
        (&child, &sf, Scope::Internal),
    ] {
        let decrypted = verified.trial_decrypt(&viewing.to_ivk(scope));
        need(
            decrypted.len() == 1
                && decrypted[0].memo.as_slice() == memo.deref()
                && decrypted[0].note.value().inner() == amount,
            "V2_ACTUAL_MEMO_VALUE",
        )?;
        scan.add(decrypted[0].note.rseed().as_bytes())?;
    }
    let tx = *original.tx_id();
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            checked(
                DurableWriter::create(
                    WriterConfig {
                        database: root.join(format!("database-{i}")),
                        identity: root.join(format!("identity-{i}")),
                    },
                    identity,
                    ledger.clone(),
                    ProfileArtifacts::embedded(),
                ),
                "V2_DURABLE_WRITER",
            )
            .map(Arc::new)
        })
        .collect::<Check<Vec<_>>>()?;
    let reserves = writers
        .iter()
        .map(|writer| vote(checked(writer.reserve(&payment), "V2_RESERVE")?))
        .collect::<Check<Vec<_>>>()?;
    let rc = checked(
        Certificate::collect(
            &ledger.context(),
            descriptor.roster(),
            Phase::Reserve,
            tx,
            &reserves[..3],
        ),
        "V2_RC",
    )?;
    let rc_raw = checked(rc.encode(), "V2_RC")?;
    let publishes = writers
        .iter()
        .map(|writer| vote(checked(writer.publish(&payment, &rc_raw), "V2_PUBLISH")?))
        .collect::<Check<Vec<_>>>()?;
    let pc = checked(
        Certificate::collect(
            &ledger.context(),
            descriptor.roster(),
            Phase::Publish,
            tx,
            &publishes[..3],
        ),
        "V2_PC",
    )?;
    let receipt = checked(Receipt::encode(&payment, &rc, &pc), "V2_RECEIPT")?;
    for writer in &writers {
        checked(writer.learn_receipt(&receipt), "V2_RECEIPT_RETAIN")?;
    }
    let seal = Seal {
        context: ledger.context(),
        payment: recovery.clone(),
    };
    let sid = checked(seal.id(), "V2_SEAL_ID")?;
    let seal_entry = checked(seal.encode_entry(), "V2_SEAL")?;
    let prepared = checked(
        ledger.prepare(&crypto, 1, &[seal_entry.clone()]),
        "V2_SEAL_PREPARE",
    )?;
    for writer in &writers {
        checked(
            writer.stage_checkpoint(prepared.clone(), [0x91; 32]),
            "V2_SEAL_STAGE",
        )?;
        checked(
            writer.commit_checkpoint(1, prepared.input_hash()),
            "V2_SEAL_COMMIT",
        )?;
    }
    let reports = writers
        .iter()
        .map(|writer| checked(writer.recovery_report(sid), "V2_COMPLETE_REPORT"))
        .collect::<Check<Vec<_>>>()?;
    for artifact in &reports {
        checked(
            artifact
                .report
                .verify(&ledger.context(), descriptor.roster()),
            "V2_REPORT_SIGNATURE",
        )?;
        need(
            artifact.report.candidates == [tx]
                && artifact.candidates.len() == 1
                && artifact.candidates[0].payment == payment,
            "V2_COMPLETE_ATTACHMENT",
        )?;
        scan.raw(&checked(artifact.report.encode(), "V2_REPORT_BYTES")?)?;
        scan.raw(&artifact.candidates[0].payment)?;
        scan.raw(&checked(
            artifact.candidates[0].reserve.encode(),
            "V2_REPORT_RC",
        )?)?;
    }
    for bytes in [
        &payment,
        &recovery,
        &receipt,
        &seal_entry,
        &artifacts.metadata,
        &artifacts.bundles,
    ] {
        scan.raw(bytes)?;
    }
    let mut transports = transports.into_iter();
    let transport = transports.next().ok_or("V2_TRANSPORT")?;
    let own_peer = transport.public().to_peer_id();
    let loopback: Multiaddr = checked("/ip4/127.0.0.1/tcp/0".parse(), "V2_LOOPBACK")?;
    let network = checked(
        fixed::start(
            transport,
            fixed::NetworkConfig {
                context: ledger.context(),
                peers: BTreeMap::from([(own_peer, loopback)]),
                max_frame: 1048576,
                max_inflight: 2,
                max_per_peer: 1,
                request_timeout: Duration::from_secs(1),
            },
        )
        .await,
        "V2_TRANSIENT_TRANSPORT",
    )?;
    let handle = network.handle.clone();
    network.shutdown().await;
    let (queue, _submitted) = mpsc::channel(2);
    let authorization = PrivateBytes(hex::encode(&random[..32]).into_bytes());
    scan.add(&authorization)?;
    let node = Arc::new(Node {
        writer: writers[0].clone(),
        genesis: application_genesis,
        descriptor: descriptor.clone(),
        context: ledger.context(),
        own_peer,
        network: handle,
        engine: engine::Engine {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_response: 1048576,
            expected_chain_id: ledger.chain_id(),
            expected_node_id: String::new(),
        },
        ready: AtomicBool::new(true),
        workers: Arc::new(Semaphore::new(1)),
        recovery_collectors: Arc::new(Semaphore::new(1)),
        readers: Arc::new(Semaphore::new(1)),
        queue,
        collecting: Mutex::new(BTreeSet::new()),
        failures: Mutex::new(BTreeMap::new()),
        metrics: metrics::Metrics::default(),
        metrics_authorization: format!(
            "Bearer {}",
            checked(std::str::from_utf8(&authorization), "V2_AUTH")?
        ),
        run_id: "00000000000000000000000000000002".to_owned(),
        provenance: checked(health::provenance(), "V2_PROVENANCE")?,
        database: root.join("database-0"),
        minimum_free_disk_bytes: 0,
        anchor_sync: checked(crate::anchor_sync::Shared::new(), "V2_ANCHOR_SYNC")?,
    });
    checked(work::register(&node.workers, 1), "V2_WORKERS")?;
    for artifact in &reports {
        let public_bundle = checked(
            crate::recovery::encode_report_artifact(&node, artifact),
            "V2_PEER_REPORT_EXPORT",
        )?;
        scan.raw(&public_bundle)?;
    }
    let work = success(
        &node,
        &mut scan,
        Request::GetRecoveryWork {
            after_seal_id_hex: None,
            limit: 8,
        },
        None,
        &["work", "next_seal_id_hex"],
    )
    .await?;
    let entries = work["work"].as_array().ok_or("V2_WORK_ARRAY")?;
    need(entries.len() == 1, "V2_WORK_COUNT")?;
    shape(
        &entries[0],
        &["seal_id_hex", "payment_b64", "scope_hex", "first_height"],
    )?;
    need(
        entries[0]["seal_id_hex"] == hex::encode(sid)
            && entries[0]["first_height"] == 1
            && entries[0]["scope_hex"]
                == json!(
                    reports[0]
                        .report
                        .scope
                        .iter()
                        .map(hex::encode)
                        .collect::<Vec<_>>()
                ),
        "V2_PUBLIC_WORK_METADATA",
    )?;
    let decoded = checked(
        cec_api::decode(
            entries[0]["payment_b64"]
                .as_str()
                .ok_or("V2_WORK_PAYMENT")?,
            10000,
        ),
        "V2_WORK_PAYMENT",
    )?;
    need(decoded == recovery, "V2_WORK_EXACT_PROOF")?;
    scan.raw(&decoded)?;
    let report_json = success(
        &node,
        &mut scan,
        Request::GetRecoveryReport {
            seal_id_hex: hex::encode(sid),
        },
        None,
        &["seal_id_hex", "report_b64", "candidates"],
    )
    .await?;
    need(
        report_json["seal_id_hex"] == hex::encode(sid),
        "V2_REPORT_WORK_METADATA",
    )?;
    let report_bytes = checked(
        cec_api::decode(
            report_json["report_b64"].as_str().ok_or("V2_REPORT_BODY")?,
            369,
        ),
        "V2_REPORT_BODY",
    )?;
    scan.raw(&report_bytes)?;
    let report = checked(
        Report::decode(&report_bytes, &ledger.context()),
        "V2_REPORT_DECODE",
    )?;
    checked(
        report.verify(&ledger.context(), descriptor.roster()),
        "V2_REPORT_VERIFY",
    )?;
    need(report == reports[0].report, "V2_REPORT_EXACT_BYTES")?;
    let candidates = report_json["candidates"]
        .as_array()
        .ok_or("V2_REPORT_CANDIDATES")?;
    need(candidates.len() == 1, "V2_REPORT_CANDIDATE_COUNT")?;
    shape(
        &candidates[0],
        &["candidate_id_hex", "payment_b64", "reserve_b64"],
    )?;
    need(
        candidates[0]["candidate_id_hex"] == hex::encode(tx),
        "V2_PUBLIC_CANDIDATE_METADATA",
    )?;
    for (field, exact) in [("payment_b64", &payment), ("reserve_b64", &rc_raw)] {
        let decoded = checked(
            cec_api::decode(candidates[0][field].as_str().ok_or("V2_ATTACHMENT")?, 10000),
            "V2_ATTACHMENT",
        )?;
        need(&decoded == exact, "V2_ATTACHMENT_EXACT_BYTES")?;
        scan.raw(&decoded)?;
    }
    // No fake q network collector is needed for privacy. Busy is taken before
    // any peer I/O; genuine authenticated selection is independently applied below.
    let held = checked(
        node.recovery_collectors.clone().try_acquire_owned(),
        "V2_COLLECTOR_HOLD",
    )?;
    error_response(
        &node,
        &mut scan,
        Request::ResolveRecovery {
            seal_id_hex: hex::encode(sid),
        },
        Code::Busy,
    )
    .await?;
    drop(held);
    error_response(
        &node,
        &mut scan,
        Request::GetRecoveryReport {
            seal_id_hex: hex::encode([0; 32]),
        },
        Code::NotFound,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetRecoveryReport {
            seal_id_hex: String::from_utf8(canary.to_vec()).map_err(|_| "V2_CANARY_TEXT")?,
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::ResolveRecovery {
            seal_id_hex: String::from_utf8(canary.to_vec()).map_err(|_| "V2_CANARY_TEXT")?,
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetRecoveryWork {
            after_seal_id_hex: None,
            limit: 0,
        },
        Code::Malformed,
    )
    .await?;
    let snapshot = checked(writers[0].snapshot(), "V2_RESOLVE_SNAPSHOT")?;
    let resolve = checked(
        snapshot.build_recovery_resolve(
            &crypto,
            &sid,
            reports[..3].iter().map(|a| a.report.clone()).collect(),
            reports[0].candidates.clone(),
        ),
        "V2_RESOLVE_DERIVE",
    )?;
    need(
        resolve.disposition == Disposition::OrdinarySelected && resolve.selected == [tx],
        "V2_HONEST_SELECTION",
    )?;
    let resolve_entry = checked(resolve.encode_entry(), "V2_RESOLVE_ENCODE")?;
    scan.raw(&resolve_entry)?;
    need(
        checked(
            Control::decode_entry(
                &resolve_entry,
                &ledger.context(),
                descriptor.roster(),
                10000,
                1048576,
            ),
            "V2_PUBLIC_RESOLVE_DECODE",
        )? == Control::Resolve(resolve),
        "V2_PUBLIC_RESOLVE_EXACT_BYTES",
    )?;
    let prepared = checked(
        snapshot.prepare(&crypto, 2, &[resolve_entry]),
        "V2_RESOLVE_PREPARE",
    )?;
    need(
        prepared.payments().len() == 1 && prepared.payments()[0].tx_id() == &tx,
        "V2_SELECTED_MONETARY_EFFECT",
    )?;
    for writer in &writers {
        checked(
            writer.stage_checkpoint(prepared.clone(), [0x92; 32]),
            "V2_RESOLVE_STAGE",
        )?;
        checked(
            writer.commit_checkpoint(2, prepared.input_hash()),
            "V2_RESOLVE_COMMIT",
        )?;
    }
    let receipt_json = success(
        &node,
        &mut scan,
        Request::GetArtifact {
            tx_id_hex: hex::encode(tx),
            kind: cec_api::ArtifactKind::Receipt,
        },
        None,
        &["tx_id_hex", "kind", "artifact_b64"],
    )
    .await?;
    need(
        receipt_json["tx_id_hex"] == hex::encode(tx) && receipt_json["kind"] == "receipt",
        "V2_PUBLIC_RECEIPT_METADATA",
    )?;
    let receipt_body = checked(
        cec_api::decode(
            receipt_json["artifact_b64"]
                .as_str()
                .ok_or("V2_RECEIPT_BODY")?,
            10000,
        ),
        "V2_RECEIPT_BODY",
    )?;
    need(receipt_body == receipt, "V2_RECEIPT_EXACT_BYTES")?;
    scan.raw(&receipt_body)?;
    let terminal_work = success(
        &node,
        &mut scan,
        Request::GetRecoveryWork {
            after_seal_id_hex: None,
            limit: 8,
        },
        None,
        &["work", "next_seal_id_hex"],
    )
    .await?;
    need(
        terminal_work["work"].as_array().is_some_and(Vec::is_empty),
        "V2_TERMINAL_PUBLIC_WORK",
    )?;
    need(
        node.network.counters().bytes_sent == 0 && node.network.counters().bytes_received == 0,
        "V2_NO_PEER_TRAFFIC",
    )?;
    need(
        scan.responses == 9 && started.elapsed().as_secs() < 240,
        "V2_PRIVACY_CASE_BOUND",
    )?;
    println!(
        "NODE_PRIVATE_OUTPUT_V2_PASS proofs=3 writers=4 signed_complete_reports=4 genuine_candidates=1 peer_report_bundles=4 response_bodies=9 work_success=2 report_success=1 resolve_busy=1 error_bodies=5 receipt_success=1 decoded_public_attachments=1 actual_addresses=4 actual_input_path=1 actual_memo=1 actual_private_values=3 application_checkpoints=2 live_http=0 native_signed_blocks=0"
    );
    Ok(())
}

#[test]
#[ignore = "explicit genuine v2 privacy fixture; release, Rayon2, one thread, 240s bound"]
fn native_node_api_v2_recovery_private_output_serialization() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {
        eprintln!("NODE_PRIVATE_OUTPUT_V2_PANIC_REDACTED")
    }));
    let result = std::panic::catch_unwind(|| {
        let runtime = checked(
            tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(2)
                .enable_all()
                .build(),
            "V2_TEST_RUNTIME",
        )?;
        runtime.block_on(run_v2_private_case())
    });
    std::panic::set_hook(previous);
    match result {
        Ok(Ok(())) => (),
        Ok(Err(code)) => panic!("NODE_PRIVATE_OUTPUT_V2_{code}"),
        Err(_) => panic!("NODE_PRIVATE_OUTPUT_V2_NATIVE_PANIC"),
    }
}

/// Fresh four-validator/quorum-three fixture shared by E05 genuine handler
/// qualification and its frozen E03/E04 full-Publish control. No native engine
/// or signing-block traffic is created; all keys/state remain in owner-only
/// scratch directories. Build and proof creation are outside measured calls.
pub(crate) struct PublishReferenceFixture {
    pub nodes: Vec<Arc<Node>>,
    pub transport_keys: Vec<identity::Keypair>,
    pub payment: Vec<u8>,
    pub recovery: Vec<u8>,
    pub ledger: Ledger,
    pub root: PathBuf,
}

pub(crate) async fn publish_reference_fixture() -> Check<PublishReferenceFixture> {
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "E05_CRYPTO")?;
    let identities = (0..4)
        .map(|i| {
            checked(
                ProvisionedIdentity::provision(&root.join(format!("identity-{i}"))),
                "E05_IDENTITY",
            )
        })
        .collect::<Check<Vec<_>>>()?;
    let transports = (0..4)
        .map(|_| identity::Keypair::generate_ed25519())
        .collect::<Vec<_>>();
    let members = identities.iter().zip(&transports).map(|(id, transport)| {
        let comet = checked(identity::Keypair::generate_ed25519().public().try_into_ed25519(), "E05_COMET")?.to_bytes();
        Ok(json!({"cec_public_key_hex":hex::encode(id.public_key()),
            "comet_public_key_hex":hex::encode(comet),"transport_peer_id":transport.public().to_peer_id().to_string()}))
    }).collect::<Check<Vec<_>>>()?;
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "E05_RNG")?;
    let raw = checked(
        cj::encode(&json!({
            "schema_version":"cec-network-descriptor-v2","protocol_version":0,"epoch":0,
            "recovery_contract":"cec-recovery-convergence-v2","network_nonce_hex":hex::encode(nonce),
            "mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
            "roster":members,"fixed_fee_atomic":"1","consensus_limits":{
                "max_transaction_bytes":10000,"max_frame_bytes":1048576,
                "max_checkpoint_bytes":16777216,"max_checkpoint_transactions":1024}
        })),
        "E05_DESCRIPTOR",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "E05_DESCRIPTOR")?;
    need(descriptor.roster().quorum() == 3, "E05_QUORUM")?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sf = FullViewingKey::from(&sender);
    let rf = FullViewingKey::from(&recipient);
    let artifacts = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                sf.address_at(0_u32, Scope::External),
                10001,
            )],
        ),
        "E05_GENESIS",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "E05_LEDGER",
    )?;
    let genesis = Arc::new(v2_private_genesis(&root, &ledger)?);
    let notes = ledger.genesis_entries()[0].trial_decrypt(&sf.to_ivk(Scope::External));
    need(notes.len() == 1, "E05_NOTE")?;
    let spend = || -> Check<SpendInput> {
        Ok(SpendInput {
            spending_key: Option::<cec_crypto::SpendingKey>::from(
                cec_crypto::SpendingKey::from_bytes(*sender.to_bytes()),
            )
            .ok_or("E05_KEY")?,
            note: notes[0].note.clone(),
            path: checked(
                ledger.tree().witness(notes[0].action_index as u64),
                "E05_PATH",
            )?,
        })
    };
    let payment = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[spend()?],
            &[PaymentOutput::new(
                rf.address_at(0_u32, Scope::External),
                10000,
            )],
            ledger.tree().root(),
        ),
        "E05_PAYMENT",
    )?;
    let recovery = checked(
        crypto.build_recovery_payment(
            &ledger.payment_context(),
            &[spend()?],
            &[PaymentOutput::new(
                sf.address_at(1_u32, Scope::Internal),
                10000,
            )],
            ledger.tree().root(),
        ),
        "E05_RECOVERY",
    )?;
    let transport = identity::Keypair::generate_ed25519();
    let own_peer = transport.public().to_peer_id();
    let network = checked(
        fixed::start(
            transport,
            fixed::NetworkConfig {
                context: ledger.context(),
                peers: BTreeMap::from([(
                    own_peer,
                    checked("/ip4/127.0.0.1/tcp/0".parse(), "E05_LOOPBACK")?,
                )]),
                max_frame: 1048576,
                max_inflight: 2,
                max_per_peer: 1,
                request_timeout: Duration::from_secs(1),
            },
        )
        .await,
        "E05_NETWORK",
    )?;
    let handle = network.handle.clone();
    network.shutdown().await;
    let nodes = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            let writer = Arc::new(checked(
                DurableWriter::create(
                    WriterConfig {
                        database: root.join(format!("database-{i}")),
                        identity: root.join(format!("identity-{i}")),
                    },
                    identity,
                    ledger.clone(),
                    ProfileArtifacts::embedded(),
                ),
                "E05_WRITER",
            )?);
            let (queue, _) = mpsc::channel(2);
            let node = Arc::new(Node {
                writer,
                genesis: genesis.clone(),
                descriptor: descriptor.clone(),
                context: ledger.context(),
                own_peer: transports[i].public().to_peer_id(),
                network: handle.clone(),
                engine: engine::Engine {
                    address: SocketAddr::from(([127, 0, 0, 1], 0)),
                    max_response: 1048576,
                    expected_chain_id: ledger.chain_id(),
                    expected_node_id: String::new(),
                },
                ready: AtomicBool::new(true),
                workers: Arc::new(Semaphore::new(1)),
                recovery_collectors: Arc::new(Semaphore::new(1)),
                readers: Arc::new(Semaphore::new(1)),
                queue,
                collecting: Mutex::new(BTreeSet::new()),
                failures: Mutex::new(BTreeMap::new()),
                metrics: metrics::Metrics::default(),
                metrics_authorization: "Bearer unavailable-test-fixture".into(),
                run_id: "00000000000000000000000000000005".into(),
                provenance: checked(health::provenance(), "E05_PROVENANCE")?,
                database: root.join(format!("database-{i}")),
                minimum_free_disk_bytes: 0,
                anchor_sync: checked(crate::anchor_sync::Shared::new(), "E05_ANCHOR_SYNC")?,
            });
            checked(work::register(&node.workers, 1), "E05_WORKERS")?;
            Ok(node)
        })
        .collect::<Check<Vec<_>>>()?;
    Ok(PublishReferenceFixture {
        nodes,
        transport_keys: transports,
        payment,
        recovery,
        ledger,
        root,
    })
}
