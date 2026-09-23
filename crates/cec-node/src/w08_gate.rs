//! Compile-time-only W08 instrumentation. Installed exclusively by the exact
//! ignored entry below; ordinary production builds contain none of this module.
//! The unchanged native writer/network/collector remain the authority for valid
//! payments, signatures and durability. Rendezvous messages cannot supply votes.
mod files;
#[path = "../../cec-wallet/examples/concurrent_driver/release.rs"]
#[allow(dead_code)]
mod policy;
#[cfg(test)]
mod tests;

use crate::{Node, runtime};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::Certificate,
    wire::{Phase, put_bytes},
};
use cec_ledger::Mode;
use cec_store::ArtifactKind;
use files::{Directory, sha};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    array,
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

const LIMIT: usize = 7;
const MAX_EVENTS: u32 = 1024;
const LEAD_NS: u64 = 100_000_000;
static LAUNCH: OnceLock<Launch> = OnceLock::new();
static INSTALLED: OnceLock<Arc<Gate>> = OnceLock::new();

fn need(value: bool, code: Code) -> Result<()> {
    if value { Ok(()) } else { Err(code) }
}
fn digest(value: &str) -> Result<()> {
    cec_api::id(value).map(|_| ())
}
fn monotonic_ns() -> Result<u64> {
    let t = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Known(
        rustix::time::ClockId::Monotonic,
    ))
    .map_err(|_| Code::Unavailable)?;
    need(
        t.tv_sec >= 0 && (0..1_000_000_000).contains(&t.tv_nsec),
        Code::Unavailable,
    )?;
    (t.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(t.tv_nsec as u64))
        .ok_or(Code::CapacityExhausted)
}
fn pure<T>(v: policy::Result<T>) -> Result<T> {
    v.map_err(|_| Code::Unavailable)
}
fn phase_name(p: policy::Phase) -> &'static str {
    match p {
        policy::Phase::Scheduled => "scheduled",
        policy::Phase::Queued => "queued",
        policy::Phase::Acquiring => "acquiring",
        policy::Phase::ReadyWaiting => "ready_waiting",
        policy::Phase::Held => "held",
        policy::Phase::Dispatching => "dispatching",
        policy::Phase::Released => "released",
        policy::Phase::Expired => "expired",
        policy::Phase::Cancelled => "cancelled",
    }
}
fn local_path(path: &Path, run: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with(run)
            && path != run
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        Code::LocalAuthRequired,
    )
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    manifest_sha256: String,
    node_config: PathBuf,
    node_config_sha256: String,
    node_image_sha256: String,
    network_id_hex: String,
    config_hash_hex: String,
    profile_id_hex: String,
    engine_genesis_sha256_hex: String,
    transport_peer_id: String,
    kind: String,
    mode: String,
    operator_id: String,
    signer_index: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    schema: String,
    context_sha256: String,
    action: u8,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    schema: String,
    context_sha256: String,
    action: u8,
    tx_id_hex: String,
    payment_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arm {
    schema: String,
    context_sha256: String,
    warmup_complete_sha256: String,
    setup_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRequest {
    schema: String,
    context_sha256: String,
    action: u8,
    ready_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    schema: String,
    context_sha256: String,
    action: u8,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelAll {
    schema: String,
    context_sha256: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settled {
    schema: String,
    context_sha256: String,
    action: u8,
    reason: String,
}
#[derive(Clone)]
struct Bound {
    value: Enrollment,
    pin: String,
}
#[derive(Clone)]
struct Held {
    operation: policy::Operation,
    ready_pin: String,
    target: u64,
    deadline: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollState {
    Running,
    Stopped,
}

struct Inner {
    policy: Option<policy::Release>,
    warmup_slot: Option<u64>,
    warmup_attempts: usize,
    warmup_cancelled: bool,
    warmup_done: Option<String>,
    bindings: [Option<Bound>; LIMIT],
    held: [Option<Held>; LIMIT],
    first_call: [Option<u64>; LIMIT],
    calls: [BTreeMap<u32, Option<u64>>; LIMIT],
    active: [bool; LIMIT],
    settled: [bool; LIMIT],
    cancelled: [bool; LIMIT],
    release_seen: [bool; LIMIT],
    sequence: u32,
    primary: Option<Code>,
    stop_requested: bool,
    closed: bool,
}
impl Inner {
    fn new() -> Self {
        Self {
            policy: None,
            warmup_slot: None,
            warmup_attempts: 0,
            warmup_cancelled: false,
            warmup_done: None,
            bindings: array::from_fn(|_| None),
            held: array::from_fn(|_| None),
            first_call: [None; LIMIT],
            calls: array::from_fn(|_| BTreeMap::new()),
            active: [false; LIMIT],
            settled: [false; LIMIT],
            cancelled: [false; LIMIT],
            release_seen: [false; LIMIT],
            sequence: 0,
            primary: None,
            stop_requested: false,
            closed: false,
        }
    }
}
pub(crate) struct Gate {
    context: Context,
    context_pin: String,
    dir: Directory,
    run: Directory,
    inner: Mutex<Inner>,
}

#[derive(Clone, Copy, Default)]
struct PublicationObservation {
    attempt: Option<u8>,
    peer: Option<u32>,
    local: Option<bool>,
}

#[derive(Serialize)]
struct Event<'a> {
    schema: &'static str,
    context_sha256: &'a str,
    sequence: u32,
    action: Option<u8>,
    tx_id_hex: Option<String>,
    kind: &'static str,
    monotonic_ns: u64,
    phase_attempt: Option<u8>,
    peer_index: Option<u32>,
    local: Option<bool>,
    invocation_mono_ns: Option<u64>,
    code: Option<String>,
    action_phase: Option<&'static str>,
    reference_sha256: Option<String>,
    slot_occupancy: Option<usize>,
    ready_waiting: Option<usize>,
    held: Option<usize>,
}
impl Gate {
    fn open(path: &Path, pin: &str) -> Result<(Arc<Self>, runtime::Config)> {
        digest(pin)?;
        let raw = files::read_absolute(path, 16384)?;
        need(sha(&raw) == pin, Code::LocalAuthRequired)?;
        let c: Context = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
        need(
            c.schema == "cec-w08-node-gate-context-v1"
                && c.mode == "cec"
                && c.operator_id == "v000"
                && c.signer_index == 0
                && matches!(c.kind.as_str(), "real_wallet" | "consensus_only")
                && c.run_id.len() == 32
                && c.run_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            Code::Malformed,
        )?;
        for d in [
            &c.manifest_sha256,
            &c.node_config_sha256,
            &c.node_image_sha256,
            &c.network_id_hex,
            &c.config_hash_hex,
            &c.profile_id_hex,
            &c.engine_genesis_sha256_hex,
        ] {
            digest(d)?;
        }
        let directory = c.run_directory.join("w08-node-gate/v000");
        need(
            path == directory.join("context.json"),
            Code::LocalAuthRequired,
        )?;
        let run = Directory::open(&c.run_directory)?;
        Directory::open(&c.run_directory.join("w08-node-gate"))?;
        let dir = Directory::open(&directory)?;
        need(
            dir.read("context.json", 16384)?.as_deref() == Some(raw.as_slice()),
            Code::LocalAuthRequired,
        )?;
        let manifest = run
            .read("manifest.json", 4 * 1024 * 1024)?
            .ok_or(Code::NotFound)?;
        need(sha(&manifest) == c.manifest_sha256, Code::WrongNetwork)?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&manifest).map_err(|_| Code::Malformed)?;
        let sentinel = run
            .read("RUN-SENTINEL.json", 65536)?
            .ok_or(Code::NotFound)?;
        let sentinel: serde_json::Value =
            serde_json::from_slice(&sentinel).map_err(|_| Code::Malformed)?;
        for v in [&manifest, &sentinel] {
            need(
                v["run_id"] == c.run_id && v["canonical_path"].as_str() == c.run_directory.to_str(),
                Code::WrongNetwork,
            )?;
        }
        need(
            sentinel["schema"] == "cec-lab-run-v0" && manifest["mode"] == "cec",
            Code::WrongNetwork,
        )?;
        local_path(&c.node_config, &c.run_directory)?;
        let config_raw = files::read_absolute(&c.node_config, 1024 * 1024)?;
        need(sha(&config_raw) == c.node_config_sha256, Code::WrongNetwork)?;
        let config = runtime::read_config(&c.node_config)?;
        need(
            config.anchor_sync.run_id == c.run_id
                && config.config_hash_hex == c.config_hash_hex
                && config.engine_genesis_sha256_hex == c.engine_genesis_sha256_hex,
            Code::WrongNetwork,
        )?;
        for p in [
            &config.engine_genesis,
            &config.profile_dir,
            &config.database,
            &config.identity,
            &config.transport_key,
            &config.metrics_token,
            &config.anchor_sync.guard_directory,
        ] {
            local_path(p, &c.run_directory)?;
        }

        Ok((
            Arc::new(Self {
                context: c,
                context_pin: pin.to_owned(),
                dir,
                run,
                inner: Mutex::new(Inner::new()),
            }),
            config,
        ))
    }
    fn stable(&self) -> Result<()> {
        self.run.stable()?;
        self.dir.stable()?;
        self.dir.verify_seen()?;
        need(
            self.dir
                .read("context.json", 16384)?
                .is_some_and(|b| sha(&b) == self.context_pin),
            Code::WrongNetwork,
        )?;
        need(
            self.run
                .read("manifest.json", 4 * 1024 * 1024)?
                .is_some_and(|b| sha(&b) == self.context.manifest_sha256),
            Code::WrongNetwork,
        )
    }
    fn exchange(
        &self,
        schema: &str,
        expected: &str,
        context: &str,
        action: Option<u8>,
    ) -> Result<()> {
        need(
            schema == expected
                && context == self.context_pin
                && action.is_none_or(|i| usize::from(i) < LIMIT),
            Code::Malformed,
        )
    }
    fn check_node(&self, node: &Node) -> Result<()> {
        need(
            node.descriptor.mode() == Mode::Cec
                && node.run_id == self.context.run_id
                && hex::encode(node.context.network) == self.context.network_id_hex
                && hex::encode(node.context.config) == self.context.config_hash_hex
                && hex::encode(node.context.profile) == self.context.profile_id_hex
                && node.own_peer.to_string() == self.context.transport_peer_id
                && node.writer.signer_index().map_err(crate::error::store)? == 0,
            Code::WrongNetwork,
        )
    }
    fn event(
        &self,
        s: &mut Inner,
        kind: &'static str,
        index: Option<usize>,
        code: Option<Code>,
        reference: Option<String>,
        publication: PublicationObservation,
    ) -> Result<()> {
        let PublicationObservation {
            attempt,
            peer,
            local,
        } = publication;
        need(s.sequence < MAX_EVENTS, Code::CapacityExhausted)?;
        let now = monotonic_ns()?;
        let a = index
            .filter(|i| *i > 0)
            .and_then(|i| s.policy.as_ref().map(|p| &p.actions()[i - 1]));
        let e = Event {
            schema: "cec-w08-node-event-v1",
            context_sha256: &self.context_pin,
            sequence: s.sequence,
            action: index.map(|i| i as u8),
            tx_id_hex: index
                .and_then(|i| s.bindings[i].as_ref().map(|b| b.value.tx_id_hex.clone())),
            kind,
            monotonic_ns: now,
            phase_attempt: attempt,
            peer_index: peer,
            local,
            invocation_mono_ns: if matches!(kind, "PUBLISH_CALL" | "PUBLISH_RESULT") {
                index.and_then(|i| peer.and_then(|p| s.calls[i].get(&p).copied().flatten()))
            } else {
                None
            },
            code: code.map(|v| v.to_string()),
            action_phase: a.map(|v| phase_name(v.phase)),
            reference_sha256: reference,
            slot_occupancy: s.policy.as_ref().map(policy::Release::occupancy),
            ready_waiting: s.policy.as_ref().map(policy::Release::ready_waiting),
            held: s.policy.as_ref().map(policy::Release::held),
        };
        self.dir
            .json(&format!("event-{:04}.json", s.sequence), &e)?;
        s.sequence += 1;
        Ok(())
    }
    fn fail(&self, code: Code) -> Code {
        let Ok(mut s) = self.inner.lock() else {
            return code;
        };
        if let Some(primary) = s.primary {
            return primary;
        }
        // Latch before any additional I/O. Failure to publish FAULT must never
        // replace this error, and a repeated caller must not duplicate FAULT.
        s.primary = Some(code);
        if let Some(p) = &mut s.policy {
            let now = monotonic_ns().unwrap_or(p.stop_ns());
            let _ = p.cancel_all(now.max(p.actions()[0].scheduled_ns), "NODE_GATE_FAILURE");
        }
        let _ = self.event(
            &mut s,
            "FAULT",
            None,
            Some(code),
            None,
            PublicationObservation::default(),
        );
        code
    }
    fn check_live(s: &Inner) -> Result<()> {
        if let Some(e) = s.primary {
            Err(e)
        } else {
            need(!s.closed && !s.stop_requested, Code::Unavailable)
        }
    }
    fn deadline(s: &Inner, i: usize) -> Result<u64> {
        if i == 0 {
            s.warmup_slot
                .and_then(|n| n.checked_add(policy::ACTION_NS))
                .ok_or(Code::NotReady)
        } else {
            s.policy
                .as_ref()
                .map(|p| p.actions()[i - 1].deadline_ns)
                .ok_or(Code::NotReady)
        }
    }
    fn slot(&self, s: &mut Inner, i: usize, now: u64) -> Result<()> {
        let scheduled = if i == 0 {
            now
        } else {
            s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1].scheduled_ns
        };
        let deadline = Self::deadline(s, i)?;
        let pin=self.dir.json(&format!("slot-{i:02}.json"),&json!({"schema":"cec-w08-node-slot-v1","context_sha256":self.context_pin,"action":i,"scheduled_mono_ns":scheduled,"deadline_mono_ns":deadline,"admitted_mono_ns":now}))?;
        self.event(
            s,
            "ADMITTED",
            Some(i),
            None,
            Some(pin),
            PublicationObservation::default(),
        )
    }
    fn advance(&self, s: &mut Inner, now: u64) -> Result<()> {
        if let Some(p) = &mut s.policy {
            if now < p.actions()[0].scheduled_ns {
                return Ok(());
            }
            let old = p.actions().iter().map(|a| a.phase).collect::<Vec<_>>();
            pure(p.advance(now))?;
            let expired = p
                .actions()
                .iter()
                .enumerate()
                .filter(|(i, a)| a.phase == policy::Phase::Expired && old[*i] != a.phase)
                .map(|(i, _)| i + 1)
                .collect::<Vec<_>>();
            for i in expired {
                self.event(
                    s,
                    "EXPIRED",
                    Some(i),
                    Some(Code::Unavailable),
                    None,
                    PublicationObservation::default(),
                )?;
            }
        }
        Ok(())
    }
    fn poll(&self) -> Result<PollState> {
        // Every caller, including collector callbacks, takes the same error
        // path. poll_inner has returned and dropped its lock before fail locks
        // again. This cannot hide a failed cancellation write behind Stopped.
        match self.poll_inner() {
            Ok(state) => Ok(state),
            Err(error) => Err(self.fail(error)),
        }
    }
    fn poll_inner(&self) -> Result<PollState> {
        self.stable()?;
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        let now = monotonic_ns()?;
        if let Some(primary) = s.primary {
            return Err(primary);
        }
        if s.stop_requested {
            return Ok(PollState::Stopped);
        }
        Self::check_live(&s)?;
        self.advance(&mut s, now)?;
        if let Some((v, pin)) = self.dir.parse::<CancelAll>("cancel-all.json")? {
            self.exchange(
                &v.schema,
                "cec-w08-node-cancel-all-v1",
                &v.context_sha256,
                None,
            )?;
            need(v.reason == "driver_cleanup", Code::Malformed)?;
            // Authenticated cleanup is a control transition, not a fault. If
            // durable cancellation below fails, the common poll wrapper records
            // the actual first error before returning to any callback/monitor.
            s.stop_requested = true;
            s.warmup_cancelled = true;
            if let Some(p) = &mut s.policy {
                let at = now.max(p.actions()[0].scheduled_ns);
                pure(p.cancel_all(at, "DRIVER_CLEANUP"))?;
            }
            for i in 0..LIMIT {
                s.cancelled[i] = true;
                self.event(
                    &mut s,
                    "CANCELLED",
                    Some(i),
                    Some(Code::Unavailable),
                    Some(pin.clone()),
                    PublicationObservation::default(),
                )?;
            }
            return Ok(PollState::Stopped);
        }
        for i in 0..LIMIT {
            if let Some((v, pin)) = self.dir.parse::<Cancel>(&format!("cancel-{i:02}.json"))? {
                self.exchange(
                    &v.schema,
                    "cec-w08-node-cancel-v1",
                    &v.context_sha256,
                    Some(v.action),
                )?;
                need(
                    usize::from(v.action) == i && v.reason == "driver_cancelled",
                    Code::Malformed,
                )?;
                if !s.cancelled[i] {
                    if i == 0 {
                        s.warmup_cancelled = true;
                    } else {
                        {
                            let p = s.policy.as_mut().ok_or(Code::NotReady)?;
                            let at = now.max(p.actions()[0].scheduled_ns);
                            pure(p.cancel(i, at, "DRIVER_CANCELLED"))?;
                        };
                    }
                    s.cancelled[i] = true;
                    self.event(
                        &mut s,
                        "CANCELLED",
                        Some(i),
                        Some(Code::Unavailable),
                        Some(pin),
                        PublicationObservation::default(),
                    )?;
                }
            }
            if let Some((v, pin)) = self.dir.parse::<Settled>(&format!("settled-{i:02}.json"))? {
                self.exchange(
                    &v.schema,
                    "cec-w08-node-settled-v1",
                    &v.context_sha256,
                    Some(v.action),
                )?;
                need(
                    i > 0 && usize::from(v.action) == i && v.reason == "acquisition_joined",
                    Code::Malformed,
                )?;
                let a = &s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1];
                need(
                    a.slot_ns.is_some()
                        && matches!(a.phase, policy::Phase::Expired | policy::Phase::Cancelled),
                    Code::NotReady,
                )?;
                if !s.settled[i] {
                    s.settled[i] = true;
                    self.event(
                        &mut s,
                        "SETTLED",
                        Some(i),
                        None,
                        Some(pin),
                        PublicationObservation::default(),
                    )?;
                }
            }
        }
        if s.warmup_slot.is_none()
            && let Some((v, _)) = self.dir.parse::<Offer>("offer-00.json")?
        {
            self.exchange(
                &v.schema,
                "cec-w08-node-offer-v1",
                &v.context_sha256,
                Some(v.action),
            )?;
            need(
                v.action == 0 && s.policy.is_none() && !s.warmup_cancelled,
                Code::Malformed,
            )?;
            s.warmup_slot = Some(now);
            self.slot(&mut s, 0, now)?;
        }
        if let Some((arm, _)) = self.dir.parse::<Arm>("arm.json")? {
            self.exchange(
                &arm.schema,
                "cec-w08-node-arm-v1",
                &arm.context_sha256,
                None,
            )?;
            digest(&arm.setup_sha256)?;
            need(
                s.warmup_done.as_ref() == Some(&arm.warmup_complete_sha256),
                Code::NotReady,
            )?;
            if s.policy.is_none() {
                let start = now.checked_add(LEAD_NS).ok_or(Code::CapacityExhausted)?;
                let p = pure(policy::Release::new(policy::Mode::Cec, start))?;
                self.dir.json("started.json",&json!({"schema":"cec-w08-node-started-v1","context_sha256":self.context_pin,"setup_sha256":arm.setup_sha256,"warmup_complete_sha256":arm.warmup_complete_sha256,"started_mono_ns":now,"arrival_start_mono_ns":start,"arrival_end_mono_ns":start+policy::OFFERED_NS,"drain_deadline_mono_ns":p.stop_ns()}))?;
                s.policy = Some(p);
            }
        }
        if s.policy
            .as_ref()
            .is_some_and(|p| now >= p.actions()[0].scheduled_ns)
        {
            for i in 1..LIMIT {
                if s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1]
                    .offered_ns
                    .is_some()
                {
                    continue;
                }
                if let Some((v, _)) = self.dir.parse::<Offer>(&format!("offer-{i:02}.json"))? {
                    self.exchange(
                        &v.schema,
                        "cec-w08-node-offer-v1",
                        &v.context_sha256,
                        Some(v.action),
                    )?;
                    need(usize::from(v.action) == i, Code::Malformed)?;
                    pure(s.policy.as_mut().ok_or(Code::NotReady)?.offer(i, now))?;
                } else {
                    break;
                }
            }
            // Expired logical slots cannot admit replacements while either the
            // driver acquisition remains unjoined or this node collector runs.
            let unsettled = s
                .policy
                .as_ref()
                .ok_or(Code::NotReady)?
                .actions()
                .iter()
                .enumerate()
                .any(|(i, a)| {
                    a.slot_ns.is_some()
                        && ((matches!(a.phase, policy::Phase::Expired | policy::Phase::Cancelled)
                            && (!s.settled[i + 1] || s.active[i + 1]))
                            || (a.phase == policy::Phase::Released && s.active[i + 1]))
                });
            if !unsettled {
                let admitted = pure(s.policy.as_mut().ok_or(Code::NotReady)?.admit(now))?;
                for i in admitted {
                    self.slot(&mut s, i, now)?;
                }
            }
        }
        for i in 0..LIMIT {
            if let Some(bound) = &s.bindings[i] {
                need(
                    self.dir
                        .read(&format!("action-{i:02}.json"), 16384)?
                        .is_some_and(|b| sha(&b) == bound.pin),
                    Code::SafetyHalt,
                )?;
                continue;
            }
            if let Some((v, pin)) = self
                .dir
                .parse::<Enrollment>(&format!("action-{i:02}.json"))?
            {
                self.exchange(
                    &v.schema,
                    "cec-w08-node-action-v1",
                    &v.context_sha256,
                    Some(v.action),
                )?;
                need(usize::from(v.action) == i, Code::Malformed)?;
                digest(&v.tx_id_hex)?;
                digest(&v.payment_sha256)?;
                let deadline = Self::deadline(&s, i)?;
                need(now < deadline, Code::Unavailable)?;
                if i > 0 {
                    need(
                        s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1].phase
                            == policy::Phase::Acquiring,
                        Code::NotReady,
                    )?;
                }
                need(
                    !s.bindings
                        .iter()
                        .flatten()
                        .any(|b| b.value.tx_id_hex == v.tx_id_hex),
                    Code::Malformed,
                )?;
                let scheduled = if i == 0 {
                    s.warmup_slot.ok_or(Code::NotReady)?
                } else {
                    s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1].scheduled_ns
                };
                self.dir.json(&format!("enrolled-{i:02}.json"),&json!({"schema":"cec-w08-node-enrolled-v1","context_sha256":self.context_pin,"action":i,"tx_id_hex":v.tx_id_hex,"payment_sha256":v.payment_sha256,"enrollment_sha256":pin,"enrolled_mono_ns":now,"scheduled_mono_ns":scheduled,"deadline_mono_ns":deadline}))?;
                s.bindings[i] = Some(Bound {
                    value: v,
                    pin: pin.clone(),
                });
                self.event(
                    &mut s,
                    "ENROLLED",
                    Some(i),
                    None,
                    Some(pin),
                    PublicationObservation::default(),
                )?;
            }
        }
        Ok(PollState::Running)
    }
    fn monitor_poll(&self) -> bool {
        match self.poll() {
            Ok(PollState::Running) => true,
            Ok(PollState::Stopped) => false,
            // poll already latched the first failure for every caller.
            Err(_) => false,
        }
    }
    fn index(&self, s: &Inner, tx: &Id) -> Result<usize> {
        let hex = hex::encode(tx);
        s.bindings
            .iter()
            .position(|b| b.as_ref().is_some_and(|b| b.value.tx_id_hex == hex))
            .ok_or(Code::NotFound)
    }
    async fn before_collect(&self, node: &Arc<Node>, payment: &[u8]) -> Result<()> {
        self.check_node(node)?;
        self.poll()?;
        let tx = cec_crypto::transaction_id(payment);
        let (i, first) = {
            let s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
            Self::check_live(&s)?;
            let i = self.index(&s, &tx)?;
            need(
                !s.active[i]
                    && !s.cancelled[i]
                    && !s.warmup_cancelled
                    && sha(payment)
                        == s.bindings[i]
                            .as_ref()
                            .ok_or(Code::NotFound)?
                            .value
                            .payment_sha256
                    && monotonic_ns()? < Self::deadline(&s, i)?,
                Code::Unavailable,
            )?;
            (
                i,
                if i == 0 {
                    s.warmup_attempts == 0
                } else {
                    s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1]
                        .attempts
                        .is_empty()
                },
            )
        };
        if first {
            let published = node
                .read(move |n| {
                    Ok(!n
                        .writer
                        .artifacts(ArtifactKind::Receipt, tx, 1)
                        .map_err(crate::error::store)?
                        .is_empty()
                        || !n
                            .writer
                            .artifacts(ArtifactKind::PublishVote, tx, 1)
                            .map_err(crate::error::store)?
                            .is_empty())
                })
                .await?;
            if published {
                let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
                self.event(
                    &mut s,
                    "FAULT",
                    Some(i),
                    Some(Code::AlreadyCheckpointed),
                    None,
                    PublicationObservation::default(),
                )?;
                return Err(Code::AlreadyCheckpointed);
            }
        }
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        Self::check_live(&s)?;
        need(!s.active[i], Code::Busy)?;
        need(
            !s.cancelled[i] && !s.warmup_cancelled && monotonic_ns()? < Self::deadline(&s, i)?,
            Code::Unavailable,
        )?;
        s.active[i] = true;
        self.event(
            &mut s,
            "COLLECTOR_START",
            Some(i),
            None,
            None,
            PublicationObservation::default(),
        )
    }
    async fn hold(&self, node: &Node, payment: &[u8], candidate: &[u8]) -> Result<Vec<u8>> {
        self.check_node(node)?;
        self.stable()?;
        let tx = cec_crypto::transaction_id(payment);
        let rc =
            Certificate::decode(candidate, node.descriptor.roster()).map_err(crate::error::core)?;
        let verified = rc
            .verify(&node.context, node.descriptor.roster())
            .map_err(crate::error::core)?;
        need(
            verified.tx_id() == tx && verified.phase() == Phase::Reserve,
            Code::InvalidCertificate,
        )?;
        let i;
        {
            let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
            Self::check_live(&s)?;
            i = self.index(&s, &tx)?;
            let now = monotonic_ns()?;
            self.advance(&mut s, now)?;
            need(
                s.active[i] && now < Self::deadline(&s, i)? && !s.cancelled[i],
                Code::Unavailable,
            )?;
            if s.held[i].is_none() {
                let mut body = Vec::new();
                put_bytes(&mut body, payment).map_err(crate::error::core)?;
                put_bytes(&mut body, candidate).map_err(crate::error::core)?;
                let operation = policy::Operation {
                    tx,
                    payment: payment.to_vec(),
                    reserve: Some(candidate.to_vec()),
                    publication: Some(body.clone()),
                };
                let target = if i == 0 {
                    now
                } else {
                    let p = s.policy.as_mut().ok_or(Code::NotReady)?;
                    pure(p.ready(i, now, operation.clone()))?;
                    pure(p.enter_hold(i, now))?;
                    p.actions()[i - 1].target_ns.ok_or(Code::SafetyHalt)?
                };
                let deadline = Self::deadline(&s, i)?;
                self.dir.put(&format!("payment-{i:02}.bin"), payment)?;
                self.dir.put(&format!("rc-{i:02}.bin"), candidate)?;
                self.dir.put(&format!("publish-{i:02}.bin"), &body)?;
                let pin=self.dir.json(&format!("ready-{i:02}.json"),&json!({"schema":"cec-w08-node-ready-action-v1","context_sha256":self.context_pin,"action":i,"tx_id_hex":hex::encode(tx),"payment_sha256":sha(payment),"rc_sha256":sha(candidate),"publication_body_sha256":sha(&body),"ready_mono_ns":now,"target_mono_ns":target,"deadline_mono_ns":deadline}))?;
                s.held[i] = Some(Held {
                    operation,
                    ready_pin: pin.clone(),
                    target,
                    deadline,
                });
                self.event(
                    &mut s,
                    "READY",
                    Some(i),
                    None,
                    Some(pin),
                    PublicationObservation::default(),
                )?;
            }
            // A later independently valid RC variant does not replace the chosen
            // publication bytes. Every retry uses the first verified RC/body.
            need(
                s.held[i]
                    .as_ref()
                    .is_some_and(|h| h.operation.payment == payment),
                Code::InvalidCertificate,
            )?;
        }
        loop {
            self.poll()?;
            {
                let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
                Self::check_live(&s)?;
                let now = monotonic_ns()?;
                self.advance(&mut s, now)?;
                let held = s.held[i].clone().ok_or(Code::NotReady)?;
                need(
                    now < held.deadline && !s.cancelled[i] && !s.warmup_cancelled,
                    Code::Unavailable,
                )?;
                if i == 0 {
                    need(s.warmup_attempts < 3, Code::CapacityExhausted)?;
                    s.warmup_attempts += 1;
                    s.first_call[i] = None;
                    return held.operation.reserve.ok_or(Code::SafetyHalt);
                }
                if let Some((release, pin)) = self
                    .dir
                    .parse::<ReleaseRequest>(&format!("release-{i:02}.json"))?
                {
                    self.exchange(
                        &release.schema,
                        "cec-w08-node-release-v1",
                        &release.context_sha256,
                        Some(release.action),
                    )?;
                    need(
                        usize::from(release.action) == i
                            && release.ready_sha256 == held.ready_pin
                            && now >= held.target,
                        Code::Malformed,
                    )?;
                    if !s.release_seen[i] {
                        s.release_seen[i] = true;
                        self.event(
                            &mut s,
                            "RELEASE_REQUEST",
                            Some(i),
                            None,
                            Some(pin),
                            PublicationObservation::default(),
                        )?;
                    }
                    let earlier = s.policy.as_ref().ok_or(Code::NotReady)?.actions()[..i - 1]
                        .iter()
                        .all(|a| {
                            matches!(
                                a.phase,
                                policy::Phase::Released
                                    | policy::Phase::Expired
                                    | policy::Phase::Cancelled
                            )
                        });
                    if earlier {
                        pure(s.policy.as_mut().ok_or(Code::NotReady)?.begin_dispatch(
                            i,
                            now,
                            &held.operation,
                        ))?;
                        s.first_call[i] = None;
                        return held.operation.reserve.ok_or(Code::SafetyHalt);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    // Shared by the genuine invocation path and public admission fixtures.
    // Keep this a read-only authorization check; only the unchanged pure policy
    // creates an attempt and chooses its original slot, bytes, target and cutoff.
    fn dispatch_attempt(s: &Inner, i: usize, now: u64, payment: &[u8], rc: &[u8]) -> Result<usize> {
        Self::check_live(s)?;
        need(i < LIMIT && s.active[i], Code::NotReady)?;
        let h = s.held[i].as_ref().ok_or(Code::NotReady)?;
        need(
            now >= h.target
                && now < h.deadline
                && !s.cancelled[i]
                && !s.warmup_cancelled
                && h.operation.payment == payment
                && h.operation.reserve.as_deref() == Some(rc),
            Code::Unavailable,
        )?;
        if i == 0 {
            need(
                (1..=policy::MAX_ATTEMPTS).contains(&s.warmup_attempts),
                Code::NotReady,
            )?;
            return Ok(s.warmup_attempts);
        }
        let action = &s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1];
        // begin_dispatch preserves Released for an exact retry. Phase alone
        // never authorizes a call: require that policy's current unfinished
        // attempt and unchanged operation/target/cutoff below.
        need(
            matches!(
                action.phase,
                policy::Phase::Dispatching | policy::Phase::Released
            ),
            Code::NotReady,
        )?;
        need(
            action.cancelled_ns.is_none()
                && action.operation.as_ref() == Some(&h.operation)
                && action.target_ns == Some(h.target)
                && action.deadline_ns == h.deadline,
            Code::Unavailable,
        )?;
        need(
            (1..=policy::MAX_ATTEMPTS).contains(&action.attempts.len())
                && action
                    .attempts
                    .last()
                    .is_some_and(|a| a.finished_ns.is_none() && a.intent_ns <= now),
            Code::NotReady,
        )?;
        Ok(action.attempts.len())
    }
    fn call(&self, node: &Node, payment: &[u8], rc: &[u8], peer: u32, local: bool) -> Result<()> {
        self.check_node(node)?;
        self.poll()?;
        let tx = cec_crypto::transaction_id(payment);
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        Self::check_live(&s)?;
        let i = self.index(&s, &tx)?;
        let now = monotonic_ns()?;
        self.advance(&mut s, now)?;
        let attempt = Self::dispatch_attempt(&s, i, now, payment, rc)?;
        need(!s.calls[i].contains_key(&peer), Code::SafetyHalt)?;
        s.calls[i].insert(peer, None);
        self.event(
            &mut s,
            "PUBLISH_INTENT",
            Some(i),
            None,
            None,
            PublicationObservation {
                attempt: Some((attempt - 1) as u8),
                peer: Some(peer),
                local: Some(local),
            },
        )?;
        // No I/O follows this final clock/deadline check before the caller
        // invokes the ordinary writer or network API. Completion observation
        // durably records this separate invocation-boundary clock.
        let boundary = monotonic_ns()?;
        need(boundary < Self::deadline(&s, i)?, Code::Unavailable)?;
        s.calls[i].insert(peer, Some(boundary));
        s.first_call[i].get_or_insert(boundary);
        Ok(())
    }
    fn result(
        &self,
        tx: &Id,
        kind: &'static str,
        code: Option<Code>,
        peer: Option<u32>,
        local: Option<bool>,
    ) -> Result<()> {
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        let i = self.index(&s, tx)?;
        if kind == "PUBLISH_RESULT" {
            let peer = peer.ok_or(Code::Malformed)?;
            let Some(invocation) = s.calls[i].get(&peer).copied() else {
                return Ok(());
            };
            let count = if i == 0 {
                s.warmup_attempts
            } else {
                s.policy.as_ref().ok_or(Code::NotReady)?.actions()[i - 1]
                    .attempts
                    .len()
            };
            let attempt = Some((count - 1) as u8);
            if invocation.is_some() {
                self.event(
                    &mut s,
                    "PUBLISH_CALL",
                    Some(i),
                    None,
                    None,
                    PublicationObservation {
                        attempt,
                        peer: Some(peer),
                        local,
                    },
                )?;
            }
            self.event(
                &mut s,
                kind,
                Some(i),
                code,
                None,
                PublicationObservation {
                    attempt,
                    peer: Some(peer),
                    local,
                },
            )?;
            s.calls[i].remove(&peer);
            Ok(())
        } else {
            self.event(
                &mut s,
                kind,
                Some(i),
                code,
                None,
                PublicationObservation {
                    attempt: None,
                    peer,
                    local,
                },
            )
        }
    }

    fn phase_result(&self, tx: &Id, result: &Result<Certificate>) -> Result<()> {
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        let i = self.index(&s, tx)?;
        let now = monotonic_ns()?;
        need(s.calls[i].is_empty(), Code::NotReady)?;
        if i > 0 {
            let first_call = s.first_call[i];
            // An invoked phase without a verified certificate has unknown
            // completion. Keep its unfinished attempt; never retry it as absent.
            if result.is_err() && first_call.is_some() {
                self.event(
                    &mut s,
                    "PHASE_RESULT",
                    Some(i),
                    result.as_ref().err().copied(),
                    None,
                    PublicationObservation::default(),
                )?;
                return Err(result.as_ref().err().copied().unwrap_or(Code::Unavailable));
            }
            let p = s.policy.as_mut().ok_or(Code::NotReady)?;
            // Success is the genuine verified phase result, not an intent. Its
            // observation clock is retained independently; a late result stays
            // censored under the unchanged policy. No first-wire claim is made.
            pure(p.finish_attempt(
                i,
                now,
                if result.is_ok() {
                    Some(first_call.ok_or(Code::SafetyHalt)?)
                } else {
                    None
                },
                result.as_ref().err().map(|_| "PUBLISH_PHASE_FAILED"),
            ))?;
        }
        self.event(
            &mut s,
            "PHASE_RESULT",
            Some(i),
            result.as_ref().err().copied(),
            None,
            PublicationObservation::default(),
        )
    }
    fn after_collect(&self, tx: &Id, result: &Result<()>) -> Result<()> {
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        let i = self.index(&s, tx)?;
        s.active[i] = false;
        self.event(
            &mut s,
            "COLLECTOR_RESULT",
            Some(i),
            result.as_ref().err().copied(),
            None,
            PublicationObservation::default(),
        )?;
        if i == 0 && result.is_ok() && s.warmup_done.is_none() {
            need(
                !s.warmup_cancelled && monotonic_ns()? < Self::deadline(&s, 0)?,
                Code::Unavailable,
            )?;
            let h = s.held[0].as_ref().ok_or(Code::NotReady)?;
            let pin=self.dir.json("completed-00.json",&json!({"schema":"cec-w08-node-warmup-complete-v1","context_sha256":self.context_pin,"action":0,"tx_id_hex":hex::encode(tx),"ready_sha256":h.ready_pin,"completed_mono_ns":monotonic_ns()?,"collector_code":null}))?;
            s.warmup_done = Some(pin);
        }
        Ok(())
    }
    fn close(&self, result: &Result<()>) -> Result<()> {
        let mut s = self.inner.lock().map_err(|_| Code::SafetyHalt)?;
        let now = monotonic_ns()?;
        if let Some(p) = &mut s.policy {
            pure(p.cancel_all(now.max(p.actions()[0].scheduled_ns), "RUNTIME_STOPPED"))?;
        }
        s.closed = true;
        self.dir.json("closed.json",&json!({"schema":"cec-w08-node-closed-v1","context_sha256":self.context_pin,"closed_mono_ns":now,"runtime_code":result.as_ref().err().map(|e|e.to_string()),"cleanup_scope":"RUNTIME_RETURNED_EXTERNAL_CENSUS_REQUIRED","primary_error":s.primary.map(|e|e.to_string())}))?;
        Ok(())
    }
}

fn selected(node: &Node) -> Result<Option<Arc<Gate>>> {
    if let Some(g) = INSTALLED.get() {
        g.check_node(node)?;
        Ok(Some(g.clone()))
    } else {
        Ok(None)
    }
}
pub(crate) async fn before_collect(node: &Arc<Node>, payment: &[u8]) -> Result<()> {
    if let Some(g) = selected(node)? {
        g.before_collect(node, payment).await?;
    }
    Ok(())
}
pub(crate) async fn before_publish(node: &Node, payment: &[u8], rc: &[u8]) -> Result<Vec<u8>> {
    if let Some(g) = selected(node)? {
        g.hold(node, payment, rc).await
    } else {
        Ok(rc.to_vec())
    }
}
pub(crate) fn publish_call(
    node: &Node,
    payment: &[u8],
    rc: &[u8],
    peer: u32,
    local: bool,
) -> Result<()> {
    if let Some(g) = selected(node)? {
        g.call(node, payment, rc, peer, local)?;
    }
    Ok(())
}
pub(crate) fn publish_result(
    node: &Node,
    tx: &Id,
    result: Result<()>,
    peer: u32,
    local: bool,
) -> Result<()> {
    if let Some(g) = selected(node)? {
        g.result(tx, "PUBLISH_RESULT", result.err(), Some(peer), Some(local))?;
    }
    Ok(())
}
pub(crate) fn phase_result(node: &Node, tx: &Id, result: &Result<Certificate>) -> Result<()> {
    if let Some(g) = selected(node)? {
        g.phase_result(tx, result)?;
    }
    Ok(())
}
pub(crate) fn after_collect(node: &Node, tx: &Id, result: &Result<()>) -> Result<()> {
    if let Some(g) = selected(node)? {
        g.after_collect(tx, result)?;
    }
    Ok(())
}
pub(crate) fn reject_receipt_shortcut(node: &Node, tx: &Id) -> Result<()> {
    if let Some(g) = selected(node)? {
        g.result(tx, "FAULT", Some(Code::AlreadyCheckpointed), None, None)?;
        return Err(Code::AlreadyCheckpointed);
    }
    Ok(())
}

pub(crate) struct Monitor {
    task: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for Monitor {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}
pub(crate) async fn attach(node: &Arc<Node>) -> Result<Monitor> {
    check_actual_node(node)?;
    let Some(g) = selected(node)? else {
        return Ok(Monitor { task: None });
    };
    g.dir.json("node-ready.json",&json!({"schema":"cec-w08-node-ready-v1","context_sha256":g.context_pin,"pid":std::process::id(),"process_start_ticks":files::process_start_ticks()?,"clock_name":"CLOCK_MONOTONIC","monotonic_ns":monotonic_ns()?,"pure_policy_sha256":sha(include_bytes!("../../cec-wallet/examples/concurrent_driver/release.rs"))}))?;
    let task = tokio::spawn(async move {
        loop {
            if !g.monitor_poll() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    Ok(Monitor { task: Some(task) })
}

// Distinct closed launcher context: only the ignored entry reads these variables.
// All matched roles run this same binary, but only CEC/v000 installs a Gate.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeContext {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    manifest_sha256: String,
    node_config: PathBuf,
    node_config_sha256: String,
    node_image_sha256: String,
    network_id_hex: String,
    config_hash_hex: String,
    profile_id_hex: String,
    engine_genesis_sha256_hex: String,
    transport_peer_id: String,
    kind: String,
    mode: String,
    operator_id: String,
    signer_index: u32,
    gate_context_sha256: serde_json::Value,
}
struct Launch {
    context: RuntimeContext,
    dir: Directory,
    pin: String,
    run: Directory,
}
impl Launch {
    fn open(path: &Path, pin: &str) -> Result<(Self, runtime::Config, Option<Arc<Gate>>)> {
        digest(pin)?;
        let raw = files::read_absolute(path, 16384)?;
        need(sha(&raw) == pin, Code::LocalAuthRequired)?;
        let c: RuntimeContext = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
        need(
            c.schema == "cec-w08-test-runtime-context-v1"
                && matches!(c.mode.as_str(), "cec" | "bft-control")
                && matches!(c.kind.as_str(), "real_wallet" | "consensus_only")
                && c.signer_index < 4
                && c.operator_id == format!("v{:03}", c.signer_index)
                && c.run_id.len() == 32
                && c.run_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            Code::Malformed,
        )?;
        for h in [
            &c.manifest_sha256,
            &c.node_config_sha256,
            &c.node_image_sha256,
            &c.network_id_hex,
            &c.config_hash_hex,
            &c.profile_id_hex,
            &c.engine_genesis_sha256_hex,
        ] {
            digest(h)?;
        }
        let directory = c.run_directory.join("w08-runtime").join(&c.operator_id);
        need(
            path == directory.join("context.json"),
            Code::LocalAuthRequired,
        )?;
        let run = Directory::open(&c.run_directory)?;
        Directory::open(&c.run_directory.join("w08-runtime"))?;
        let dir = Directory::open(&directory)?;
        need(
            dir.read("context.json", 16384)?.as_deref() == Some(raw.as_slice()),
            Code::LocalAuthRequired,
        )?;
        let manifest = run
            .read("manifest.json", 4 * 1024 * 1024)?
            .ok_or(Code::NotFound)?;
        need(sha(&manifest) == c.manifest_sha256, Code::WrongNetwork)?;
        let m: serde_json::Value =
            serde_json::from_slice(&manifest).map_err(|_| Code::Malformed)?;
        let sentinel = run
            .read("RUN-SENTINEL.json", 65536)?
            .ok_or(Code::NotFound)?;
        let sentinel: serde_json::Value =
            serde_json::from_slice(&sentinel).map_err(|_| Code::Malformed)?;
        for v in [&m, &sentinel] {
            need(
                v["run_id"] == c.run_id && v["canonical_path"].as_str() == c.run_directory.to_str(),
                Code::WrongNetwork,
            )?;
        }
        need(
            m["mode"] == c.mode && sentinel["schema"] == "cec-lab-run-v0",
            Code::WrongNetwork,
        )?;
        local_path(&c.node_config, &c.run_directory)?;
        let config_raw = files::read_absolute(&c.node_config, 1024 * 1024)?;
        need(sha(&config_raw) == c.node_config_sha256, Code::WrongNetwork)?;
        let config = runtime::read_config(&c.node_config)?;
        need(
            config.anchor_sync.run_id == c.run_id
                && config.config_hash_hex == c.config_hash_hex
                && config.engine_genesis_sha256_hex == c.engine_genesis_sha256_hex,
            Code::WrongNetwork,
        )?;
        for path in [
            &config.engine_genesis,
            &config.profile_dir,
            &config.database,
            &config.identity,
            &config.transport_key,
            &config.metrics_token,
            &config.anchor_sync.guard_directory,
        ] {
            local_path(path, &c.run_directory)?;
        }
        need(
            files::regular_digest(Path::new("/proc/self/exe"), 1024 * 1024 * 1024)?
                == c.node_image_sha256,
            Code::LocalAuthRequired,
        )?;
        let gate = if c.mode == "cec" && c.signer_index == 0 {
            let gate_pin = c.gate_context_sha256.as_str().ok_or(Code::Malformed)?;
            digest(gate_pin)?;
            let (gate, _) = Gate::open(
                &c.run_directory.join("w08-node-gate/v000/context.json"),
                gate_pin,
            )?;
            let g = &gate.context;
            need(
                g.run_directory == c.run_directory
                    && g.run_id == c.run_id
                    && g.manifest_sha256 == c.manifest_sha256
                    && g.node_config == c.node_config
                    && g.node_config_sha256 == c.node_config_sha256
                    && g.node_image_sha256 == c.node_image_sha256
                    && g.network_id_hex == c.network_id_hex
                    && g.config_hash_hex == c.config_hash_hex
                    && g.profile_id_hex == c.profile_id_hex
                    && g.engine_genesis_sha256_hex == c.engine_genesis_sha256_hex
                    && g.transport_peer_id == c.transport_peer_id
                    && g.kind == c.kind
                    && g.mode == c.mode
                    && g.operator_id == c.operator_id
                    && g.signer_index == c.signer_index,
                Code::WrongNetwork,
            )?;
            Some(gate)
        } else {
            need(c.gate_context_sha256.is_null(), Code::Malformed)?;
            None
        };
        Ok((
            Self {
                context: c,
                dir,
                pin: pin.to_owned(),
                run,
            },
            config,
            gate,
        ))
    }
    fn stable(&self) -> Result<()> {
        self.run.stable()?;
        self.dir.stable()?;
        need(
            self.dir
                .read("context.json", 16384)?
                .is_some_and(|b| sha(&b) == self.pin)
                && self
                    .run
                    .read("manifest.json", 4 * 1024 * 1024)?
                    .is_some_and(|b| sha(&b) == self.context.manifest_sha256)
                && sha(&files::read_absolute(
                    &self.context.node_config,
                    1024 * 1024,
                )?) == self.context.node_config_sha256,
            Code::WrongNetwork,
        )
    }
}
pub(crate) fn check_loaded(
    config: &runtime::Config,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    create: bool,
) -> Result<()> {
    let Some(l) = LAUNCH.get() else { return Ok(()) };
    l.stable()?;
    let c = &l.context;
    need(
        !create
            && config.anchor_sync.run_id == c.run_id
            && config.config_hash_hex == c.config_hash_hex
            && config.engine_genesis_sha256_hex == c.engine_genesis_sha256_hex,
        Code::WrongNetwork,
    )?;
    let ctx = genesis.ledger().context();
    let mode = genesis.ledger().descriptor().mode();
    need(
        hex::encode(ctx.network) == c.network_id_hex
            && hex::encode(ctx.config) == c.config_hash_hex
            && hex::encode(ctx.profile) == c.profile_id_hex
            && ((mode == Mode::Cec && c.mode == "cec")
                || (mode == Mode::BftControl && c.mode == "bft-control")),
        Code::WrongNetwork,
    )
}
fn check_actual_node(node: &Node) -> Result<()> {
    let Some(l) = LAUNCH.get() else { return Ok(()) };
    l.stable()?;
    let c = &l.context;
    need(
        node.run_id == c.run_id
            && node.own_peer.to_string() == c.transport_peer_id
            && node.writer.signer_index().map_err(crate::error::store)? == c.signer_index
            && hex::encode(node.context.network) == c.network_id_hex
            && hex::encode(node.context.config) == c.config_hash_hex
            && hex::encode(node.context.profile) == c.profile_id_hex,
        Code::WrongNetwork,
    )
}
fn ram_only() -> Result<()> {
    let groups = std::fs::read_to_string("/proc/self/cgroup").map_err(|_| Code::Unavailable)?;
    let relative = groups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(Code::LocalAuthRequired)?;
    need(
        relative.starts_with('/') && !relative.split('/').any(|x| x == ".."),
        Code::LocalAuthRequired,
    )?;
    let group = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    need(
        std::fs::read_to_string(group.join("memory.swap.max"))
            .map_err(|_| Code::LocalAuthRequired)?
            .trim()
            == "0"
            && std::fs::read_to_string(group.join("memory.swap.current"))
                .map_err(|_| Code::LocalAuthRequired)?
                .trim()
                == "0",
        Code::LocalAuthRequired,
    )
}
#[test]
#[ignore = "qualified W08 fresh run only; genuine unchanged runtime, no fixture invocation"]
fn native_entry() {
    fn execute() -> Result<()> {
        let args = std::env::args().skip(1).collect::<Vec<_>>();
        need(
            args == [
                "--ignored",
                "--exact",
                "w08_gate::native_entry",
                "--nocapture",
                "--test-threads=1",
            ],
            Code::LocalAuthRequired,
        )?;
        ram_only()?;
        let path = std::env::var_os("CEC_W08_NODE_CONTEXT").ok_or(Code::LocalAuthRequired)?;
        let pin =
            std::env::var("CEC_W08_NODE_CONTEXT_SHA256").map_err(|_| Code::LocalAuthRequired)?;
        let (launch, config, gate) = Launch::open(Path::new(&path), &pin)?;
        LAUNCH.set(launch).map_err(|_| Code::SafetyHalt)?;
        if let Some(g) = gate {
            INSTALLED.set(g).map_err(|_| Code::SafetyHalt)?;
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| Code::Unavailable)?;
        let result = rt.block_on(runtime::run(config, false));
        // Return of the runtime is not proof that all retained child identities
        // are gone. The existing supervisor still owns external process census.
        let closed = INSTALLED.get().map(|g| g.close(&result)).transpose();
        match result {
            Err(primary) => Err(primary),
            Ok(()) => closed.map(|_| ()),
        }
    }
    if let Err(code) = execute() {
        panic!("W08_RUNTIME_ENTRY:{code}");
    }
}
pub(crate) fn remote_publish_call(node: &Node, peer: libp2p::PeerId, body: &[u8]) -> Result<()> {
    if INSTALLED.get().is_none() {
        return Ok(());
    }
    let mut r = cec_core::wire::Reader::new(body, node.descriptor.limits().max_frame_bytes)
        .map_err(crate::error::core)?;
    let payment = r
        .bytes(node.descriptor.limits().max_frame_bytes)
        .map_err(crate::error::core)?;
    let rc = r
        .bytes(node.descriptor.limits().max_frame_bytes)
        .map_err(crate::error::core)?;
    r.finish().map_err(crate::error::core)?;
    let index = node
        .descriptor
        .members()
        .iter()
        .position(|m| m.transport_peer_id == peer)
        .ok_or(Code::WrongNetwork)?;
    publish_call(node, payment, rc, index as u32, false)
}

pub(crate) fn joins_phase_jobs(node: &Node) -> bool {
    INSTALLED.get().is_some_and(|g| g.check_node(node).is_ok())
}

/// Final acquisition admission immediately before the ordinary Reserve API.
/// A started proof/write may finish late; its result and locks are retained.
pub(crate) fn acquire_call(node: &Node, payment: &[u8]) -> Result<()> {
    let Some(g) = selected(node)? else {
        return Ok(());
    };
    g.poll()?;
    let s = g.inner.lock().map_err(|_| Code::SafetyHalt)?;
    Gate::check_live(&s)?;
    let i = g.index(&s, &cec_crypto::transaction_id(payment))?;
    need(
        s.active[i]
            && !s.cancelled[i]
            && !s.warmup_cancelled
            && monotonic_ns()? < Gate::deadline(&s, i)?,
        Code::Unavailable,
    )
}
pub(crate) fn remote_reserve_call(node: &Node, body: &[u8]) -> Result<()> {
    if INSTALLED.get().is_none() {
        return Ok(());
    }
    let mut r = cec_core::wire::Reader::new(body, node.descriptor.limits().max_frame_bytes)
        .map_err(crate::error::core)?;
    let payment = r
        .bytes(node.descriptor.limits().max_frame_bytes)
        .map_err(crate::error::core)?;
    r.finish().map_err(crate::error::core)?;
    acquire_call(node, payment)
}
