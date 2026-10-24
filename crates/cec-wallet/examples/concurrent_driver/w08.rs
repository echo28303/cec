//! Fixed W08 caller. Node owns CEC hold policy; BFT retains prepared bytes here.
//! No wire timestamp, synthetic certificate, input unlock or native verdict.
use super::*;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd};

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum IntentKind {
    Offer,
    Enrollment,
    Release,
    CancelAll,
    Settled,
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Observation {
    Intent {
        action: Option<usize>,
        operation: IntentKind,
        sha256: String,
    },
    Persisted {
        action: Option<usize>,
        operation: IntentKind,
        sha256: String,
        monotonic_ns: u64,
    },
    Node {
        sha256: String,
        event: Box<NodeEvent>,
    },
    Granted {
        slot: Slot,
    },
    ReadyObserved {
        ready: Ready,
        sha256: String,
    },
    EnrolledObserved {
        enrolled: Enrolled,
        sha256: String,
    },
    Work {
        action: usize,
        started: bool,
        monotonic_ns: u64,
    },
    Policy {
        monotonic_ns: u64,
        occupancy: usize,
        held: usize,
        ready_waiting: usize,
        actions: Vec<Value>,
    },
    Closeout {
        actual_local_work_inflight: bool,
        node_process_closeout_required: bool,
        unresolved_node_calls: usize,
    },
    RecipientCloseout {
        received: BTreeSet<usize>,
        late_nonactivated: BTreeSet<usize>,
        activated: BTreeSet<usize>,
        terminal: BTreeSet<usize>,
    },
    CleanupError {
        code: &'static str,
    },
}
impl Observation {
    pub(super) fn permitted(&self, role: Role) -> bool {
        match self {
            Self::Intent {
                operation: IntentKind::Offer,
                ..
            }
            | Self::Persisted {
                operation: IntentKind::Offer,
                ..
            } => role == Role::Scheduler,
            Self::RecipientCloseout { .. } => role == Role::Recipient,
            _ => role == Role::Issuer,
        }
    }
    pub(super) fn validate(&self) -> Result<()> {
        match self {
            Self::Intent { action, sha256, .. } | Self::Persisted { action, sha256, .. } => {
                require(
                    action.is_none_or(|i| i <= release::COUNT) && ident(sha256).is_ok(),
                    "W08_INTENT_SHAPE",
                )
            }
            Self::Node { sha256, event } => {
                require(ident(sha256).is_ok(), "W08_EVENT_HASH")?;
                event.validate()
            }
            Self::Granted { slot } => require(
                slot.action <= release::COUNT && slot.admitted_mono_ns < slot.deadline_mono_ns,
                "W08_SLOT_PROJECTION",
            ),
            Self::ReadyObserved { ready, sha256 } => require(
                ready.action <= release::COUNT && ident(sha256).is_ok(),
                "W08_READY_PROJECTION",
            ),
            Self::EnrolledObserved { enrolled, sha256 } => require(
                enrolled.action <= release::COUNT && ident(sha256).is_ok(),
                "W08_ENROLLED_PROJECTION",
            ),
            Self::Work { action, .. } => {
                require((1..=release::COUNT).contains(action), "W08_WORK_INDEX")
            }
            Self::Policy {
                occupancy,
                held,
                ready_waiting,
                actions,
                ..
            } => require(
                *occupancy <= release::CAPACITY
                    && held + ready_waiting <= *occupancy
                    && actions.len() == release::COUNT,
                "W08_POLICY_CENSUS",
            ),
            Self::Closeout {
                actual_local_work_inflight,
                unresolved_node_calls,
                ..
            } => require(
                !actual_local_work_inflight && *unresolved_node_calls <= 1024,
                "W08_LOCAL_CLOSEOUT",
            ),
            Self::RecipientCloseout {
                received,
                late_nonactivated,
                activated,
                terminal,
            } => require(
                received.iter().all(|i| (1..=release::COUNT).contains(i))
                    && late_nonactivated.is_disjoint(activated)
                    && *received == late_nonactivated.union(activated).copied().collect()
                    && activated == terminal,
                "W08_RECIPIENT_PARTITION",
            ),
            Self::CleanupError { code } => require(!code.is_empty(), "W08_CLEANUP_CODE"),
        }
    }
}

#[derive(Deserialize)]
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
    kind: Kind,
    mode: String,
    operator_id: String,
    signer_index: usize,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NodeReady {
    schema: String,
    context_sha256: String,
    pid: u32,
    process_start_ticks: u64,
    clock_name: String,
    monotonic_ns: u64,
    pure_policy_sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Slot {
    schema: String,
    context_sha256: String,
    action: usize,
    scheduled_mono_ns: u64,
    deadline_mono_ns: u64,
    admitted_mono_ns: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrolled {
    schema: String,
    context_sha256: String,
    action: usize,
    tx_id_hex: String,
    payment_sha256: String,
    enrollment_sha256: String,
    enrolled_mono_ns: u64,
    scheduled_mono_ns: u64,
    deadline_mono_ns: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ready {
    schema: String,
    context_sha256: String,
    action: usize,
    tx_id_hex: String,
    payment_sha256: String,
    rc_sha256: String,
    publication_body_sha256: String,
    ready_mono_ns: u64,
    target_mono_ns: u64,
    deadline_mono_ns: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WarmComplete {
    schema: String,
    context_sha256: String,
    action: usize,
    tx_id_hex: String,
    ready_sha256: String,
    completed_mono_ns: u64,
    #[serde(deserialize_with = "present_nullable")]
    collector_code: Option<String>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Started {
    schema: String,
    context_sha256: String,
    setup_sha256: String,
    warmup_complete_sha256: String,
    started_mono_ns: u64,
    arrival_start_mono_ns: u64,
    arrival_end_mono_ns: u64,
    drain_deadline_mono_ns: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeEvent {
    schema: String,
    context_sha256: String,
    sequence: usize,
    #[serde(deserialize_with = "present_nullable")]
    action: Option<usize>,
    #[serde(deserialize_with = "present_nullable")]
    tx_id_hex: Option<String>,
    kind: String,
    monotonic_ns: u64,
    #[serde(deserialize_with = "present_nullable")]
    invocation_mono_ns: Option<u64>,
    #[serde(deserialize_with = "present_nullable")]
    phase_attempt: Option<usize>,
    #[serde(deserialize_with = "present_nullable")]
    peer_index: Option<usize>,
    #[serde(deserialize_with = "present_nullable")]
    local: Option<bool>,
    #[serde(deserialize_with = "present_nullable")]
    code: Option<String>,
    #[serde(deserialize_with = "present_nullable")]
    action_phase: Option<String>,
    #[serde(deserialize_with = "present_nullable")]
    reference_sha256: Option<String>,
    #[serde(deserialize_with = "present_nullable")]
    slot_occupancy: Option<usize>,
    #[serde(deserialize_with = "present_nullable")]
    ready_waiting: Option<usize>,
    #[serde(deserialize_with = "present_nullable")]
    held: Option<usize>,
}
fn present_nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(deserializer)
}
impl NodeEvent {
    fn validate(&self) -> Result<()> {
        require(
            self.schema == "cec-w08-node-event-v1"
                && ident(&self.context_sha256).is_ok()
                && self.sequence < 1024
                && self.action.is_none_or(|i| i <= release::COUNT)
                && self.tx_id_hex.as_ref().is_none_or(|v| ident(v).is_ok())
                && self
                    .reference_sha256
                    .as_ref()
                    .is_none_or(|v| ident(v).is_ok())
                && self.slot_occupancy.is_none_or(|v| v <= release::CAPACITY)
                && self.ready_waiting.is_none_or(|v| v <= release::CAPACITY)
                && self.held.is_none_or(|v| v <= release::CAPACITY)
                && self.invocation_mono_ns.is_none_or(|v| {
                    v <= self.monotonic_ns
                        && matches!(self.kind.as_str(), "PUBLISH_CALL" | "PUBLISH_RESULT")
                })
                && self.code.as_ref().is_none_or(|v| {
                    v.len() <= 128
                        && v.bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                })
                && matches!(
                    self.kind.as_str(),
                    "ADMITTED"
                        | "ENROLLED"
                        | "READY"
                        | "RELEASE_REQUEST"
                        | "PUBLISH_INTENT"
                        | "PUBLISH_CALL"
                        | "PUBLISH_RESULT"
                        | "PHASE_RESULT"
                        | "COLLECTOR_START"
                        | "COLLECTOR_RESULT"
                        | "EXPIRED"
                        | "CANCELLED"
                        | "SETTLED"
                        | "FAULT"
                )
                && self.action_phase.as_deref().is_none_or(|v| {
                    matches!(
                        v,
                        "scheduled"
                            | "queued"
                            | "acquiring"
                            | "ready_waiting"
                            | "held"
                            | "dispatching"
                            | "released"
                            | "expired"
                            | "cancelled"
                    )
                }),
            "W08_NODE_EVENT",
        )
    }
}

// Directory identity is held across every read and atomic create-only publish.
struct Directory {
    path: PathBuf,
    held: File,
    device: u64,
    inode: u64,
}
impl Directory {
    fn open(path: PathBuf, run: &Path) -> Result<Self> {
        inside(run, &path, true)?;
        private_metadata(&path, true)?;
        let held = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&path),
            "W08_DIRECTORY",
        )?;
        let m = checked(held.metadata(), "W08_DIRECTORY")?;
        require(m.mode() & 0o777 == 0o700, "W08_DIRECTORY_MODE")?;
        Ok(Self {
            path,
            device: m.dev(),
            inode: m.ino(),
            held,
        })
    }
    fn stable(&self) -> Result<()> {
        let m = checked(fs::symlink_metadata(&self.path), "W08_DIRECTORY")?;
        require(
            m.is_dir()
                && m.dev() == self.device
                && m.ino() == self.inode
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o777 == 0o700,
            "W08_DIRECTORY_CHANGED",
        )
    }
    fn name(name: &str) -> Result<CString> {
        require(
            !name.is_empty()
                && !matches!(name, "." | "..")
                && name.len() <= 80
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')),
            "W08_FILENAME",
        )?;
        checked(CString::new(name), "W08_FILENAME")
    }
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.stable()?;
        let name = Self::name(name)?;
        let fd = unsafe {
            libc::openat(
                self.held.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            return if e.kind() == std::io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(Failure("W08_READ"))
            };
        }
        // SAFETY: openat returned this owned descriptor; File is its sole owner.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let m = checked(file.metadata(), "W08_READ")?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o077 == 0
                && m.len() > 0
                && m.len() <= release::MAX_BYTES as u64,
            "W08_PRIVATE_FILE",
        )?;
        let mut raw = Vec::new();
        checked(
            (&mut file)
                .take(release::MAX_BYTES as u64 + 1)
                .read_to_end(&mut raw),
            "W08_READ",
        )?;
        let after = checked(file.metadata(), "W08_READ")?;
        let current = checked(
            fs::symlink_metadata(
                self.path
                    .join(name.to_str().map_err(|_| Failure("W08_FILENAME"))?),
            ),
            "W08_READ",
        )?;
        let identity = |s: &fs::Metadata| {
            (
                s.dev(),
                s.ino(),
                s.len(),
                s.mtime(),
                s.mtime_nsec(),
                s.ctime(),
                s.ctime_nsec(),
            )
        };
        require(
            raw.len() == m.len() as usize
                && identity(&m) == identity(&after)
                && identity(&m) == identity(&current),
            "W08_FILE_CHANGED",
        )?;
        self.stable()?;
        Ok(Some(raw))
    }
    fn json<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<(T, String)>> {
        self.read(name)?
            .map(|raw| {
                Ok((
                    checked(serde_json::from_slice(&raw), "W08_CLOSED_RECORD")?,
                    sha(&raw),
                ))
            })
            .transpose()
    }
    fn create(&self, name: &str, raw: &[u8]) -> Result<()> {
        require(
            !raw.is_empty() && raw.len() <= release::MAX_BYTES,
            "W08_WRITE_BOUND",
        )?;
        self.stable()?;
        let final_name = Self::name(name)?;
        let temporary = Self::name(&format!(".driver-{name}.next"))?;
        let fd = unsafe {
            libc::openat(
                self.held.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        require(fd >= 0, "W08_CREATE_ONLY")?;
        let mut file = unsafe { File::from_raw_fd(fd) };
        checked(file.write_all(raw), "W08_WRITE")?;
        checked(file.sync_all(), "W08_SYNC")?;
        self.stable()?;
        require(
            unsafe {
                libc::renameat2(
                    self.held.as_raw_fd(),
                    temporary.as_ptr(),
                    self.held.as_raw_fd(),
                    final_name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == 0,
            "W08_CREATE_ONLY",
        )?;
        checked(self.held.sync_all(), "W08_SYNC")?;
        require(self.read(name)?.as_deref() == Some(raw), "W08_READBACK")
    }
}

pub(super) struct Gate {
    node: Option<Directory>,
    context_hash: Option<String>,
    bridge: ClockBridge,
    node_ready: Option<NodeReady>,
}
pub(super) struct Session {
    gate: Gate,
    epoch: u64,
    started: Option<Started>,
}
fn encoded(v: &impl Serialize) -> Result<Vec<u8>> {
    checked(serde_json::to_vec_pretty(v), "W08_ENCODING")
}
fn lower(bridge: &ClockBridge, absolute: u64) -> Result<u64> {
    absolute
        .checked_sub(bridge.monotonic_after_ns)
        .and_then(|v| v.checked_add(bridge.rust_relative_marker_ns))
        .ok_or(Failure("W08_CLOCK_RANGE"))
}
fn upper(bridge: &ClockBridge, absolute: u64) -> Result<u64> {
    absolute
        .checked_sub(bridge.monotonic_before_ns)
        .and_then(|v| v.checked_add(bridge.rust_relative_marker_ns))
        .ok_or(Failure("W08_CLOCK_RANGE"))
}
fn scheduled_mono(epoch: u64, index: usize) -> Result<u64> {
    require((1..=release::COUNT).contains(&index), "W08_ACTION_INDEX")?;
    epoch
        .checked_add((index as u64 - 1) * release::SPACING_NS)
        .ok_or(Failure("CLOCK_BOUND"))
}
fn action_deadline_mono(epoch: u64, index: usize) -> Result<u64> {
    scheduled_mono(epoch, index)?
        .checked_add(release::ACTION_NS)
        .ok_or(Failure("CLOCK_BOUND"))
}
fn wait<T>(until: u64, mut read: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    loop {
        if let Some(value) = read()? {
            return Ok(value);
        }
        require(monotonic_ns()? < until, "W08_RENDEZVOUS_TIMEOUT")?;
        thread::sleep(TICK);
    }
}
fn manifest_network_identity(manifest: &Value, network: &Id) -> Result<()> {
    require(
        field(manifest, "network_id_hex")? == hex::encode(network),
        "W08_NETWORK_IDENTITY_MISMATCH",
    )
}

impl Gate {
    pub(super) fn open(run: &Run, plan: &ConcurrentPlan, origin: Instant) -> Result<Self> {
        manifest_network_identity(&run.manifest, &run.genesis.ledger().context().network)?;
        let bridge = ClockBridge::capture(origin)?;
        if run.genesis.ledger().descriptor().mode() == Mode::BftControl {
            return Ok(Self {
                node: None,
                context_hash: None,
                bridge,
                node_ready: None,
            });
        }
        let dir = Directory::open(
            run.plan.run_directory.join("w08-node-gate/v000"),
            &run.plan.run_directory,
        )?;
        let (context, context_hash): (Context, String) = dir
            .json("context.json")?
            .ok_or(Failure("W08_CONTEXT_REQUIRED"))?;
        require(
            context.schema == "cec-w08-node-gate-context-v1"
                && context.run_directory == run.plan.run_directory
                && context.run_id == run.plan.run_id
                && context.manifest_sha256 == run.plan.run_manifest_sha256
                && context.config_hash_hex == field(&run.manifest, "config_hash_hex")?
                && context.network_id_hex == field(&run.manifest, "network_id_hex")?
                && context.profile_id_hex == field(&run.manifest, "profile_id_hex")?
                && context.engine_genesis_sha256_hex
                    == field(&run.manifest, "engine_genesis_sha256")?
                && context.node_image_sha256 == field(&run.manifest["binaries"]["node"], "sha256")?
                && context.kind == plan.kind
                && context.mode == "cec"
                && context.operator_id == "v000"
                && context.signer_index == 0
                && !context.transport_peer_id.is_empty()
                && context.transport_peer_id.len() <= 128,
            "W08_CONTEXT_JOIN",
        )?;
        pinned_file(&run.plan.run_directory, &run.manifest, &context.node_config)?;
        require(
            file_hash(&context.node_config)? == context.node_config_sha256,
            "W08_NODE_CONFIG_PIN",
        )?;
        let node_config: Value = checked(
            serde_json::from_slice(&read(&context.node_config, MAX_CONFIG, true)?),
            "W08_NODE_CONFIG",
        )?;
        let collector_api: SocketAddr = checked(
            field(&node_config, "api_address")?.parse(),
            "W08_COLLECTOR_API",
        )?;
        require(
            run.plan
                .actions
                .iter()
                .all(|action| run.configs[&action.sender_config].api_address == collector_api),
            "W08_WRONG_COLLECTOR_ENDPOINT",
        )?;
        let (ready, _): (NodeReady, String) = wait(
            monotonic_ns()?
                .checked_add(30_000_000_000)
                .ok_or(Failure("CLOCK_BOUND"))?,
            || dir.json("node-ready.json"),
        )?;
        require(
            ready.schema == "cec-w08-node-ready-v1"
                && ready.context_sha256 == context_hash
                && ready.clock_name == "CLOCK_MONOTONIC"
                && ready.pure_policy_sha256 == sha(include_bytes!("release.rs"))
                && ready.pid > 0
                && ready.process_start_ticks > 0
                && ready.monotonic_ns <= monotonic_ns()?,
            "W08_NODE_READY",
        )?;
        require(
            checked(
                fs::metadata(format!("/proc/{}/ns/time", ready.pid)),
                "W08_CLOCK_NAMESPACE",
            )?
            .ino()
                == bridge.time_namespace_inode,
            "W08_CLOCK_NAMESPACE",
        )?;
        let process = checked(
            fs::read_to_string(format!("/proc/{}/stat", ready.pid)),
            "W08_PROCESS_IDENTITY",
        )?;
        let fields = process
            .rsplit_once(')')
            .ok_or(Failure("W08_PROCESS_IDENTITY"))?
            .1
            .split_whitespace()
            .collect::<Vec<_>>();
        require(
            fields.get(19).and_then(|v| v.parse::<u64>().ok()) == Some(ready.process_start_ticks),
            "W08_PROCESS_IDENTITY",
        )?;
        Ok(Self {
            node: Some(dir),
            context_hash: Some(context_hash),
            bridge,
            node_ready: Some(ready),
        })
    }
    fn value(&self, schema: &str, action: Option<usize>) -> Value {
        let mut value = json!({"schema":schema,"context_sha256":self.context_hash});
        if let Some(index) = action {
            value["action"] = json!(index)
        }
        value
    }
    fn write(&self, name: &str, value: &Value) -> Result<String> {
        let raw = encoded(value)?;
        self.node
            .as_ref()
            .ok_or(Failure("W08_CEC_GATE_REQUIRED"))?
            .create(name, &raw)?;
        Ok(sha(&raw))
    }
    fn journal_write(
        &self,
        j: &mut Journal<'_>,
        kind: IntentKind,
        index: Option<usize>,
        name: &str,
        value: Value,
    ) -> Result<()> {
        let digest = sha(&encoded(&value)?);
        j.emit(Event::W08 {
            observation: Observation::Intent {
                action: index,
                operation: kind,
                sha256: digest.clone(),
            },
        })?;
        require(self.write(name, &value)? == digest, "W08_INTENT_BYTES")?;
        j.emit(Event::W08 {
            observation: Observation::Persisted {
                action: index,
                operation: kind,
                sha256: digest,
                monotonic_ns: monotonic_ns()?,
            },
        })
    }
    fn offer(&self, index: usize, j: Option<&mut Journal<'_>>) -> Result<()> {
        if self.node.is_none() {
            return Ok(());
        }
        let value = self.value("cec-w08-node-offer-v1", Some(index));
        let name = format!("offer-{index:02}.json");
        if let Some(j) = j {
            self.journal_write(j, IntentKind::Offer, Some(index), &name, value)
        } else {
            self.write(&name, &value).map(|_| ())
        }
    }
    fn slot(&self, index: usize) -> Result<Option<Slot>> {
        let Some(dir) = &self.node else {
            return Ok(None);
        };
        dir.json::<Slot>(&format!("slot-{index:02}.json"))?
            .map(|(slot, _)| {
                require(
                    slot.schema == "cec-w08-node-slot-v1"
                        && Some(&slot.context_sha256) == self.context_hash.as_ref()
                        && slot.action == index
                        && slot.scheduled_mono_ns <= slot.admitted_mono_ns
                        && slot.admitted_mono_ns < slot.deadline_mono_ns
                        && slot.deadline_mono_ns
                            == slot
                                .scheduled_mono_ns
                                .checked_add(ACTION_NS)
                                .ok_or(Failure("CLOCK_BOUND"))?,
                    "W08_SLOT",
                )?;
                Ok(slot)
            })
            .transpose()
    }
    fn enroll(
        &self,
        payment: &Pending,
        slot: &Slot,
        mut journal: Option<&mut Journal<'_>>,
    ) -> Result<()> {
        let Some(dir) = &self.node else { return Ok(()) };
        let mut value = self.value("cec-w08-node-action-v1", Some(payment.index));
        value["tx_id_hex"] = json!(hex::encode(payment.tx));
        value["payment_sha256"] = json!(sha(&payment.bytes));
        let digest = sha(&encoded(&value)?);
        let name = format!("action-{:02}.json", payment.index);
        if let Some(j) = journal.as_mut() {
            self.journal_write(j, IntentKind::Enrollment, Some(payment.index), &name, value)?
        } else {
            self.write(&name, &value)?;
        }
        let (enrolled, pin): (Enrolled, String) = wait(slot.deadline_mono_ns, || {
            dir.json(&format!("enrolled-{:02}.json", payment.index))
        })?;
        require(
            enrolled.schema == "cec-w08-node-enrolled-v1"
                && Some(&enrolled.context_sha256) == self.context_hash.as_ref()
                && enrolled.action == payment.index
                && enrolled.tx_id_hex == hex::encode(payment.tx)
                && enrolled.payment_sha256 == sha(&payment.bytes)
                && enrolled.enrollment_sha256 == digest
                && enrolled.scheduled_mono_ns == slot.scheduled_mono_ns
                && enrolled.deadline_mono_ns == slot.deadline_mono_ns
                && enrolled.enrolled_mono_ns >= slot.admitted_mono_ns
                && enrolled.enrolled_mono_ns < slot.deadline_mono_ns,
            "W08_ENROLLMENT_JOIN",
        )?;
        if let Some(j) = journal {
            j.emit(Event::W08 {
                observation: Observation::EnrolledObserved {
                    enrolled,
                    sha256: pin,
                },
            })?;
        }
        Ok(())
    }
    pub(super) fn cancel_all(&self) -> Result<()> {
        if let Some(dir) = &self.node {
            let mut value = self.value("cec-w08-node-cancel-all-v1", None);
            value["reason"] = json!("driver_cleanup");
            let raw = encoded(&value)?;
            if let Some(old) = dir.read("cancel-all.json")? {
                require(old == raw, "W08_CANCEL_CHANGED")?
            } else {
                dir.create("cancel-all.json", &raw)?
            }
        }
        Ok(())
    }
    fn cancel_recorded(&self, journal: &mut Journal<'_>) -> Result<()> {
        let Some(dir) = &self.node else { return Ok(()) };
        let mut value = self.value("cec-w08-node-cancel-all-v1", None);
        value["reason"] = json!("driver_cleanup");
        if let Some(old) = dir.read("cancel-all.json")? {
            require(old == encoded(&value)?, "W08_CANCEL_CHANGED")
        } else {
            self.journal_write(
                journal,
                IntentKind::CancelAll,
                None,
                "cancel-all.json",
                value,
            )
        }
    }
    fn settled(&self, index: usize, journal: &mut Journal<'_>) -> Result<()> {
        let Some(dir) = &self.node else { return Ok(()) };
        let mut value = self.value("cec-w08-node-settled-v1", Some(index));
        value["reason"] = json!("acquisition_joined");
        let name = format!("settled-{index:02}.json");
        let bytes = encoded(&value)?;
        if let Some(old) = dir.read(&name)? {
            require(old == bytes, "W08_SETTLED_CHANGED")
        } else {
            self.journal_write(journal, IntentKind::Settled, Some(index), &name, value)
        }
    }
    fn started(&self, writer: &Writer) -> Result<Option<Started>> {
        if let Some(dir) = &self.node {
            let (warm, warm_hash): (WarmComplete, String) = dir
                .json("completed-00.json")?
                .ok_or(Failure("W08_WARMUP_NOT_COMPLETE"))?;
            require(
                warm.schema == "cec-w08-node-warmup-complete-v1"
                    && Some(&warm.context_sha256) == self.context_hash.as_ref()
                    && warm.action == 0
                    && warm.collector_code.is_none()
                    && ident(&warm.tx_id_hex).is_ok()
                    && ident(&warm.ready_sha256).is_ok()
                    && warm.completed_mono_ns <= monotonic_ns()?,
                "W08_WARMUP_COMPLETE",
            )?;
            let setup = sha(&read(
                &writer.directory.join("setup/trace.json"),
                MAX_TRACE,
                true,
            )?);
            let mut value = self.value("cec-w08-node-arm-v1", None);
            value["warmup_complete_sha256"] = json!(warm_hash);
            value["setup_sha256"] = json!(setup);
            self.write("arm.json", &value)?;
            let (started, _): (Started, String) = wait(
                monotonic_ns()?
                    .checked_add(30_000_000_000)
                    .ok_or(Failure("CLOCK_BOUND"))?,
                || dir.json("started.json"),
            )?;
            require(
                started.schema == "cec-w08-node-started-v1"
                    && Some(&started.context_sha256) == self.context_hash.as_ref()
                    && started.setup_sha256 == setup
                    && started.warmup_complete_sha256 == warm_hash
                    && started.arrival_start_mono_ns
                        == started
                            .started_mono_ns
                            .checked_add(100_000_000)
                            .ok_or(Failure("CLOCK_BOUND"))?
                    && started.arrival_end_mono_ns
                        == started
                            .arrival_start_mono_ns
                            .checked_add(release::OFFERED_NS)
                            .ok_or(Failure("CLOCK_BOUND"))?
                    && started.drain_deadline_mono_ns
                        == started
                            .arrival_end_mono_ns
                            .checked_add(release::DRAIN_NS)
                            .ok_or(Failure("CLOCK_BOUND"))?,
                "W08_NODE_EPOCH",
            )?;
            Ok(Some(started))
        } else {
            Ok(None)
        }
    }
    pub(super) fn arm(self, writer: &Writer, _origin: Instant) -> Result<Session> {
        let started = match self.started(writer) {
            Ok(value) => value,
            Err(error) => {
                let cleanup = self.cancel_all().err();
                let evidence = save_json(
                    &writer.directory,
                    "failure.json",
                    &json!({"schema":"cec-concurrent-load-failure-v1",
                    "state":"FAIL","phase":"w08_arm","code":error.0,"cleanup_error":cleanup.map(|e|e.0)}),
                );
                // Preserve the arm failure; a failed durable write never authorizes execution.
                let _ = evidence;
                return Err(error);
            }
        };
        let epoch = match &started {
            Some(value) => value.arrival_start_mono_ns,
            None => monotonic_ns()?
                .checked_add(100_000_000)
                .ok_or(Failure("CLOCK_BOUND"))?,
        };
        Ok(Session {
            epoch,
            gate: self,
            started,
        })
    }
}
impl Session {
    pub(super) fn window(&self, plan: &ConcurrentPlan) -> Result<Window> {
        let mut window = Window::from_plan(upper(&self.gate.bridge, self.epoch)?, plan)?;
        let end = self
            .epoch
            .checked_add(release::OFFERED_NS)
            .ok_or(Failure("CLOCK_BOUND"))?;
        window.end = lower(&self.gate.bridge, end)?;
        window.stop = lower(
            &self.gate.bridge,
            end.checked_add(release::DRAIN_NS)
                .ok_or(Failure("CLOCK_BOUND"))?,
        )?;
        window.deadline_skew_ns = self.gate.bridge.bracket_width_ns;
        Ok(window)
    }
    pub(super) fn context(&self) -> Value {
        json!({"schema":"cec-w08-driver-context-v1","node_context_sha256":self.gate.context_hash,
        "node_ready":self.gate.node_ready,"node_started":self.started,"clock_bridge":self.gate.bridge,"arrival_start_mono_ns":self.epoch,
        "authority":if self.gate.node.is_some(){"CEC_NODE_PURE_POLICY"}else{"BFT_DRIVER_PURE_POLICY"},
        "slot_capacity":release::CAPACITY,"hold_ns":release::HOLD_NS,"max_attempts":release::MAX_ATTEMPTS,
        "slot_occupancy_is_actual_work_stopped":false,"dispatch_boundary":"ordinary request invocation, not first wire byte"})
    }
}

struct Preparation {
    payment: Result<Pending>,
    record: Value,
}
fn prepare(
    run: &Run,
    index: usize,
    origin: Instant,
    deadline: u64,
    history_deadline: Instant,
) -> Result<Preparation> {
    let started = ns(origin);
    let mut scan = CommandTimings::new(origin);
    let mut timings = cec_wallet::WalletTimings::new(origin);
    let result = (|| -> Result<Pending> {
        require(monotonic_ns()? < deadline, "W08_PREPARATION_DEADLINE")?;
        run.stable_inputs(index)?;
        let action = &run.plan.actions[index];
        let config = &run.configs[&action.sender_config];
        let outcome = current_wallet_command::run_with_timings_history_retry(
            &args("scan", &action.sender_config, None, None)?,
            &mut scan,
            history_deadline,
        );
        let (verified, _lock) = history(
            config,
            &run.genesis,
            height(&checked(outcome, "W08_SIGNED_SCAN")?)?,
        )?;
        require(monotonic_ns()? < deadline, "W08_PREPARATION_DEADLINE")?;
        let mut wallet = checked(Wallet::open(&config.configuration_path), "W08_WALLET_OPEN")?;
        verified.scan(&mut wallet, &run.genesis)?;
        require(
            checked(wallet.pending_ids(), "CURRENT_PENDING_READ")?.is_empty(),
            "W08_PREEXISTING_PENDING",
        )?;
        require(monotonic_ns()? < deadline, "W08_PREPARATION_DEADLINE")?;
        let submission = checked(
            wallet.prepare_payment_with_timings(
                &run.genesis.crypto(),
                &run.requests[index],
                &mut timings,
            ),
            "W08_NATIVE_PREPARATION",
        )?;
        let bytes = submission.bytes().to_vec();
        let tx = *submission.tx_id();
        let ledger = verified.ledger(&run.genesis);
        checked(
            run.genesis.crypto().verify_payment(
                &bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "W08_NATIVE_PAYMENT_VALIDATION",
        )?;
        drop(wallet);
        require(
            original_payment(config, &tx)? == bytes && cec_crypto::transaction_id(&bytes) == tx,
            "W08_DURABLE_PAYMENT",
        )?;
        Ok(Pending { index, tx, bytes })
    })();
    let record = json!({"schema":"cec-w08-native-preparation-observation-v1","action":index,
        "scope":"genuine wallet preparation and signed scan, not a CLI send or HTTP submission",
        "started_ns":started,"finished_ns":ns(origin),"scan":checked(scan.public_json(),"SAFE_TIMING_ENCODING")?,
        "offsets_ns":checked(timings.public_json(),"SAFE_TIMING_ENCODING")?["offsets_ns"],
        "tx_id_hex":timings.tx_id().map(hex::encode),"error":result.as_ref().err().map(|e|e.0)});
    Ok(Preparation {
        payment: result,
        record,
    })
}

fn authentic_ready(
    gate: &Gate,
    run: &Run,
    payment: &Pending,
    slot: &Slot,
) -> Result<Option<(Ready, String)>> {
    let Some(dir) = &gate.node else {
        return Ok(None);
    };
    let Some((ready, pin)) = dir.json::<Ready>(&format!("ready-{:02}.json", payment.index))? else {
        return Ok(None);
    };
    require(
        ready.schema == "cec-w08-node-ready-action-v1"
            && Some(&ready.context_sha256) == gate.context_hash.as_ref()
            && ready.action == payment.index
            && ready.tx_id_hex == hex::encode(payment.tx)
            && ready.payment_sha256 == sha(&payment.bytes)
            && ready.deadline_mono_ns == slot.deadline_mono_ns
            && ready.ready_mono_ns >= slot.admitted_mono_ns
            && ready.target_mono_ns
                == ready
                    .ready_mono_ns
                    .checked_add(if payment.index == 0 {
                        0
                    } else {
                        release::HOLD_NS
                    })
                    .ok_or(Failure("CLOCK_BOUND"))?,
        "W08_READY_JOIN",
    )?;
    let bytes = dir
        .read(&format!("payment-{:02}.bin", payment.index))?
        .ok_or(Failure("W08_PAYMENT_MISSING"))?;
    let rc = dir
        .read(&format!("rc-{:02}.bin", payment.index))?
        .ok_or(Failure("W08_RC_MISSING"))?;
    let publication = dir
        .read(&format!("publish-{:02}.bin", payment.index))?
        .ok_or(Failure("W08_PUBLICATION_MISSING"))?;
    require(
        bytes == payment.bytes
            && sha(&rc) == ready.rc_sha256
            && sha(&publication) == ready.publication_body_sha256,
        "W08_READY_ARTIFACTS",
    )?;
    let ledger = run.genesis.ledger();
    let certificate = checked(
        Certificate::decode(&rc, ledger.descriptor().roster()),
        "W08_RC_DECODE",
    )?;
    let verified = checked(
        certificate.verify(&ledger.context(), ledger.descriptor().roster()),
        "W08_RC_VERIFY",
    )?;
    require(
        verified.tx_id() == payment.tx && verified.phase() == Phase::Reserve,
        "W08_RC_IDENTITY",
    )?;
    Ok(Some((ready, pin)))
}

fn warmup_invocation(values: &[String], attempt: usize) -> CommandInvocation<'_> {
    CommandInvocation {
        name: "retry",
        values,
        initial_submission: attempt == 0,
    }
}

pub(super) fn warmup(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    gate: &Gate,
) -> Result<()> {
    // The slot grant precedes proof generation. No unknown transaction is auto-submitted.
    trace
        .setup_commands
        .push(json!({"kind":"w08_warmup_offer_intent","recorded_ns":ns(origin)}));
    writer.save(trace)?;
    gate.offer(0, None)?;
    let slot = if gate.node.is_some() {
        wait(
            monotonic_ns()?
                .checked_add(30_000_000_000)
                .ok_or(Failure("CLOCK_BOUND"))?,
            || gate.slot(0),
        )?
    } else {
        let now = monotonic_ns()?;
        Slot {
            schema: "cec-w08-driver-warmup-slot-v1".into(),
            context_sha256: String::new(),
            action: 0,
            scheduled_mono_ns: now,
            admitted_mono_ns: now,
            deadline_mono_ns: now.checked_add(ACTION_NS).ok_or(Failure("CLOCK_BOUND"))?,
        }
    };
    trace.actions[0].deadline_ns = Some(lower(&gate.bridge, slot.deadline_mono_ns)?);
    trace
        .setup_commands
        .push(json!({"kind":"w08_warmup_slot","slot":slot}));
    writer.save(trace)?;
    let history_deadline = origin
        .checked_add(Duration::from_nanos(lower(
            &gate.bridge,
            slot.deadline_mono_ns,
        )?))
        .ok_or(Failure("CLOCK_BOUND"))?;
    let prepared = prepare(run, 0, origin, slot.deadline_mono_ns, history_deadline)?;
    trace.actions[0].commands.push(prepared.record);
    writer.save(trace)?;
    let payment = prepared.payment?;
    trace.actions[0].tx_id_hex = Some(hex::encode(payment.tx));
    trace.actions[0].artifact_bytes.payment = Some(payment.bytes.len());
    trace.actions[0]
        .artifact_sha256
        .insert("payment", sha(&payment.bytes));
    writer.save(trace)?;
    trace.actions[0].remaining(origin)?;
    gate.enroll(&payment, &slot, None)?;
    for attempt in 0..release::MAX_ATTEMPTS {
        trace.actions[0].remaining(origin)?;
        require(
            original_payment(
                &run.configs[&run.plan.actions[0].sender_config],
                &payment.tx,
            )? == payment.bytes,
            "W08_EXACT_WARMUP_BYTES",
        )?;
        if attempt > 0 {
            trace.actions[0].exact_retries += 1;
        }
        let values = args(
            "retry",
            &run.plan.actions[0].sender_config,
            None,
            Some(&payment.tx),
        )?;
        let _ = command_dispatch(
            trace,
            writer,
            origin,
            0,
            warmup_invocation(&values, attempt),
            || run.stable_inputs(0),
            current_wallet_command::run_with_timings,
        )?;
        if trace.actions[0].at("admission_reported").is_some() {
            break;
        }
    }
    for _ in 0..run.plan.max_polls_per_action {
        if observe_once(run, trace, writer, origin, 0, &payment.tx, &payment.bytes)? {
            if let Some(dir) = &gate.node {
                let (_, ready_pin) = authentic_ready(gate, run, &payment, &slot)?
                    .ok_or(Failure("W08_WARMUP_READY"))?;
                let (complete, _): (WarmComplete, String) =
                    wait(slot.deadline_mono_ns, || dir.json("completed-00.json"))?;
                require(
                    complete.action == 0
                        && complete.tx_id_hex == hex::encode(payment.tx)
                        && complete.ready_sha256 == ready_pin
                        && complete.collector_code.is_none()
                        && Some(&complete.context_sha256) == gate.context_hash.as_ref(),
                    "W08_WARMUP_JOIN",
                )?;
            }
            return Ok(());
        }
        thread::sleep(
            trace.actions[0]
                .remaining(origin)?
                .min(Duration::from_millis(run.plan.poll_interval_ms)),
        );
    }
    Err(Failure("W08_WARMUP_POLL_LIMIT"))
}

pub(super) fn schedule(
    session: &Session,
    journal: &mut Journal<'_>,
    sender: SyncSender<usize>,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
) -> Result<()> {
    for index in 1..=release::COUNT {
        journal.active = None;
        if !pause_until(origin, window.scheduled(index)?, cancelled) {
            return Err(Failure("ROLE_CANCELLED"));
        }
        journal.active = Some(index);
        journal.emit(Event::Offered {
            index,
            scheduled_ns: window.scheduled(index)?,
        })?;
        session.gate.offer(index, Some(journal))?;
        let started_ns = ns(origin);
        let accepted = sender.try_send(index).is_ok();
        journal.emit(Event::Enqueued {
            index,
            started_ns,
            finished_ns: ns(origin),
            accepted,
        })?;
        require(accepted, "W08_OFFER_QUEUE")?;
    }
    journal.active = None;
    Ok(())
}

fn snapshot(policy: &release::Release, journal: &mut Journal<'_>) -> Result<()> {
    let actions=policy.actions().iter().enumerate().map(|(i,a)|json!({"action":i+1,"phase":format!("{:?}",a.phase),
        "scheduled_mono_ns":a.scheduled_ns,"deadline_mono_ns":a.deadline_ns,"offered_mono_ns":a.offered_ns,"slot_mono_ns":a.slot_ns,
        "ready_mono_ns":a.ready_ns,"hold_mono_ns":a.hold_ns,"target_mono_ns":a.target_ns,"expired_mono_ns":a.expired_ns,
        "cancelled_mono_ns":a.cancelled_ns,"released_mono_ns":a.released_ns,"cancel_reason":a.cancel_reason,
        "attempts":a.attempts.iter().map(|v|json!({"intent_mono_ns":v.intent_ns,"finished_mono_ns":v.finished_ns,
            "dispatched_mono_ns":v.dispatched_ns,"error":v.error})).collect::<Vec<_>>() })).collect();
    journal.emit(Event::W08 {
        observation: Observation::Policy {
            monotonic_ns: monotonic_ns()?,
            occupancy: policy.occupancy(),
            held: policy.held(),
            ready_waiting: policy.ready_waiting(),
            actions,
        },
    })
}

fn handoff(
    payment: &Pending,
    pending: &SyncSender<PendingMessage>,
    journal: &mut Journal<'_>,
    origin: Instant,
) -> Result<()> {
    let index = payment.index;
    journal.emit(Event::ObservationQueueIntent {
        index,
        tx_id_hex: None,
    })?;
    let started_ns = ns(origin);
    let accepted = pending
        .try_send(PendingMessage::Payment(Pending {
            index,
            tx: payment.tx,
            bytes: payment.bytes.clone(),
        }))
        .is_ok();
    journal.emit(Event::ObservationEnqueued {
        index,
        tx_id_hex: None,
        started_ns,
        finished_ns: ns(origin),
        accepted,
    })?;
    require(accepted, "OBSERVATION_QUEUE_UNAVAILABLE")
}

type CallKey = (usize, usize, usize, bool);
struct Events {
    next: usize,
    last: u64,
    phase: BTreeMap<usize, String>,
    calls: BTreeMap<CallKey, String>,
    observed_calls: BTreeMap<CallKey, u64>,
    collectors: BTreeMap<usize, String>,
}
impl Events {
    fn new() -> Self {
        Self {
            next: 0,
            last: 0,
            phase: BTreeMap::new(),
            calls: BTreeMap::new(),
            observed_calls: BTreeMap::new(),
            collectors: BTreeMap::new(),
        }
    }
    fn accept(&mut self, event: &NodeEvent, context: &str, now: u64) -> Result<()> {
        event.validate()?;
        require(
            event.sequence == self.next
                && event.context_sha256 == context
                && event.monotonic_ns >= self.last
                && event.monotonic_ns <= now,
            "W08_EVENT_ORDER",
        )?;
        self.next += 1;
        self.last = event.monotonic_ns;
        if matches!(
            event.kind.as_str(),
            "COLLECTOR_START"
                | "COLLECTOR_RESULT"
                | "PUBLISH_INTENT"
                | "PUBLISH_CALL"
                | "PUBLISH_RESULT"
        ) {
            require(
                event.action.is_some() && event.tx_id_hex.is_some(),
                "W08_CALL_ID",
            )?;
        }
        if let Some(index) = event.action {
            if matches!(event.kind.as_str(), "COLLECTOR_START" | "COLLECTOR_RESULT") {
                let tx = event.tx_id_hex.clone().ok_or(Failure("W08_COLLECTOR_ID"))?;
                require(
                    event.phase_attempt.is_none()
                        && event.peer_index.is_none()
                        && event.local.is_none(),
                    "W08_COLLECTOR_ID",
                )?;
                if event.kind == "COLLECTOR_START" {
                    require(
                        !self.collectors.contains_key(&index),
                        "W08_COLLECTOR_CENSUS",
                    )?;
                    self.collectors.insert(index, tx);
                } else {
                    require(
                        self.collectors.get(&index) == Some(&tx),
                        "W08_COLLECTOR_CENSUS",
                    )?;
                    self.collectors.remove(&index);
                }
            }
            if matches!(
                event.kind.as_str(),
                "PHASE_RESULT" | "EXPIRED" | "CANCELLED"
            ) && let Some(phase) = &event.action_phase
            {
                self.phase.insert(index, phase.clone());
            }
            if matches!(
                event.kind.as_str(),
                "PUBLISH_INTENT" | "PUBLISH_CALL" | "PUBLISH_RESULT"
            ) {
                let key = (
                    index,
                    event.phase_attempt.ok_or(Failure("W08_CALL_ID"))?,
                    event.peer_index.ok_or(Failure("W08_CALL_ID"))?,
                    event.local.ok_or(Failure("W08_CALL_ID"))?,
                );
                match event.kind.as_str() {
                    "PUBLISH_INTENT" => {
                        require(
                            event.invocation_mono_ns.is_none() && !self.calls.contains_key(&key),
                            "W08_CALL_CENSUS",
                        )?;
                        self.calls
                            .insert(key, event.tx_id_hex.clone().ok_or(Failure("W08_CALL_ID"))?);
                    }
                    "PUBLISH_CALL" => {
                        let invocation = event
                            .invocation_mono_ns
                            .ok_or(Failure("W08_INVOCATION_MISSING"))?;
                        require(
                            self.calls.get(&key) == event.tx_id_hex.as_ref()
                                && !self.observed_calls.contains_key(&key),
                            "W08_CALL_CENSUS",
                        )?;
                        self.observed_calls.insert(key, invocation);
                    }
                    _ => {
                        require(
                            self.calls.get(&key) == event.tx_id_hex.as_ref()
                                && self.observed_calls.get(&key).copied()
                                    == event.invocation_mono_ns,
                            "W08_CALL_CENSUS",
                        )?;
                        self.calls.remove(&key);
                        self.observed_calls.remove(&key);
                    }
                }
            }
        }
        require(event.kind != "FAULT", "W08_NODE_FAULT")
    }
    fn poll(&mut self, gate: &Gate, journal: &mut Journal<'_>) -> Result<()> {
        let Some(dir) = &gate.node else { return Ok(()) };
        loop {
            require(self.next < 1024, "W08_EVENT_BOUND")?;
            let Some((event, pin)) =
                dir.json::<NodeEvent>(&format!("event-{:04}.json", self.next))?
            else {
                break;
            };
            event.validate()?;
            require(
                event.sequence == self.next
                    && Some(&event.context_sha256) == gate.context_hash.as_ref()
                    && event.monotonic_ns >= self.last
                    && event.monotonic_ns <= monotonic_ns()?,
                "W08_EVENT_ORDER",
            )?;
            // Durable projection precedes semantic interpretation; errors remain visible.
            journal.emit(Event::W08 {
                observation: Observation::Node {
                    sha256: pin,
                    event: Box::new(event.clone()),
                },
            })?;
            self.accept(
                &event,
                gate.context_hash
                    .as_deref()
                    .ok_or(Failure("W08_CONTEXT_REQUIRED"))?,
                monotonic_ns()?,
            )?;
        }
        Ok(())
    }
    fn ordered(&self, index: usize) -> bool {
        (1..index).all(|i| {
            self.phase
                .get(&i)
                .is_some_and(|p| matches!(p.as_str(), "released" | "expired" | "cancelled"))
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn issue(
    run: &Run,
    plan: &ConcurrentPlan,
    session: &Session,
    journal: &mut Journal<'_>,
    arrivals: Receiver<usize>,
    pending: SyncSender<PendingMessage>,
    mut prebuilt: BTreeMap<usize, Pending>,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
    complete: &[AtomicBool],
) -> Result<()> {
    let mut policy = if session.gate.node.is_none() {
        Some(release::Release::new(release::Mode::BftControl, session.epoch).map_err(Failure)?)
    } else {
        None
    };
    let mut offered = BTreeSet::new();
    let mut acquired = BTreeSet::new();
    let mut slots = BTreeMap::<usize, Slot>::new();
    let mut payments = BTreeMap::<usize, Pending>::new();
    let mut attempts = BTreeMap::<usize, u8>::new();
    let mut enqueued = BTreeSet::new();
    let mut released = BTreeSet::new();
    let mut admitted = BTreeSet::new();
    let mut settled = BTreeSet::new();
    let mut terminal_without_task = BTreeSet::new();
    let mut ready_records = BTreeMap::<usize, (Ready, String)>::new();
    let mut events = Events::new();
    let mut arrivals_done = false;
    let stop_mono = session
        .epoch
        .checked_add(release::OFFERED_NS)
        .and_then(|v| v.checked_add(release::DRAIN_NS))
        .ok_or(Failure("CLOCK_BOUND"))?;
    let result = (|| -> Result<()> {
        loop {
            journal.active = None;
            events.poll(&session.gate, journal)?;
            for &i in &acquired {
                if !settled.contains(&i)
                    && events
                        .phase
                        .get(&i)
                        .is_some_and(|p| matches!(p.as_str(), "expired" | "cancelled"))
                {
                    session.gate.settled(i, journal)?;
                    settled.insert(i);
                }
            }
            require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
            let now = monotonic_ns()?;
            if now < session.epoch {
                thread::sleep(TICK);
                continue;
            }
            while !arrivals_done {
                match arrivals.try_recv() {
                    Ok(index) => {
                        require(offered.insert(index), "W08_DUPLICATE_OFFER")?;
                        journal.emit(Event::Dequeued { index })?;
                        if let Some(policy) = &mut policy {
                            policy.offer(index, monotonic_ns()?).map_err(Failure)?;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        arrivals_done = true;
                        break;
                    }
                }
            }
            if now >= stop_mono {
                break;
            }
            let grants = if let Some(policy) = &mut policy {
                policy.admit(monotonic_ns()?).map_err(Failure)?
            } else {
                let mut ready = Vec::new();
                for &i in &offered {
                    if !acquired.contains(&i)
                        && let Some(slot) = session.gate.slot(i)?
                    {
                        require(
                            slot.scheduled_mono_ns == scheduled_mono(session.epoch, i)?,
                            "W08_SLOT_SCHEDULE",
                        )?;
                        slots.insert(i, slot);
                        ready.push(i);
                    }
                }
                ready
            };
            for index in grants {
                journal.active = Some(index);
                require(acquired.insert(index), "W08_DUPLICATE_SLOT")?;
                if let Some(slot) = slots.get(&index) {
                    journal.emit(Event::W08 {
                        observation: Observation::Granted { slot: slot.clone() },
                    })?;
                }
                let deadline = action_deadline_mono(session.epoch, index)?;
                if monotonic_ns()? >= deadline || ns(origin) >= window.deadline(index)? {
                    journal.emit(Event::Outcome {
                        index,
                        outcome: "NOT_DISPATCHED_BEFORE_DEADLINE",
                        code: None,
                    })?;
                    terminal_without_task.insert(index);
                    continue;
                }
                let payment = if plan.kind == Kind::ConsensusOnly {
                    prebuilt.remove(&index).ok_or(Failure("PREGEN_MISSING"))?
                } else {
                    journal.emit(Event::W08 {
                        observation: Observation::Work {
                            action: index,
                            started: true,
                            monotonic_ns: monotonic_ns()?,
                        },
                    })?;
                    journal.emit(Event::CommandStarted { index })?;
                    let history_deadline = origin
                        .checked_add(Duration::from_nanos(window.deadline(index)?))
                        .ok_or(Failure("CLOCK_BOUND"))?;
                    let prepared = prepare(run, index, origin, deadline, history_deadline);
                    journal.emit(Event::W08 {
                        observation: Observation::Work {
                            action: index,
                            started: false,
                            monotonic_ns: monotonic_ns()?,
                        },
                    })?;
                    let prepared = prepared?;
                    journal.emit(Event::CommandFinished {
                        index,
                        timings: prepared.record,
                        http: None,
                        tx: prepared.payment.as_ref().ok().map(|p| hex::encode(p.tx)),
                    })?;
                    prepared.payment?
                };
                journal.emit(Event::Prepared {
                    index,
                    tx: hex::encode(payment.tx),
                    bytes: payment.bytes.len(),
                    sha256: sha(&payment.bytes),
                })?;
                if monotonic_ns()? >= deadline || ns(origin) >= window.deadline(index)? {
                    journal.emit(Event::Outcome {
                        index,
                        outcome: "PREPARED_NOT_SUBMITTED",
                        code: Some("W08_PREPARATION_LATE"),
                    })?;
                    terminal_without_task.insert(index);
                    continue;
                }
                if let Some(policy) = &mut policy {
                    policy
                        .ready(
                            index,
                            monotonic_ns()?,
                            release::Operation {
                                tx: payment.tx,
                                payment: payment.bytes.clone(),
                                reserve: None,
                                publication: None,
                            },
                        )
                        .map_err(Failure)?;
                    policy.enter_hold(index, monotonic_ns()?).map_err(Failure)?;
                    snapshot(policy, journal)?;
                } else {
                    session.gate.enroll(
                        &payment,
                        slots.get(&index).ok_or(Failure("W08_SLOT_MISSING"))?,
                        Some(journal),
                    )?;
                }
                payments.insert(index, payment);
            }
            for (&index, payment) in &payments {
                journal.active = Some(index);
                if ns(origin) >= window.deadline(index)? {
                    continue;
                }
                if session.gate.node.is_some() && !released.contains(&index) {
                    if !ready_records.contains_key(&index)
                        && let Some((ready, pin)) = authentic_ready(
                            &session.gate,
                            run,
                            payment,
                            slots.get(&index).ok_or(Failure("W08_SLOT_MISSING"))?,
                        )?
                    {
                        journal.emit(Event::W08 {
                            observation: Observation::ReadyObserved {
                                ready: ready.clone(),
                                sha256: pin.clone(),
                            },
                        })?;
                        ready_records.insert(index, (ready, pin));
                    }
                    if let Some((ready, pin)) = ready_records.get(&index)
                        && monotonic_ns()? >= ready.target_mono_ns
                        && events.ordered(index)
                    {
                        let actual = session
                            .gate
                            .node
                            .as_ref()
                            .ok_or(Failure("W08_GATE_REQUIRED"))?
                            .read(&format!("ready-{index:02}.json"))?
                            .ok_or(Failure("W08_READY_MISSING"))?;
                        require(sha(&actual) == *pin, "W08_READY_CHANGED")?;
                        let mut value = session.gate.value("cec-w08-node-release-v1", Some(index));
                        value["ready_sha256"] = json!(pin);
                        session.gate.journal_write(
                            journal,
                            IntentKind::Release,
                            Some(index),
                            &format!("release-{index:02}.json"),
                            value,
                        )?;
                        released.insert(index); // request persisted, NOT a node release observation
                    }
                }
                let attempt = *attempts.get(&index).unwrap_or(&0);
                if attempt >= release::MAX_ATTEMPTS as u8
                    || admitted.contains(&index)
                    || (attempt > 0 && complete[index].load(Ordering::SeqCst))
                {
                    continue;
                }
                if let Some(policy) = &mut policy {
                    let state = &policy.actions()[index - 1];
                    let now = monotonic_ns()?;
                    if state.target_ns.is_none_or(|target| now < target) {
                        continue;
                    }
                    if policy.actions()[..index - 1].iter().any(|a| {
                        !matches!(
                            a.phase,
                            release::Phase::Released
                                | release::Phase::Expired
                                | release::Phase::Cancelled
                        )
                    }) {
                        continue;
                    }
                    let exact = state
                        .operation
                        .clone()
                        .ok_or(Failure("W08_OPERATION_MISSING"))?;
                    policy
                        .begin_dispatch(index, monotonic_ns()?, &exact)
                        .map_err(Failure)?;
                    snapshot(policy, journal)?;
                }
                let deadline = action_deadline_mono(session.epoch, index)?;
                let dispatched = submit_observed(
                    run,
                    payment,
                    attempt,
                    journal,
                    window,
                    origin,
                    Some(deadline),
                );
                // Error after intent leaves unknown completion in policy and durable HTTP journal.
                let observation = dispatched?;
                let sent = observation.sent;
                if observation.admitted {
                    admitted.insert(index);
                }
                if let Some(policy) = &mut policy {
                    policy
                        .finish_attempt(
                            index,
                            monotonic_ns()?,
                            observation.invocation_mono_ns,
                            if observation.admitted {
                                None
                            } else {
                                Some("W08_SUBMIT_NOT_ADMITTED")
                            },
                        )
                        .map_err(Failure)?;
                    snapshot(policy, journal)?;
                }
                attempts.insert(index, attempt + 1);
                if sent && enqueued.insert(index) {
                    handoff(payment, &pending, journal, origin)?;
                }
            }
            events.poll(&session.gate, journal)?;
            if arrivals_done
                && acquired.len() == release::COUNT
                && payments.keys().all(|i| {
                    if session.gate.node.is_some() {
                        events.phase.get(i).is_some_and(|p| {
                            matches!(p.as_str(), "released" | "expired" | "cancelled")
                        })
                    } else {
                        admitted.contains(i)
                            || attempts
                                .get(i)
                                .is_some_and(|v| *v >= release::MAX_ATTEMPTS as u8)
                            || complete[*i].load(Ordering::SeqCst)
                    }
                })
            {
                break;
            }
            thread::sleep(TICK);
        }
        require(
            offered.len() == release::COUNT,
            "W08_OFFER_CENSUS_INCOMPLETE",
        )?;
        for &index in &offered {
            if !enqueued.contains(&index) && !terminal_without_task.contains(&index) {
                journal.emit(Event::Outcome {
                    index,
                    outcome: if payments.contains_key(&index) {
                        "PREPARED_NOT_SUBMITTED"
                    } else {
                        "NOT_DISPATCHED_BEFORE_DEADLINE"
                    },
                    code: Some("W08_ISSUER_TERMINAL_WITHOUT_TASK"),
                })?;
            }
        }
        Ok(())
    })();
    // This single issuer never overlaps local preparation; it records actual return,
    // while node publish/collector activity remains separately observable.
    let cleanup = session.gate.cancel_recorded(journal);
    let policy_cleanup = (|| -> Result<()> {
        if let Some(policy) = &mut policy {
            policy
                .cancel_all(
                    monotonic_ns()?,
                    if result.is_ok() {
                        "W08_ISSUER_CLOSEOUT"
                    } else {
                        "W08_ISSUER_FAILED"
                    },
                )
                .map_err(Failure)?;
            snapshot(policy, journal)?;
        }
        Ok(())
    })();
    let projection = (|| -> Result<()> {
        if session.gate.node.is_some() {
            let until = monotonic_ns()?
                .checked_add(30_000_000_000)
                .ok_or(Failure("CLOCK_BOUND"))?;
            loop {
                events.poll(&session.gate, journal)?;
                for index in 1..=release::COUNT {
                    if !acquired.contains(&index)
                        && let Some(slot) = session.gate.slot(index)?
                    {
                        acquired.insert(index);
                        journal.emit(Event::W08 {
                            observation: Observation::Granted { slot },
                        })?;
                    }
                }
                for &i in &acquired {
                    if !settled.contains(&i)
                        && events
                            .phase
                            .get(&i)
                            .is_some_and(|p| matches!(p.as_str(), "expired" | "cancelled"))
                    {
                        session.gate.settled(i, journal)?;
                        settled.insert(i);
                    }
                }
                if (events.calls.is_empty()
                    && events.collectors.is_empty()
                    && acquired.iter().all(|i| {
                        events.phase.get(i).is_some_and(|p| {
                            matches!(p.as_str(), "released" | "expired" | "cancelled")
                        })
                    }))
                    || monotonic_ns()? >= until
                {
                    break;
                }
                thread::sleep(TICK);
            }
            require(
                acquired.iter().all(|i| {
                    events
                        .phase
                        .get(i)
                        .is_some_and(|p| matches!(p.as_str(), "released" | "expired" | "cancelled"))
                }),
                "W08_NODE_TERMINAL_CENSUS",
            )?;
        }
        Ok(())
    })();
    journal.active = None;
    let mut cleanup_record_error = None;
    for error in [
        cleanup.as_ref().err(),
        policy_cleanup.as_ref().err(),
        projection.as_ref().err(),
    ]
    .into_iter()
    .flatten()
    {
        if let Err(record_error) = journal.emit(Event::W08 {
            observation: Observation::CleanupError { code: error.0 },
        }) {
            cleanup_record_error.get_or_insert(record_error);
        }
    }
    let closeout = journal.emit(Event::W08 {
        observation: Observation::Closeout {
            actual_local_work_inflight: false,
            node_process_closeout_required: session.gate.node.is_some(),
            unresolved_node_calls: events.calls.len() + events.collectors.len(),
        },
    });
    result?;
    cleanup?;
    policy_cleanup?;
    projection?;
    closeout?;
    if let Some(error) = cleanup_record_error {
        return Err(error);
    }
    checked(
        pending.try_send(PendingMessage::IssuerComplete),
        "OBSERVATION_QUEUE_UNAVAILABLE",
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "w08_tests.rs"]
mod tests;
