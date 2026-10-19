//! One explicit S23 process selector. Controller inputs describe local paths and
//! pinned executable roles; all remote authority is opened from the original
//! owner carrier. No controller transaction, checkpoint or latest head is input.
use crate::{
    pndr_envelope::PinnedWorker,
    pndr_s17_fixture::{
        Check, Fixture, Receiver, need, new_dir, private_dir, read_private, write_private_new,
    },
    pndr_s18_local_network::{Adapter, PreparedSender, SignedSender, invoke_pinned_worker},
    pndr_s19_recovery::{self as recovery, Run},
    pndr_send_contact::CheckedReceivingPolicy,
    pndr_send_protection::{self as protect, ProtectionSource},
    private_network::{CheckedSelection, Selection},
    wallet_store::{
        EventData, HistoryItem, HistoryKind, WalletStore, pndr_recovery::PinnedArchiveWorker,
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
};
use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig,
};
use cec_core::{
    pndr_private_routes::{self as routes, RouteRole},
    pndr_publication::{Capacity, NativeBinding, PUBLISH, Pair},
};
use cec_crypto::pndr_nd1::{Context, Purpose};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
const SCOPE: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01";
const CAPACITY: Capacity = Capacity::S18LabV1;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Role {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    root: PathBuf,
    lab_run: PathBuf,
    source: PathBuf,
    cases: PathBuf,
    providers: PathBuf,
    factors: PathBuf,
    blocks: PathBuf,
    engine_genesis: PathBuf,
    engine_sha256_hex: String,
    config_sha256_hex: String,
    clock: PathBuf,
    coordinator: PathBuf,
    carrier: PathBuf,
    cold_destination: PathBuf,
    #[serde(default)]
    flow_work: Option<PathBuf>,
    #[serde(default)]
    bootstrap_retained: Option<RetainedBootstrap>,
    #[serde(default)]
    archive_audit_evidence: Option<PathBuf>,
    #[serde(default)]
    outage_inspection_evidence: Option<PathBuf>,
    roles: BTreeMap<String, Role>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedBootstrap {
    certificate: PathBuf,
    evidence: PathBuf,
    #[serde(default)]
    expected_pin_sha256: Option<String>,
    #[serde(default)]
    financial_projection_sha256: Option<String>,
}
fn id(raw: &str) -> Check<[u8; 32]> {
    hex::decode(raw)
        .map_err(|_| "S23_PIN")?
        .try_into()
        .map_err(|_| "S23_PIN")
}
fn scoped(p: &Path) -> Check {
    need(
        p.is_absolute()
            && p.starts_with(SCOPE)
            && !p.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            }),
        "S23_SCOPE",
    )
}
fn selected_flow_work(root: &Path, providers: &Path, selected: Option<&Path>) -> Check<PathBuf> {
    match selected {
        None => Ok(root.join("s23-flow")),
        Some(work) => {
            scoped(work)?;
            need(
                (work == root.join("s23-flow-03")
                    || work == root.join("s23-flow-04")
                    || work == root.join("s23-flow-05")
                    || work == root.join("s23-flow-06")
                    || work == root.join("s23-flow-07")
                    || work == root.join("s23-flow-09")
                    || work == root.join("s23-flow-11")
                    || work == root.join("s23-flow-12")
                    || work == root.join("s23-flow-13")
                    || work == root.join("s23-flow-14"))
                    && providers == root.join("p2"),
                "S23_RETAINED_FLOW_WORK",
            )?;
            Ok(work.to_path_buf())
        }
    }
}
fn retained_bootstrap_layout(
    root: &Path,
    providers: &Path,
    work: Option<&Path>,
    retained: Option<&RetainedBootstrap>,
) -> Check {
    let selected = work == Some(root.join("s23-flow-07").as_path())
        || work == Some(root.join("s23-flow-09").as_path())
        || work == Some(root.join("s23-flow-11").as_path())
        || work == Some(root.join("s23-flow-12").as_path())
        || work == Some(root.join("s23-flow-13").as_path())
        || work == Some(root.join("s23-flow-14").as_path());
    need(
        selected == retained.is_some(),
        "S23_RETAINED_BOOTSTRAP_MODE",
    )?;
    if let Some(r) = retained {
        need(
            providers == root.join("p2")
                && r.certificate == root.join("p2/send/native-1/committed")
                && r.evidence == root.join("control/bootstrap-retained-07"),
            "S23_RETAINED_BOOTSTRAP_LAYOUT",
        )?;
        for hash in [&r.expected_pin_sha256, &r.financial_projection_sha256]
            .into_iter()
            .flatten()
        {
            id(hash)?;
        }
    }
    Ok(())
}
fn archive_audit_layout(root: &Path, work: Option<&Path>, evidence: Option<&Path>) -> Check {
    if let Some(evidence) = evidence {
        need(
            (work == Some(root.join("s23-flow-09").as_path())
                && evidence == root.join("control/bootstrap-archive-audit-09"))
                || (work == Some(root.join("s23-flow-11").as_path())
                    && evidence == root.join("control/bootstrap-archive-audit-11")),
            "S23_ARCHIVE_AUDIT_LAYOUT",
        )?;
    }
    Ok(())
}
fn outage_inspection_layout(root: &Path, work: Option<&Path>, evidence: Option<&Path>) -> Check {
    if let Some(evidence) = evidence {
        need(
            (work == Some(root.join("s23-flow-12").as_path())
                && evidence == root.join("control/outage-pending-12"))
                || (work == Some(root.join("s23-flow-13").as_path())
                    && evidence == root.join("control/outage-pending-13"))
                || (work == Some(root.join("s23-flow-14").as_path())
                    && evidence == root.join("control/outage-pending-14")),
            "S23_OUTAGE_INSPECTION_LAYOUT",
        )?;
    }
    Ok(())
}
fn retained_upload_only(root: &Path, work: &Path) -> bool {
    work == root.join("s23-flow-13") || work == root.join("s23-flow-14")
}
fn now() -> Check<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| "S23_CLOCK")
}
fn blob(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw)
}
fn marker(root: &Path, name: &str) -> Check {
    write_private_new(&root.join(name), b"S23_PHASE_COMPLETE\n")
}
fn wait(p: &Path) -> Check {
    scoped(p)?;
    // The retained isolated Tor can require a natural descriptor-period change
    // after restart. This is an orchestration wait, not an RPC/server deadline
    // or permission to regenerate, release, or forget a pending operation.
    let end = Instant::now() + Duration::from_secs(1800);
    while !p.try_exists().map_err(|_| "S23_WAIT")? {
        need(Instant::now() < end, "S23_PHASE_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
impl Config {
    fn load() -> Check<Self> {
        let path = PathBuf::from(std::env::var_os("CEC_PNDR_S23_CONFIG").ok_or("S23_CONFIG")?);
        scoped(&path)?;
        let c: Self =
            serde_json::from_slice(&read_private(&path, 32768)?).map_err(|_| "S23_CONFIG")?;
        c.preflight()?;
        Ok(c)
    }
    fn role(&self, name: &str) -> Check<(&Path, [u8; 32])> {
        let r = self.roles.get(name).ok_or("S23_ROLE")?;
        Ok((&r.path, id(&r.sha256)?))
    }
    fn preflight(&self) -> Check {
        need(self.schema == "cec-pndr-s23-adapter-v1", "S23_SCHEMA")?;
        for p in [
            &self.root,
            &self.lab_run,
            &self.source,
            &self.cases,
            &self.providers,
            &self.factors,
            &self.blocks,
            &self.engine_genesis,
            &self.clock,
            &self.coordinator,
            &self.carrier,
            &self.cold_destination,
        ] {
            scoped(p)?;
        }
        need(
            self.root == Path::new(SCOPE)
                && ((self.providers == self.root.join("p")
                    || self.providers == self.root.join("p2"))
                    || (std::env::var("CEC_PNDR_S23_PHASE").ok().as_deref() == Some("contacts")
                        && (self.providers == self.root.join("contact-public")
                            || self.providers == self.root.join("contact-public2"))))
                && self.factors == self.root.join("originals")
                && self.cold_destination == self.root.join("r")
                && self.carrier.starts_with(&self.factors),
            "S23_LAYOUT",
        )?;
        selected_flow_work(&self.root, &self.providers, self.flow_work.as_deref())?;
        retained_bootstrap_layout(
            &self.root,
            &self.providers,
            self.flow_work.as_deref(),
            self.bootstrap_retained.as_ref(),
        )?;
        archive_audit_layout(
            &self.root,
            self.flow_work.as_deref(),
            self.archive_audit_evidence.as_deref(),
        )?;
        outage_inspection_layout(
            &self.root,
            self.flow_work.as_deref(),
            self.outage_inspection_evidence.as_deref(),
        )?;
        id(&self.engine_sha256_hex)?;
        id(&self.config_sha256_hex)?;
        let names = [
            "history_helper",
            "envelope_worker",
            "archive_worker",
            "archive_verifier",
            "seal_worker",
            "provider_worker",
            "enrollment_worker",
        ];
        need(self.roles.len() == names.len(), "S23_ROLE_COUNT")?;
        for name in names {
            let (p, pin) = self.role(name)?;
            need(p.is_absolute(), "S23_ROLE_PATH")?;
            let meta = fs::symlink_metadata(p).map_err(|_| "S23_ROLE_METADATA")?;
            need(
                meta.is_file() && !meta.file_type().is_symlink(),
                "S23_ROLE_TYPE",
            )?;
            let bytes = fs::read(p).map_err(|_| "S23_ROLE_READ")?;
            need(
                <[u8; 32]>::from(Sha256::digest(&bytes)) == pin,
                "S23_ROLE_PIN",
            )?;
        }
        Ok(())
    }
    fn aliases(&self) -> Check {
        for (name, env) in [
            ("seal_worker", "CEC_PNDR_S18_SEAL_WORKER"),
            ("archive_verifier", "CEC_PNDR_S18_ARCHIVE_VERIFIER"),
            ("provider_worker", "CEC_PNDR_S18_PROVIDER_WORKER"),
        ] {
            let (p, pin) = self.role(name)?;
            need(
                std::env::var_os(env).map(PathBuf::from).as_deref() == Some(p)
                    && std::env::var(format!("{env}_SHA256"))
                        .ok()
                        .and_then(|s| id(&s).ok())
                        == Some(pin),
                "S23_ROLE_ALIAS",
            )?;
        }
        need(
            std::env::var_os("CEC_PNDR_S18_CLOCK").map(PathBuf::from) == Some(self.clock.clone()),
            "S23_CLOCK_ALIAS",
        )
    }
    fn adapter(&self, cold: bool) -> Check<Adapter> {
        self.aliases()?;
        let (helper, _) = self.role("history_helper")?;
        let bytes = read_private(&self.engine_genesis, 32 * 1024 * 1024)?;
        need(
            <[u8; 32]>::from(Sha256::digest(&bytes)) == id(&self.engine_sha256_hex)?,
            "S23_ENGINE_PIN",
        )?;
        let genesis = ApplicationGenesis::load_pndr_evaluation(
            helper,
            &self.engine_genesis,
            id(&self.engine_sha256_hex)?,
            id(&self.config_sha256_hex)?,
            cec_crypto::ProfileArtifacts::embedded(),
        )
        .map_err(|_| "S23_AUTHENTIC_GENESIS")?;
        let (worker, hash) = self.role("envelope_worker")?;
        let (archive, archive_hash) = self.role("archive_worker")?;
        Ok(Adapter {
            f: Fixture {
                source: self.source.clone(),
                cases: if cold {
                    self.cold_destination.clone()
                } else {
                    self.cases.clone()
                },
                helper: helper.to_path_buf(),
                genesis,
                worker: PinnedWorker::pin(worker, hash).map_err(|_| "S23_ENVELOPE_PIN")?,
            },
            lab: self.lab_run.clone(),
            providers: self.providers.clone(),
            blocks: self.blocks.clone(),
            engine: self.engine_genesis.clone(),
            archive: PinnedArchiveWorker::pin(archive, archive_hash)
                .map_err(|_| "S23_ARCHIVE_PIN")?,
            initial_height: 0,
            factors: Some(self.factors.clone()),
        })
    }
    fn open_original(
        &self,
        work: &Path,
        genesis: &ApplicationGenesis,
        owner: usize,
    ) -> Check<Bootstrap> {
        let output = work.join("original-payload");
        let mut request = b"PNDRS23E\x01".to_vec();
        request.push(2);
        for p in [
            self.factors.join(format!("owner-{owner}/original")),
            self.factors
                .join(format!("owner-{owner}/original-recovery-backend")),
            self.carrier.clone(),
            output.clone(),
        ] {
            blob(&mut request, p.to_str().ok_or("S23_PATH")?.as_bytes());
        }
        let plan = work.join("open-original.plan");
        write_private_new(&plan, &request)?;
        let (p, h) = self.role("enrollment_worker")?;
        invoke_pinned_worker(p, h, &plan, work, b"S23_ENROLL PASS\n")?;
        let raw = read_private(&output, 32595)?;
        let b = if owner == 2 {
            Bootstrap::parse_recipient(&raw)?
        } else {
            Bootstrap::parse(&raw)?
        };
        need(
            b.engine == genesis.engine_sha256()
                && b.pair.original[..32] == genesis.ledger().context().network
                && b.pair.original[32..64] == genesis.ledger().context().config
                && b.pair.original[64..96] == genesis.ledger().context().profile
                && b.pair.original[96..128] == genesis.ledger().genesis_hash(),
            "S23_ORIGINAL_NATIVE_CONTEXT",
        )?;
        need(
            read_private(&self.factors.join(format!("owner-{owner}/original")), 160)?.as_slice()
                == b.owner_original,
            "S23_INDEPENDENT_ORIGINAL",
        )?;
        need(
            b.binding.context == crate::private_network::context_identity(genesis),
            "S23_ORIGINAL_ROUTE_CONTEXT",
        )?;
        Ok(b)
    }
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("S23_WIRE")?;
        let raw = self.raw.get(self.at..end).ok_or("S23_WIRE")?;
        self.at = end;
        Ok(raw)
    }
    fn array<const N: usize>(&mut self) -> Check<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| "S23_WIRE")
    }
    fn byte(&mut self) -> Check<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn blob(&mut self, max: usize) -> Check<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        need(n <= max, "S23_BOUND")?;
        self.take(n)
    }
    fn short(&mut self, max: usize) -> Check<&'a [u8]> {
        let n = u16::from_be_bytes(self.array()?) as usize;
        need(n <= max, "S23_BOUND")?;
        self.take(n)
    }
    fn end(&self) -> Check {
        need(self.at == self.raw.len(), "S23_TRAILING")
    }
}
struct Bootstrap {
    engine: [u8; 32],
    native: [u8; 32],
    roots: [[u8; 32]; 2],
    generations: [u64; 2],
    pair: Pair,
    owner_original: [u8; 160],
    binding: routes::Binding,
    manifest: Vec<u8>,
    digest: [u8; 32],
    socks: PathBuf,
    handshake: u32,
    enrollment: Zeroizing<Vec<u8>>,
    recipient_original: Zeroizing<Vec<u8>>,
    directory: Vec<u8>,
}
impl Bootstrap {
    fn parse(raw: &[u8]) -> Check<Self> {
        let mut r = Reader::new(raw);
        need(r.take(9)? == b"PNDRS23B\x01", "S23_BOOTSTRAP")?;
        let engine = r.array()?;
        let native = r.array()?;
        let roots = [r.array()?, r.array()?];
        let generations = [
            u64::from_be_bytes(r.array()?),
            u64::from_be_bytes(r.array()?),
        ];
        need(generations == [1, 1], "S23_CONTACT_GENERATION")?;
        let kit = r.blob(16384)?;
        let (pair, enrollment, recipient_original, services) = original_info(kit)?;
        let mut configs = Vec::new();
        for _ in 0..4 {
            configs.push(Gateway::parse(r.blob(4096)?)?)
        }
        let directory = r.blob(4096)?.to_vec();
        r.end()?;
        let first = &configs[0];
        cec_core::pndr_directory::DirectoryTrust::from_retained(
            first.binding.network,
            first.binding.directory_key,
            &directory,
        )
        .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        need(directory.len() >= 64, "S23_DIRECTORY_BOUND")?;
        let roster = cec_core::pndr_directory::Roster::parse(&directory[..directory.len() - 64])
            .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        let active_keys = directory_provider_keys(
            [services[0].1, services[2].1],
            [services[1].1, services[3].1],
        )?;
        for (slot, descriptor) in roster.services.iter().take(2).enumerate() {
            need(
                descriptor.public_key == active_keys[slot]
                    && descriptor.endpoint == ["provider-sa", "provider-sb"][slot],
                "S23_DIRECTORY_ORIGINAL_ASSOCIATION",
            )?;
        }
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-S23-ORIGINAL-SERVICE-KIT-v1\0");
        h.update((kit.len() as u32).to_be_bytes());
        h.update(kit);
        need(
            first.binding.enrollment == <[u8; 32]>::from(h.finalize()),
            "S23_KIT_BINDING",
        )?;
        for (i, c) in configs.iter().enumerate() {
            need(
                c.binding == first.binding
                    && c.manifest == first.manifest
                    && c.digest == first.digest
                    && c.socks == first.socks
                    && c.alias == ["provider-sa", "provider-ra", "provider-sb", "provider-rb"][i]
                    && c.service == services[i].1
                    && c.listen == services[i].0,
                "S23_GATEWAY_ORIGINAL",
            )?;
        }
        need(
            routes::signed_digest(&first.manifest).map_err(|_| "S23_MANIFEST")? == first.digest,
            "S23_MANIFEST_DIGEST",
        )?;
        let mut trust =
            routes::Trust::new(first.binding.clone()).map_err(|_| "S23_ROUTE_BINDING")?;
        let verified = trust
            .verify(&first.manifest, now()?)
            .map_err(|_| "S23_ORIGINAL_MANIFEST")?;
        need(verified.manifest().sequence == 1, "S23_ORIGINAL_SEQUENCE")?;
        for (role, key, alias, op) in [
            (RouteRole::Submission, native, "native-submit", 9),
            (RouteRole::PublicHistory, native, "native-history", 18),
            (
                RouteRole::Directory,
                first.binding.directory_key,
                "service-directory",
                3,
            ),
            (
                RouteRole::ReceivingBundle,
                first.binding.directory_key,
                "receiving-bundle",
                1,
            ),
        ] {
            verified
                .route(role, &key, alias, op, now()?)
                .map_err(|_| "S23_ORIGINAL_ROLE")?;
        }
        Ok(Self {
            engine,
            native,
            roots,
            generations,
            owner_original: pair.original,
            pair,
            binding: first.binding.clone(),
            manifest: first.manifest.clone(),
            digest: first.digest,
            socks: first.socks.clone(),
            handshake: first.handshake,
            enrollment: Zeroizing::new(enrollment),
            recipient_original: Zeroizing::new(recipient_original),
            directory,
        })
    }
    fn parse_recipient(raw: &[u8]) -> Check<Self> {
        let mut r = Reader::new(raw);
        need(r.take(9)? == b"PNDRS23R\x01", "S23_RECIPIENT_BOOTSTRAP")?;
        let engine = r.array()?;
        let native = r.array()?;
        let roots = [r.array()?, r.array()?];
        let generations = [
            u64::from_be_bytes(r.array()?),
            u64::from_be_bytes(r.array()?),
        ];
        need(generations == [1, 1], "S23_CONTACT_GENERATION")?;
        let binding = routes::Binding::new(r.array()?, r.array()?, r.array()?, r.array()?)
            .map_err(|_| "S23_RECIPIENT_BINDING")?;
        let digest = r.array()?;
        let socks = PathBuf::from(std::str::from_utf8(r.short(107)?).map_err(|_| "S23_SOCKS")?);
        need(socks.is_absolute(), "S23_SOCKS")?;
        let handshake = u32::from_be_bytes(r.array()?);
        need((1..=120000).contains(&handshake), "S23_TIMEOUT")?;
        let manifest = r.blob(8192)?.to_vec();
        let enrollment = Zeroizing::new(r.blob(16384)?.to_vec());
        let recipient_original = Zeroizing::new(r.blob(4096)?.to_vec());
        let directory = r.blob(4096)?.to_vec();
        r.end()?;
        let pair = protect::enrollment_context(&enrollment)
            .map_err(|_| "S23_RECIPIENT_ENROLLMENT")?
            .0;
        let mut e = Reader::new(&enrollment);
        need(e.take(10)? == b"PNDRS17EN\x01", "S23_RECIPIENT_ENROLLMENT")?;
        let enrolled_sender =
            Pair::parse_for_capacity(e.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
        let recipient =
            Pair::parse_for_capacity(e.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
        need(
            enrolled_sender == pair
                && pair.original[..128] == recipient.original[..128]
                && pair.original != recipient.original,
            "S23_RECIPIENT_PAIR",
        )?;
        let rows = e.take(4 * 296)?;
        e.end()?;
        let mut readkit = Reader::new(&recipient_original);
        need(
            readkit.take(10)? == b"PNDRS17RK\x01",
            "S23_RECIPIENT_READKIT",
        )?;
        for domain in 0..2 {
            let endpoint = PathBuf::from(
                std::str::from_utf8(readkit.blob(100)?).map_err(|_| "S23_RECIPIENT_PATH")?,
            );
            scoped(&endpoint)?;
            let (key, row, _) = catalog(
                &mut readkit,
                &recipient,
                domain,
                rows[domain * 592 + 96..domain * 592 + 128]
                    .try_into()
                    .map_err(|_| "S23_RECIPIENT_ROW")?,
            )?;
            need(
                key == recipient.domains[domain].key
                    && row == rows[domain * 592..domain * 592 + 296],
                "S23_RECIPIENT_SCOPE",
            )?;
        }
        readkit.end()?;
        need(
            routes::signed_digest(&manifest).map_err(|_| "S23_MANIFEST")? == digest,
            "S23_MANIFEST_DIGEST",
        )?;
        let mut trust = routes::Trust::new(binding.clone()).map_err(|_| "S23_ROUTE_BINDING")?;
        let verified = trust
            .verify(&manifest, now()?)
            .map_err(|_| "S23_ORIGINAL_MANIFEST")?;
        need(verified.manifest().sequence == 1, "S23_ORIGINAL_SEQUENCE")?;
        for (role, key, alias, op) in [
            (RouteRole::Submission, native, "native-submit", 9),
            (RouteRole::PublicHistory, native, "native-history", 18),
            (
                RouteRole::Directory,
                binding.directory_key,
                "service-directory",
                3,
            ),
            (
                RouteRole::ReceivingBundle,
                binding.directory_key,
                "receiving-bundle",
                1,
            ),
        ] {
            verified
                .route(role, &key, alias, op, now()?)
                .map_err(|_| "S23_ORIGINAL_ROLE")?;
        }
        cec_core::pndr_directory::DirectoryTrust::from_retained(
            binding.network,
            binding.directory_key,
            &directory,
        )
        .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        need(directory.len() >= 64, "S23_DIRECTORY_BOUND")?;
        let roster = cec_core::pndr_directory::Roster::parse(&directory[..directory.len() - 64])
            .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        let provider_keys = directory_provider_keys(
            [pair.domains[0].key, pair.domains[1].key],
            [recipient.domains[0].key, recipient.domains[1].key],
        )?;
        for (slot, descriptor) in roster.services.iter().take(2).enumerate() {
            need(
                descriptor.public_key == provider_keys[slot]
                    && descriptor.endpoint == ["provider-sa", "provider-sb"][slot],
                "S23_DIRECTORY_ORIGINAL_ASSOCIATION",
            )?;
        }
        Ok(Self {
            engine,
            native,
            roots,
            generations,
            pair,
            owner_original: recipient.original,
            binding,
            manifest,
            digest,
            socks,
            handshake,
            enrollment,
            recipient_original,
            directory,
        })
    }
    fn selection(&self, g: &ApplicationGenesis) -> Check<Arc<CheckedSelection>> {
        let selection:Selection=serde_json::from_value(serde_json::json!({"policy":"PrivateTorV1","binding":{"network_id_hex":hex::encode(self.binding.network),"context_id_hex":hex::encode(self.binding.context),"enrollment_id_hex":hex::encode(self.binding.enrollment),"directory_key_hex":hex::encode(self.binding.directory_key)},"original_manifest_b64":cec_api::encode(&self.manifest),"original_manifest_digest_hex":hex::encode(self.digest),"submission":{"service_key_hex":hex::encode(self.native),"alias":"native-submit"},"public_history":{"service_key_hex":hex::encode(self.native),"alias":"native-history"},"socks_socket":self.socks,"connect_timeout_ms":self.handshake})).map_err(|_|"S23_SELECTION")?;
        Ok(Arc::new(
            selection.check(g).map_err(|_| "S23_SELECTED_NATIVE")?,
        ))
    }
    fn get(
        &self,
        role: RouteRole,
        alias: &str,
        op: u16,
        label: &str,
        path: &str,
    ) -> Check<Vec<u8>> {
        let mut trust = routes::Trust::new(self.binding.clone()).map_err(|_| "S23_BINDING")?;
        let verified = trust
            .verify(&self.manifest, now()?)
            .map_err(|_| "S23_ROUTE_TRUST")?;
        let route = verified
            .route(role, &self.binding.directory_key, alias, op, now()?)
            .map_err(|_| "S23_BOOTSTRAP_ROUTE")?;
        let selected = AuthenticatedRoute::new(
            self.binding.context,
            route.service_key,
            "public-bootstrap",
            &route.onion,
            route.port,
            vec![AllowedOperation::new(label, path).map_err(|_| "S23_OPERATION")?],
        )
        .map_err(|_| "S23_ENDPOINT")?;
        let endpoint = PrivateEndpoint::checked(
            selected,
            &self.binding.context,
            &route.service_key,
            "public-bootstrap",
            label,
            path,
        )
        .map_err(|_| "S23_ENDPOINT")?;
        let socks = PrivateTorConfig::new(
            &self.socks,
            Duration::from_millis(u64::from(self.handshake)),
        )
        .map_err(|_| "S23_SOCKS")?;
        cec_api::http::blocking_get_private_bytes(&socks, &endpoint, 8192, Duration::from_secs(30))
            .map_err(|_| "S23_BOOTSTRAP_FETCH")
    }
    fn contacts(
        &self,
        g: &ApplicationGenesis,
    ) -> Check<(CheckedReceivingPolicy, CheckedReceivingPolicy)> {
        let directory = self.get(
            RouteRole::Directory,
            "service-directory",
            3,
            "service-directory",
            "/pndr/service-directory",
        )?;
        let mut trust = cec_core::pndr_directory::DirectoryTrust::from_retained(
            self.binding.network,
            self.binding.directory_key,
            &self.directory,
        )
        .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        let verified = trust
            .verify(&directory, now()?)
            .map_err(|_| "S23_DIRECTORY_VERIFY")?;
        // All four directory eligibility records remain pinned. Only A/B are
        // selected: each owns sender/recipient namespace endpoints. C/D are real
        // unselected standby enrollments, with no route or availability claim.
        // Directory refresh cannot replace any original identity or route pin.
        let original =
            cec_core::pndr_directory::Roster::parse(&self.directory[..self.directory.len() - 64])
                .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        for (actual, expected) in verified.descriptors().iter().zip(&original.services) {
            need(
                actual.slot == expected.slot
                    && actual.service == expected.service
                    && actual.public_key == expected.public_key
                    && actual.endpoint == expected.endpoint
                    && actual.failure_domain == expected.failure_domain,
                "S23_DIRECTORY_SERVICE_PINS",
            )?;
        }
        let mut checked = Vec::new();
        for (i, label, path, role) in [
            (
                0,
                "receiving-bundle-sender",
                "/pndr/receiving-bundle-sender",
                2,
            ),
            (
                1,
                "receiving-bundle-recipient",
                "/pndr/receiving-bundle-recipient",
                1,
            ),
        ] {
            let raw = self.get(
                RouteRole::ReceivingBundle,
                "receiving-bundle",
                (i + 1) as u16,
                label,
                path,
            )?;
            let c = g.ledger().context();
            let context = Context::new(
                c.network,
                c.config,
                c.profile,
                g.ledger().genesis_hash(),
                Purpose::Note,
                role,
                self.generations[i],
            )
            .map_err(|_| "S23_CONTACT_CONTEXT")?;
            checked.push(
                CheckedReceivingPolicy::verify(&raw, self.roots[i], &context, 100)
                    .map_err(|_| "S23_REMOTE_CONTACT_VERIFY")?,
            );
        }
        let recipient = checked.pop().ok_or("S23_CONTACT")?;
        let sender = checked.pop().ok_or("S23_CONTACT")?;
        Ok((recipient, sender))
    }
}
/// The unchanged directory lists distinct services, not namespaces. Active
/// A/B each authenticate both original owner scopes; C/D are unselected standbys.
fn directory_provider_keys(
    sender: [[u8; 32]; 2],
    recipient: [[u8; 32]; 2],
) -> Check<[[u8; 32]; 2]> {
    need(
        sender == recipient && sender[0] != sender[1] && !sender.contains(&[0; 32]),
        "S23_DIRECTORY_ACTIVE_IDENTITIES",
    )?;
    Ok(sender)
}

#[test]
fn directory_preserves_two_active_service_identities_across_owner_scopes() {
    let active = [[1; 32], [2; 32]];
    assert_eq!(directory_provider_keys(active, active).unwrap(), active);
    assert!(directory_provider_keys(active, [[3; 32], [4; 32]]).is_err());
    assert!(directory_provider_keys(active, [[2; 32], [1; 32]]).is_err());
    assert!(directory_provider_keys([[1; 32]; 2], [[1; 32]; 2]).is_err());
}
struct Gateway {
    binding: routes::Binding,
    digest: [u8; 32],
    service: [u8; 32],
    alias: String,
    socks: PathBuf,
    listen: PathBuf,
    handshake: u32,
    manifest: Vec<u8>,
}
impl Gateway {
    fn parse(raw: &[u8]) -> Check<Self> {
        let mut r = Reader::new(raw);
        need(
            r.take(9)? == b"PNDRS23G\x01" && r.byte()? == 1,
            "S23_GATEWAY",
        )?;
        let binding = routes::Binding::new(r.array()?, r.array()?, r.array()?, r.array()?)
            .map_err(|_| "S23_GATEWAY_BINDING")?;
        let digest = r.array()?;
        let service = r.array()?;
        let n = usize::from(r.byte()?);
        need(n <= 32, "S23_ALIAS")?;
        let alias = std::str::from_utf8(r.take(n)?)
            .map_err(|_| "S23_ALIAS")?
            .to_owned();
        let socks = PathBuf::from(std::str::from_utf8(r.short(107)?).map_err(|_| "S23_SOCKS")?);
        let listen =
            PathBuf::from(std::str::from_utf8(r.short(107)?).map_err(|_| "S23_GATEWAY_PATH")?);
        scoped(&listen)?;
        need(
            socks.is_absolute() && r.byte()? == 1,
            "S23_GATEWAY_CAPACITY",
        )?;
        let handshake = u32::from_be_bytes(r.array()?);
        need((1..=120000).contains(&handshake), "S23_TIMEOUT")?;
        for _ in 0..3 {
            need(u32::from_be_bytes(r.array()?) > 0, "S23_GATEWAY_BUDGET")?;
        }
        let manifest = r.short(8192)?.to_vec();
        r.end()?;
        Ok(Self {
            binding,
            digest,
            service,
            alias,
            socks,
            listen,
            handshake,
            manifest,
        })
    }
}
fn original_info(raw: &[u8]) -> Check<(Pair, Vec<u8>, Vec<u8>, [(PathBuf, [u8; 32]); 4])> {
    let mut r = Reader::new(raw);
    need(r.take(10)? == b"PNDRS19SK\x01", "S23_KIT")?;
    let sender = Pair::parse_for_capacity(r.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
    let recipient = Pair::parse_for_capacity(r.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
    need(
        sender.original[..128] == recipient.original[..128]
            && sender.original != recipient.original,
        "S23_PAIR_CONTEXT",
    )?;
    let mut enrollment = b"PNDRS17EN\x01".to_vec();
    blob(&mut enrollment, &sender.encode().map_err(|_| "S23_PAIR")?);
    blob(
        &mut enrollment,
        &recipient.encode().map_err(|_| "S23_PAIR")?,
    );
    let mut recipient_original = b"PNDRS17RK\x01".to_vec();
    let mut services = Vec::new();
    for slot in 0..2 {
        let domain = r.array()?;
        let p = PathBuf::from(std::str::from_utf8(r.blob(100)?).map_err(|_| "S23_KIT_PATH")?);
        scoped(&p)?;
        let (key, sender_row, _) = catalog(&mut r, &sender, slot, domain)?;
        services.push((p, key));
        r.take(444 + 2 * 370)?;
        need(r.byte()? == 3, "S23_KIT_PUTS")?;
        r.take(3 * 226)?;
        let n = usize::from(r.byte()?);
        need((1..=16).contains(&n), "S23_KIT_CREDITS")?;
        r.take(n * 338)?;
        let p = PathBuf::from(std::str::from_utf8(r.blob(100)?).map_err(|_| "S23_KIT_PATH")?);
        scoped(&p)?;
        let (key, recipient_row, raw_catalog) = catalog(&mut r, &recipient, slot, domain)?;
        services.push((p.clone(), key));
        blob(
            &mut recipient_original,
            p.to_str().ok_or("S23_PATH")?.as_bytes(),
        );
        recipient_original.extend(raw_catalog.as_slice());
        r.take(226 + 2 * 338)?;
        enrollment.extend(recipient_row);
        enrollment.extend(sender_row);
    }
    r.end()?;
    let pair = protect::enrollment_context(&enrollment)
        .map_err(|_| "S23_PROJECTED_ENROLLMENT")?
        .0;
    need(pair == sender, "S23_PROJECTED_PAIR")?;
    Ok((
        sender,
        enrollment,
        recipient_original,
        services.try_into().map_err(|_| "S23_SERVICES")?,
    ))
}
fn catalog(
    r: &mut Reader<'_>,
    pair: &Pair,
    slot: usize,
    domain: [u8; 32],
) -> Check<([u8; 32], Vec<u8>, Zeroizing<Vec<u8>>)> {
    let start = r.at;
    let network = r.array::<32>()?;
    let key = r.array::<32>()?;
    need(
        network == pair.original[..32] && key == pair.domains[slot].key,
        "S23_CATALOG_PIN",
    )?;
    let namespace = r.array::<32>()?;
    let catalog = r.array::<32>()?;
    let config = r.array::<32>()?;
    let account = r.array::<32>()?;
    let policy = r.array::<32>()?;
    let max = r.array::<8>()?;
    r.take(8 + 243 + 226)?;
    let mut row = Vec::new();
    for id in [
        network,
        pair.domains[slot].service,
        key,
        domain,
        namespace,
        account,
        policy,
        catalog,
        config,
    ] {
        row.extend(id)
    }
    row.extend(max);
    Ok((key, row, Zeroizing::new(r.raw[start..r.at].to_vec())))
}
fn download(adapter: &Adapter, selection: &Arc<CheckedSelection>, after: u64) -> Check<u64> {
    download_until(
        adapter,
        selection,
        after,
        Instant::now() + Duration::from_secs(900),
    )
}
fn capped_history_deadline(started: Instant, caller_deadline: Instant) -> Instant {
    caller_deadline.min(started + Duration::from_secs(900))
}
fn download_until(
    adapter: &Adapter,
    selection: &Arc<CheckedSelection>,
    after: u64,
    caller_deadline: Instant,
) -> Check<u64> {
    crate::runtime_history::download_snapshot(
        &crate::runtime_history::HistoryConfig {
            address: "127.0.0.1:1".parse().map_err(|_| "S23_ADDRESS")?,
            private_network: Some(selection.clone()),
            cache: adapter.blocks.clone(),
            request_timeout: Duration::from_secs(30),
        },
        after,
        Arc::new(AtomicBool::new(false)),
        capped_history_deadline(Instant::now(), caller_deadline),
    )
    .map_err(|failure| {
        eprintln!("{}", history_failure_diagnostic(&failure));
        "S23_PRIVATE_HISTORY_FETCH"
    })
}
fn history_failure_diagnostic(failure: &crate::runtime_history::HistoryFailure) -> String {
    use crate::runtime_history::HistoryError;
    // Closed typed labels and numeric work only, through the maintained private
    // capture. Never format a raw error, endpoint, key, path or response payload.
    let class = match failure.error {
        HistoryError::Configuration => "CONFIGURATION",
        HistoryError::Permissions => "PERMISSIONS",
        HistoryError::Busy => "BUSY",
        HistoryError::ApiBusy => "API_BUSY",
        HistoryError::ApiRefused => "API_REFUSED",
        HistoryError::Unavailable => "UNAVAILABLE",
        HistoryError::Evidence => "EVIDENCE",
        HistoryError::Cancelled => "CANCELLED",
        HistoryError::Deadline => "DEADLINE",
        HistoryError::Io => "IO",
        HistoryError::Counter => "COUNTER",
    };
    let code = |value: Option<u16>| match value {
        Some(number) => number.to_string(),
        None => "NONE".to_owned(),
    };
    let w = &failure.work;
    format!(
        "S23_PRIVATE_HISTORY_FAILURE class={class} requests_attempted={} api_busy_responses={} busy_read_retries={} last_api_error_code={} last_transport_error_code={} response_json_bytes={} block_bytes_downloaded={} commit_bytes_downloaded={} files_written={} bytes_written={} file_sync_attempts={} directory_sync_attempts={}",
        w.requests_attempted,
        w.api_busy_responses,
        w.busy_read_retries,
        code(w.last_api_error_code),
        code(w.last_transport_error_code),
        w.response_json_bytes,
        w.block_bytes_downloaded,
        w.commit_bytes_downloaded,
        w.files_written,
        w.bytes_written,
        w.file_sync_attempts,
        w.directory_sync_attempts,
    )
}
fn require_original_files(adapter: &Adapter, b: &Bootstrap) -> Check {
    need(
        read_private(&adapter.hop(0).join("enrollment"), 16384)?.as_slice()
            == b.enrollment.as_slice(),
        "S23_LOCAL_ENROLLMENT_ORIGINAL",
    )?;
    need(
        read_private(&adapter.hop(0).join("recipient-original"), 16384)?.as_slice()
            == b.recipient_original.as_slice(),
        "S23_RECIPIENT_ORIGINAL",
    )
}
fn open_guarded_store(adapter: &Adapter, root: &Path, wallet: [u8; 32]) -> Check<WalletStore> {
    let c = adapter.f.genesis.ledger().context();
    let indexed = root.join("wallet/indexed-objects-v2");
    let head = OpenedJointHead::open_guarded(
        &root.join("keyring"),
        &indexed.join("objects"),
        JointContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: adapter.f.genesis.ledger().genesis_hash(),
        },
        wallet,
    )
    .map_err(|_| "S23_OUTAGE_GUARDED_REOPEN")?;
    WalletStore::open_joint(&indexed, head).map_err(|_| "S23_OUTAGE_STORE")
}
fn reopen_guarded(adapter: &Adapter, root: PathBuf, wallet: [u8; 32]) -> Check<Receiver> {
    let store = open_guarded_store(adapter, &root, wallet)?;
    let view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_OUTAGE_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_OUTAGE_VIEW")?;
    Ok(Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    })
}

/// Private admission DATA only. Neither this file nor its hashes grant a writer;
/// the original publication authority must still challenge both domains.
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BootstrapPin {
    schema: String,
    wallet: [u8; 32],
    pair: [u8; 32],
    generation: u64,
    session: [u8; 32],
    head: [u8; 32],
    private_manifest: [u8; 32],
    public_record: [u8; 32],
    native_command: [u8; 32],
    replay_height: u64,
    wallet_generation: u64,
    archive_sha256: [u8; 32],
    archive_length: u64,
    certificate_sha256: [u8; 32],
    original_payload_sha256: [u8; 32],
    carrier_sha256: [u8; 32],
    selection_sha256: [u8; 32],
    command: [u8; 32],
    tx: [u8; 32],
    candidate: [u8; 32],
    local_state: [u8; 32],
    projection_sha256: [u8; 32],
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn retained_binding(actual: &NativeBinding, expected: &NativeBinding) -> Check {
    need(actual == expected, "S23_RETAINED_NATIVE_BINDING")
}
fn retained_evidence_hashes(r: &RetainedBootstrap, pin: &[u8], projection: &[u8]) -> Check {
    need(
        digest(pin)
            == id(r
                .expected_pin_sha256
                .as_deref()
                .ok_or("S23_RETAINED_PIN_HASH_REQUIRED")?)?
            && digest(projection)
                == id(r
                    .financial_projection_sha256
                    .as_deref()
                    .ok_or("S23_RETAINED_PROJECTION_HASH_REQUIRED")?)?,
        "S23_RETAINED_INSPECTION_HASH_CHANGED",
    )
}
fn retained_snapshot(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    opened_payload: &Path,
) -> Check<(WalletStore, BootstrapPin, Zeroizing<Vec<u8>>)> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let root = adapter.owner(1);
    let wallet = read_private(&root.join("keyring/llwr-wallet-id"), 32)?
        .as_slice()
        .try_into()
        .map_err(|_| "S23_RETAINED_WALLET")?;
    let mut store = open_guarded_store(adapter, &root, wallet)?;
    // Restore only the existing authenticated public pages. Under inspection
    // these directories are mounted read-only; missing pages fail, never fetch.
    let mut view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_RETAINED_VIEW")?;
    need(
        view.selection_hash()
            == store
                .joint_head()
                .map_err(|_| "S23_RETAINED_HEAD")?
                .selection_hash()
                .map_err(|_| "S23_RETAINED_HEAD")?,
        "S23_RETAINED_VIEW_HEAD",
    )?;
    let metadata = store.metadata().map_err(|_| "S23_RETAINED_METADATA")?;
    need(
        metadata.operation_count == 1 && metadata.intent_count == 1 && metadata.event_count <= 256,
        "S23_RETAINED_SINGLE_OPERATION",
    )?;
    // With an existing intent this method can only compare the immutable pin;
    // it cannot install a missing pin or mutate the guarded store.
    store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_RETAINED_TRANSPORT_PIN")?;
    let commands = store
        .pndr_send_commands(2)
        .map_err(|_| "S23_RETAINED_COMMANDS")?;
    need(commands.len() == 1, "S23_RETAINED_ONE_COMMAND")?;
    let command = commands[0];
    let request = store
        .pndr_send_request(&command)
        .map_err(|_| "S23_RETAINED_REQUEST")?
        .ok_or("S23_RETAINED_REQUEST")?;
    let intent = store
        .intent_data(&command)
        .map_err(|_| "S23_RETAINED_INTENT")?;
    let outbox = store
        .pndr_outbox(&command)
        .map_err(|_| "S23_RETAINED_OUTBOX")?
        .ok_or("S23_RETAINED_OUTBOX")?;
    let frames = store
        .pndr_frames(&command)
        .map_err(|_| "S23_RETAINED_FRAMES")?
        .ok_or("S23_RETAINED_FRAMES")?;
    store
        .audit_pndr_send()
        .map_err(|_| "S23_RETAINED_SEND_AUDIT")?;
    need(
        request.command == command
            && intent.id == command
            && intent.original.is_none()
            && request.amount == 500
            && intent.amount == request.amount
            && request.fee == adapter.f.genesis.ledger().descriptor().fee()
            && frames.len() == 2
            && intent.change > 0,
        "S23_RETAINED_SEND_SHAPE",
    )?;
    let parsed =
        cec_crypto::pndr_public::parse(&outbox.bytes).map_err(|_| "S23_RETAINED_PAYMENT_PARSE")?;
    need(
        parsed.effects.anchor == intent.anchor
            && view
                .accepted_root(&intent.anchor)
                .map_err(|_| "S23_RETAINED_PAYMENT_ROOT")?,
        "S23_RETAINED_PAYMENT_ROOT",
    )?;
    let context = view.context();
    let payment = adapter
        .f
        .genesis
        .crypto()
        .verify_checked_payment(
            &outbox.bytes,
            &cec_crypto::PaymentContext {
                network_id: context.network,
                config_hash: context.config,
                profile_id: context.profile,
                fee: request.fee,
            },
            &view.genesis_hash(),
            &[intent.anchor],
            view.network_descriptor().payment_profile(),
        )
        .map_err(|_| "S23_RETAINED_PAYMENT_VERIFY")?;
    need(
        payment.kind() == cec_crypto::PaymentKind::Ordinary
            && *payment.tx_id() == outbox.tx
            && intent
                .inputs
                .iter()
                .all(|nf| payment.nullifiers().contains(nf))
            && view
                .applied(&outbox.tx)
                .map_err(|_| "S23_RETAINED_PAYMENT_HISTORY")?
                .is_none(),
        "S23_RETAINED_PAYMENT_BINDING",
    )?;
    for nf in &intent.inputs {
        need(
            view.spend(nf)
                .map_err(|_| "S23_RETAINED_INPUT_HISTORY")?
                .is_none()
                && view
                    .sealed_by(nf)
                    .map_err(|_| "S23_RETAINED_INPUT_HISTORY")?
                    .is_none(),
            "S23_RETAINED_INPUT_HISTORY",
        )?;
    }
    // Revalidate original signed policies locally at their retained creation
    // time. Do not fetch contacts or create replacement policy/encryption here.
    for (raw, context, root, role, generation) in [
        (
            &request.sender_policy,
            &request.change_context,
            b.roots[0],
            2,
            b.generations[0],
        ),
        (
            &request.recipient_policy,
            &request.recipient_context,
            b.roots[1],
            1,
            b.generations[1],
        ),
    ] {
        let expected = Context::new(
            b.owner_original[..32]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            b.owner_original[32..64]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            b.owner_original[64..96]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            b.owner_original[96..128]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            Purpose::Note,
            role,
            generation,
        )
        .map_err(|_| "S23_RETAINED_CONTEXT")?;
        need(
            Context::decode(context).map_err(|_| "S23_RETAINED_CONTEXT")? == expected,
            "S23_RETAINED_CONTEXT",
        )?;
        CheckedReceivingPolicy::verify(raw, root, &expected, request.checked_at)
            .map_err(|_| "S23_RETAINED_POLICY")?;
    }
    let operations = store
        .history(HistoryKind::Operations, None, 2)
        .map_err(|_| "S23_RETAINED_OPERATIONS")?;
    need(
        operations.items.len() == 1 && operations.next.is_none(),
        "S23_RETAINED_OPERATIONS",
    )?;
    match &operations.items[0] {
        HistoryItem::Operation(op)
            if op.tx == outbox.tx
                && op.original.is_none()
                && op.owned_real_inputs == intent.inputs =>
        {
            ()
        }
        _ => return Err("S23_RETAINED_OPERATION_BINDING"),
    }
    let mut cursor = None;
    let mut seen = 0;
    let mut proved = 0;
    loop {
        let page = store
            .history(HistoryKind::Events, cursor.as_ref(), 32)
            .map_err(|_| "S23_RETAINED_EVENTS")?;
        seen += page.items.len();
        need(seen <= 256, "S23_RETAINED_EVENTS_BOUND")?;
        for item in page.items {
            match item {
                HistoryItem::Event(event) => {
                    if let EventData::IntentProved { intent, tx } = event.data {
                        need(
                            intent == command && tx == outbox.tx,
                            "S23_RETAINED_PROVED_BINDING",
                        )?;
                        proved += 1;
                    }
                }
                _ => return Err("S23_RETAINED_EVENT_KIND"),
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    need(proved == 1, "S23_RETAINED_ONE_PROOF")?;
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        let lock = store
            .lock_data(nf)
            .map_err(|_| "S23_RETAINED_LOCK")?
            .ok_or("S23_RETAINED_LOCK")?;
        need(
            lock.original == outbox.tx && lock.current_child.is_none(),
            "S23_RETAINED_LOCK_BINDING",
        )?;
        locks.push((*nf, lock));
    }
    let financial = store
        .financial_metadata_bytes()
        .map_err(|_| "S23_RETAINED_FINANCIAL")?;
    let projection = Zeroizing::new(
        serde_json::to_vec(&(
            store.generation(),
            &request,
            &intent,
            &outbox,
            &frames,
            &locks,
            financial.as_slice(),
        ))
        .map_err(|_| "S23_RETAINED_PROJECTION")?,
    );
    let archive = read_private(&root.join("initial-native.archive"), 1_300_000)?;
    let certificate = read_private(&retained.certificate, 128 * 1024)?;
    let committed = recovery::committed(&certificate, &b.pair)?;
    let statement = committed.statement();
    let writer = read_private(&adapter.hop(0).join("writer-context"), 40)?;
    need(writer.len() == 40, "S23_RETAINED_WRITER")?;
    let generation = u64::from_be_bytes(writer[..8].try_into().map_err(|_| "S23_RETAINED_WRITER")?);
    let session = writer[8..].try_into().map_err(|_| "S23_RETAINED_WRITER")?;
    need(
        statement.kind == PUBLISH
            && generation == 1
            && statement.generation == generation
            && statement.session == session,
        "S23_RETAINED_BOOTSTRAP_EPOCH",
    )?;
    let head = store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?;
    let private_manifest = head
        .private_manifest_hash()
        .map_err(|_| "S23_RETAINED_HEAD")?;
    let public_record = head.public_record_hash().map_err(|_| "S23_RETAINED_HEAD")?;
    let mut native_command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    native_command.extend([0; 32]);
    native_command.extend(private_manifest);
    native_command.extend(public_record);
    native_command.push(3);
    let expected = NativeBinding {
        parent: [0; 32],
        head: head.selection_hash().map_err(|_| "S23_RETAINED_HEAD")?,
        private_manifest,
        public_record,
        command: digest(&native_command),
        command_kind: 3,
        archive_digest: digest(&archive),
        archive_length: archive.len() as u64,
    };
    retained_binding(&statement.native, &expected)?;
    let pin = BootstrapPin {
        schema: "cec-pndr-s23-retained-bootstrap-v1".into(),
        wallet,
        pair: b.pair.identity().map_err(|_| "S23_RETAINED_PAIR")?,
        generation,
        session,
        head: expected.head,
        private_manifest,
        public_record,
        native_command: expected.command,
        replay_height: head.replay_height().map_err(|_| "S23_RETAINED_HEAD")?,
        wallet_generation: store.generation(),
        archive_sha256: expected.archive_digest,
        archive_length: expected.archive_length,
        certificate_sha256: digest(&certificate),
        original_payload_sha256: digest(&read_private(opened_payload, 32595)?),
        carrier_sha256: digest(&read_private(&c.carrier, 65536)?),
        selection_sha256: digest(selection.durable_pin()),
        command,
        tx: outbox.tx,
        candidate: digest(&outbox.bytes),
        local_state: store
            .pndr_send_local_state(&command)
            .map_err(|_| "S23_RETAINED_LOCAL_STATE")?,
        projection_sha256: digest(&projection),
    };
    Ok((store, pin, projection))
}
fn inspect_bootstrap_retained(c: &Config) -> Check {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    need(
        retained.expected_pin_sha256.is_none() && retained.financial_projection_sha256.is_none(),
        "S23_RETAINED_INSPECTION_FRESH",
    )?;
    phase_work(&retained.evidence)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(&retained.evidence, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let (store, pin, projection) = retained_snapshot(
        c,
        &adapter,
        &b,
        &selection,
        &retained.evidence.join("original-payload"),
    )?;
    write_private_new(
        &retained.evidence.join("financial-projection.json"),
        &projection,
    )?;
    write_private_new(
        &retained.evidence.join("expected-pin.json"),
        &serde_json::to_vec(&pin).map_err(|_| "S23_RETAINED_PIN_ENCODE")?,
    )?;
    drop(store);
    println!(
        "S23_RETAINED_BOOTSTRAP_INSPECTION PASS commands=1 operations=1 signed_outboxes=1 sealed_outputs=2 current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}
fn admitted_retained_snapshot(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    opened_payload: &Path,
) -> Check<(WalletStore, BootstrapPin, Zeroizing<Vec<u8>>)> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let expected_bytes = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let expected_projection = read_private(
        &retained.evidence.join("financial-projection.json"),
        2 * 1024 * 1024,
    )?;
    retained_evidence_hashes(retained, &expected_bytes, &expected_projection)?;
    let expected: BootstrapPin =
        serde_json::from_slice(&expected_bytes).map_err(|_| "S23_RETAINED_PIN_DECODE")?;
    let (store, pin, projection) = retained_snapshot(c, adapter, b, selection, opened_payload)?;
    need(pin == expected, "S23_RETAINED_PIN_CHANGED")?;
    need(
        projection.as_slice() == expected_projection.as_slice(),
        "S23_RETAINED_PROJECTION_CHANGED",
    )?;
    Ok((store, pin, projection))
}
fn inspect_outage_pending(c: &Config) -> Check {
    let evidence = c
        .outage_inspection_evidence
        .as_ref()
        .ok_or("S23_OUTAGE_INSPECTION_EVIDENCE")?;
    phase_work(evidence)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(evidence, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let payload = evidence.join("original-payload");
    // Guarded local DATA reads deliberately have no current provider authority.
    // The complete signed operation, old pin and every projection byte are
    // independently rechecked; no comparison field is omitted or normalized.
    let (mut store, pin, before) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    let corpus = adapter.audit_retained_sender_corpus(&mut store, pin.command)?;
    write_private_new(&evidence.join("financial-projection-before.json"), &before)?;
    drop(store);
    let (mut store, after_pin, after) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    need(
        pin == after_pin && before.as_slice() == after.as_slice(),
        "S23_OUTAGE_INSPECTION_CHANGED",
    )?;
    need(
        adapter.audit_retained_sender_corpus(&mut store, pin.command)? == corpus,
        "S23_OUTAGE_CORPUS_CHANGED",
    )?;
    write_private_new(&evidence.join("financial-projection-after.json"), &after)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let report = serde_json::json!({
        "schema":"cec-pndr-s23-outage-pending-inspection-v1", "status":"PASS",
        "wallet_unchanged":true, "exact_original_pending":true,
        "sender_corpus_existing":true, "sender_corpus_canonical_equal":true, "sender_corpus_unchanged":true,
        "bootstrap_pin_sha256":retained.expected_pin_sha256,
        "financial_projection_sha256":retained.financial_projection_sha256,
        "sender_corpus_sha256":hex::encode(corpus),
        "current_authority":"NOT_CHECKED", "activation":"NOT_RUN", "possible_exposure":"RETAINED_UNKNOWN"
    });
    write_private_new(
        &evidence.join("outage-pending.json"),
        &serde_json::to_vec(&report).map_err(|_| "S23_OUTAGE_INSPECTION_ENCODE")?,
    )?;
    drop(store);
    println!(
        "S23_OUTAGE_PENDING_INSPECTION PASS wallet_unchanged=true exact_original_pending=true sender_corpus_existing=true sender_corpus_canonical_equal=true sender_corpus_unchanged=true current_authority=NOT_CHECKED activation=NOT_RUN possible_exposure=RETAINED_UNKNOWN"
    );
    Ok(())
}
/// Close every enrolled writer/read lease before acquiring the guarded local
/// reader. In particular, never query an enrolled projection during an outage.
fn guarded_outage_compare<H, G>(
    enrolled: H,
    reopen: impl FnOnce() -> Check<G>,
    compare: impl FnOnce(&mut G) -> Check,
) -> Check<G> {
    drop(enrolled);
    let mut guarded = reopen()?;
    compare(&mut guarded)?;
    Ok(guarded)
}
/// Offline lookup DATA from exactly the retained signed closure, deliberately
/// stored in digest order like discovery. Only selected_archive_objects chooses
/// stream order; no sorting of ciphertext can determine that order.
fn retained_archive_lookup(
    statement: &cec_core::pndr_publication::Statement,
    capsule: Vec<u8>,
    stream: &[u8],
    control: Vec<u8>,
) -> Check<[recovery::Objects; 2]> {
    need(!stream.is_empty(), "S23_ARCHIVE_STREAM_EMPTY")?;
    let mut blobs = vec![capsule];
    blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
    blobs.push(control);
    let mut providers: [recovery::Objects; 2] = [vec![], vec![]];
    for domain in 0..2 {
        let closure = &statement.closure[domain];
        need(
            closure.members.len() == blobs.len()
                && closure.members.first() == Some(&closure.root)
                && closure.members.last() == Some(&statement.intents[domain]),
            "S23_ARCHIVE_CLOSURE_SHAPE",
        )?;
        for (association, bytes) in closure.members.iter().zip(&blobs) {
            need(
                u32::from_be_bytes(
                    association[32..36]
                        .try_into()
                        .map_err(|_| "S23_ARCHIVE_ASSOCIATION")?,
                ) as usize
                    == bytes.len()
                    && association[36..68] == digest(bytes),
                "S23_ARCHIVE_ASSOCIATION",
            )?;
            providers[domain].push((*association, bytes.clone()));
        }
        providers[domain].sort_by_key(|(_, bytes)| digest(bytes));
    }
    Ok(providers)
}
fn inspect_archive(c: &Config) -> Check {
    let evidence = c
        .archive_audit_evidence
        .as_ref()
        .ok_or("S23_ARCHIVE_AUDIT_EVIDENCE")?;
    phase_work(evidence)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(evidence, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let payload = evidence.join("original-payload");
    let (mut store, pin, before) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    let corpus = if evidence == &c.root.join("control/bootstrap-archive-audit-11") {
        Some(adapter.audit_retained_sender_corpus(&mut store, pin.command)?)
    } else {
        None
    };
    write_private_new(&evidence.join("financial-projection-before.json"), &before)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let certificate =
        recovery::committed(&read_private(&retained.certificate, 128 * 1024)?, &b.pair)?;
    let native = retained
        .certificate
        .parent()
        .ok_or("S23_ARCHIVE_INPUT_LAYOUT")?;
    let capsule = read_private(&native.join("capsule"), 5623)?;
    let stream = read_private(&native.join("stream"), 1_500_000)?;
    let control = read_private(&native.join("control"), 65536)?;
    let providers = retained_archive_lookup(
        certificate.statement(),
        capsule.to_vec(),
        &stream,
        control.to_vec(),
    )?;
    let ordered = recovery::selected_archive_objects(&certificate, &[], &providers)?;
    need(
        ordered[1..].concat().as_slice() == stream.as_slice(),
        "S23_ARCHIVE_EXACT_ORDER",
    )?;
    let _checked = adapter
        .archive
        .audit_existing_sender_archive(
            &mut store,
            &adapter.original(1)?,
            &adapter.backend(1),
            pin.command,
            &ordered[0],
            &ordered[1..],
            evidence,
        )
        .map_err(|error| {
            eprintln!("S23_ARCHIVE_AUDIT_ERROR {error}");
            "S23_RETAINED_ARCHIVE_AUDIT"
        })?;
    drop(store);
    let (mut store, after_pin, after) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    need(
        pin == after_pin && before.as_slice() == after.as_slice(),
        "S23_ARCHIVE_WALLET_CHANGED",
    )?;
    if let Some(expected) = corpus {
        need(
            adapter.audit_retained_sender_corpus(&mut store, pin.command)? == expected,
            "S23_ARCHIVE_CORPUS_CHANGED",
        )?;
    }
    write_private_new(&evidence.join("financial-projection-after.json"), &after)?;
    let mut report = serde_json::json!({
        "schema":"cec-pndr-s23-retained-archive-audit-v1", "status":"PASS",
        "ordered_archive":true, "wallet_unchanged":true,
        "bootstrap_pin_sha256":retained.expected_pin_sha256,
        "financial_projection_sha256":retained.financial_projection_sha256,
        "archive_objects":ordered.len(), "stream_chunks":ordered.len()-1, "stream_bytes":stream.len(),
        "current_authority":"NOT_CHECKED", "activation":"NOT_RUN"
    });
    if let Some(hash) = corpus {
        report["sender_corpus_existing"] = true.into();
        report["sender_corpus_canonical_equal"] = true.into();
        report["sender_corpus_unchanged"] = true.into();
        report["sender_corpus_sha256"] = hex::encode(hash).into();
    }
    write_private_new(
        &evidence.join("archive-audit.json"),
        &serde_json::to_vec(&report).map_err(|_| "S23_ARCHIVE_AUDIT_ENCODE")?,
    )?;
    drop(store);
    if corpus.is_some() {
        println!(
            "S23_RETAINED_SENDER_CORPUS_INSPECTION PASS existing=true canonical_equal=true unchanged=true"
        );
    }
    println!(
        "S23_RETAINED_ARCHIVE_INSPECTION PASS ordered_archive=true wallet_unchanged=true current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}
fn resume_bootstrap_sender(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    work: &Path,
) -> Check<PreparedSender> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let (store, pin, projection) =
        admitted_retained_snapshot(c, adapter, b, selection, &work.join("original-payload"))?;
    // This is the first remote observation in the retained branch. The
    // controller invokes it only after admission/debit; offline inspection
    // never constructs or activates an Authority.
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let certificate =
        recovery::committed(&read_private(&retained.certificate, 128 * 1024)?, &b.pair)?;
    need(
        discovered
            .current
            .statement()
            .identity()
            .map_err(|_| "S23_RETAINED_CURRENT")?
            == certificate
                .statement()
                .identity()
                .map_err(|_| "S23_RETAINED_CURRENT")?,
        "S23_RETAINED_CURRENT_CHANGED",
    )?;
    let ordered_archive = recovery::selected_archive_objects(
        &discovered.current,
        &discovered.history,
        &discovered.providers,
    )?;
    let root = adapter.owner(1);
    let view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_RETAINED_VIEW")?;
    let mut receiver = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    };
    let verifier_root = work.join("retained-bootstrap-verifier");
    new_dir(&verifier_root)?;
    let (path, hash) = c.role("archive_verifier")?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(path, hash, &verifier_root, 60)
            .map_err(|_| "S23_RETAINED_VERIFIER")?,
    );
    let native = Arc::new(
        cec_abci::pndr_publication::Authority::connect(
            b.pair.clone(),
            pin.generation,
            pin.session,
            recovery::floors(&discovered.current)?,
            Arc::new(
                cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                    &c.coordinator,
                    b.pair.capacity,
                )
                .map_err(|_| "S23_RETAINED_TRANSPORT")?,
            ),
            verifier,
        )
        .map_err(|_| "S23_RETAINED_AUTHORITY")?,
    );
    receiver
        .wallet
        .store
        .activate_private_reopen(native.clone(), &receiver.view)
        .map_err(|_| "S23_RETAINED_ACTIVATION")?;
    need(
        recovery::financial_projection(&mut receiver, pin.command)?.as_slice()
            == projection.as_slice(),
        "S23_RETAINED_ACTIVATION_CHANGED",
    )?;
    let signed = SignedSender {
        receiver,
        command: pin.command,
    };
    let mut prepared = if retained_upload_only(&c.root, work) {
        adapter.protect_retained_signed_sender_upload_only(0, signed, native, &ordered_archive)?
    } else {
        adapter.protect_retained_signed_sender(0, signed, native, &ordered_archive)?
    };
    need(
        recovery::financial_projection(&mut prepared.receiver, pin.command)?.as_slice()
            == projection.as_slice(),
        "S23_RETAINED_PROTECTION_CHANGED",
    )?;
    println!(
        "S23_RETAINED_BOOTSTRAP_RESUME PASS exact_candidate=true proof_regenerated=false bootstrap_repeated=false"
    );
    Ok(prepared)
}
fn phase_work(path: &Path) -> Check {
    if path.try_exists().map_err(|_| "S23_WORK_METADATA")? {
        private_dir(path)?;
        need(
            fs::read_dir(path)
                .map_err(|_| "S23_WORK_DIRECTORY")?
                .next()
                .is_none(),
            "S23_WORK_EMPTY",
        )
    } else {
        new_dir(path)
    }
}
fn flow(c: &Config) -> Check {
    let work = selected_flow_work(&c.root, &c.providers, c.flow_work.as_deref())?;
    phase_work(&work)?;
    let adapter = c.adapter(false)?;
    need(
        c.coordinator == adapter.hop(0).join("c.sock"),
        "S23_COORDINATOR_LAYOUT",
    )?;
    let b = c.open_original(&work, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let prepared = if c.bootstrap_retained.is_some() {
        resume_bootstrap_sender(c, &adapter, &b, &selection, &work)?
    } else {
        {
            let mut sender = adapter.open(1)?;
            sender
                .wallet
                .store
                .private_transport_pin(Some(selection.durable_pin()))
                .map_err(|_| "S23_SENDER_PIN")?;
            sender
                .wallet
                .refresh_view(&mut sender.view)
                .map_err(|_| "S23_SENDER_PIN_VIEW")?;
        }
        let (recipient, sender) = b.contacts(&adapter.f.genesis)?;
        let tip = download(&adapter, &selection, 0)?;
        {
            let mut r = adapter.open(1)?;
            if tip > r.view.height() {
                adapter.advance(&mut r, tip)?;
            }
        }
        let signed = adapter.prepare_sender_signed(0, &recipient, &sender, Some(&selection))?;
        adapter.protect_signed_sender(0, signed)?
    };
    let PreparedSender {
        mut receiver,
        command,
        native,
        archive,
        mut source,
    } = prepared;
    let before = recovery::financial_projection(&mut receiver, command)?;
    write_private_new(&work.join("signed-projection.json"), &before)?;
    let wallet = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_WALLET")?
        .wallet_identity()
        .map_err(|_| "S23_WALLET")?;
    let (_, generation, session) = native
        .escape_context(receiver.view.selection_hash())
        .map_err(|_| "S23_CURRENT_WRITER")?;
    let checked = source.refresh().map_err(|_| "S23_CURRENT_PROTECTION")?;
    marker(&work, "signed-ready")?;
    wait(&work.join("tor-down"))?;
    need(
        selection
            .post(&cec_api::Request::GetHealth, 8192, Duration::from_secs(5))
            .is_err(),
        "S23_ACTUAL_TOR_OUTAGE",
    )?;
    let outage = receiver.wallet.pndr_submit_private(
        &mut receiver.view,
        &adapter.f.genesis,
        command,
        &checked,
        &archive,
        &native,
        &selection,
        1024 * 1024,
        Duration::from_secs(5),
    );
    match outage {
        Err(error) => eprintln!("S23_OUTAGE_SUBMIT_REFUSED {error}"),
        Ok(_) => return Err("S23_OUTAGE_WAITING_REQUIRED"),
    }
    let root = receiver.root.clone();
    let mut receiver = guarded_outage_compare(
        (source, archive, native, receiver),
        || reopen_guarded(&adapter, root, wallet),
        |receiver| {
            receiver
                .wallet
                .store
                .private_transport_pin(Some(selection.durable_pin()))
                .map_err(|_| "S23_REOPEN_PIN")?;
            need(
                recovery::financial_projection(receiver, command)?.as_slice() == before.as_slice(),
                "S23_REOPEN_EXACT_PENDING",
            )
        },
    )?;
    marker(&work, "outage-reopened")?;
    wait(&work.join("tor-restored"))?;
    let enrollment = work.join("original-enrollment");
    write_private_new(&enrollment, &b.enrollment)?;
    let run = Run::private_transport(c.root.clone(), adapter, enrollment, c.clock.clone());
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let native = run.authority(
        b.pair.clone(),
        generation,
        session,
        recovery::floors(&discovered.current)?,
        &c.coordinator,
        "s23-returning-verifier",
    )?;
    receiver
        .wallet
        .store
        .activate_private_reopen(native.clone(), &receiver.view)
        .map_err(|_| "S23_SAME_LEASE_ACTIVATION")?;
    let (archive, mut source) = recovery::protection(
        &run,
        &mut receiver,
        command,
        &c.coordinator,
        &b.pair,
        &discovered,
    )?;
    let checked = source.refresh().map_err(|_| "S23_RESUMED_PROTECTION")?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_OUTBOX")?
        .ok_or("S23_OUTBOX")?;
    let tx = outbox.tx;
    let response = receiver
        .wallet
        .pndr_submit_private(
            &mut receiver.view,
            &run.adapter.f.genesis,
            command,
            &checked,
            &archive,
            &native,
            &selection,
            1024 * 1024,
            Duration::from_secs(30),
        )
        .map_err(|_| "S23_EXACT_PRIVATE_SUBMIT")?;
    need(response.ok, "S23_NATIVE_SUBMIT_HINT")?;
    marker(&work, "submitted")?;
    // The authenticated HTTP response is a hint only. Native verified checkpoint
    // replay is the sole inclusion authority; every suffix fetch uses selection.
    let end = Instant::now() + Duration::from_secs(240);
    loop {
        need(Instant::now() < end, "S23_INCLUSION_TIMEOUT")?;
        let hint = selection
            .post(
                &cec_api::Request::GetPaymentStatus {
                    tx_id_hex: hex::encode(tx),
                },
                1024 * 1024,
                Duration::from_secs(30),
            )
            .and_then(cec_api::Response::into_result)
            .map_err(|_| "S23_PRIVATE_STATUS")?;
        need(
            hint["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()),
            "S23_PRIVATE_STATUS_ASSOCIATION",
        )?;
        let tip = download_until(&run.adapter, &selection, receiver.view.height(), end)?;
        if tip > receiver.view.height() {
            run.adapter.advance(&mut receiver, tip)?;
        }
        if receiver
            .view
            .applied(&tx)
            .map_err(|_| "S23_AUTHENTIC_APPLIED")?
            .is_some()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let included = receiver
        .wallet
        .pndr_inspect_inclusion(&mut receiver.view, &run.adapter.f.genesis.crypto(), command)
        .map_err(|_| "S23_NATIVE_INCLUSION")?;
    let artifact = selection
        .post(
            &cec_api::Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind: cec_api::ArtifactKind::Receipt,
            },
            1024 * 1024,
            Duration::from_secs(30),
        )
        .and_then(cec_api::Response::into_result)
        .map_err(|_| "S23_PRIVATE_RECEIPT_FETCH")?;
    need(
        artifact.as_object().is_some_and(|fields| fields.len() == 3)
            && artifact["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str())
            && artifact["kind"].as_str() == Some("receipt"),
        "S23_PRIVATE_RECEIPT_ASSOCIATION",
    )?;
    let receipt_bytes = cec_api::decode(
        artifact["artifact_b64"]
            .as_str()
            .ok_or("S23_PRIVATE_RECEIPT_BODY")?,
        1024 * 1024,
    )
    .map_err(|_| "S23_PRIVATE_RECEIPT_BODY")?;
    let descriptor = receiver.view.network_descriptor();
    // Use the established descriptor-selected certificate/framing verifier. The
    // legacy learn_receipt path cannot select PNDR framing. Monetary validity
    // and finality have independently passed pndr_inspect_inclusion above.
    let receipt = cec_core::certificate::Receipt::decode_selected(
        &receipt_bytes,
        &receiver.view.context(),
        descriptor.roster(),
        descriptor.limits().max_transaction_bytes,
        descriptor.receipt_profile(),
    )
    .map_err(|_| "S23_PRIVATE_RECEIPT_AUTHENTICATION")?;
    need(
        receipt.payment == outbox.bytes.as_slice()
            && receipt.reserve.tx_id() == tx
            && receipt.publish.tx_id() == tx,
        "S23_PRIVATE_RECEIPT_EXACT_PAYMENT",
    )?;
    write_private_new(&work.join("authenticated-receipt"), &receipt_bytes)?;
    receiver
        .wallet
        .apply_inclusion(included)
        .map_err(|_| "S23_TERMINAL_PERSISTENCE")?;
    receiver
        .wallet
        .refresh_view(&mut receiver.view)
        .map_err(|_| "S23_TERMINAL_REFRESH")?;
    run.adapter
        .finish_sender_change_enrolled(&mut receiver, 0, command, 0)?;
    write_private_new(
        &work.join("financial-projection.json"),
        &recovery::financial_projection(&mut receiver, command)?,
    )?;
    marker(&work, "complete")
}
fn receive(c: &Config) -> Check {
    let work = c.root.join("s23-receive");
    phase_work(&work)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(&work, &adapter.f.genesis, 2)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    {
        let mut r = adapter.open(2)?;
        r.wallet
            .store
            .private_transport_pin(Some(selection.durable_pin()))
            .map_err(|_| "S23_RECIPIENT_PIN")?;
    }
    b.contacts(&adapter.f.genesis)?;
    let tip = download(&adapter, &selection, 0)?;
    // This observed height is immediately consumed only by the maintained native
    // verifier. It is never a controller-supplied payment or checkpoint answer.
    write_private_new(&adapter.hop(0).join("final-height"), &tip.to_be_bytes())?;
    adapter.receive_private(0)?;
    marker(&work, "complete")
}
fn cold(c: &Config) -> Check {
    private_dir(&c.cold_destination)?;
    need(
        fs::read_dir(&c.cold_destination)
            .map_err(|_| "S23_COLD_DESTINATION")?
            .next()
            .is_none(),
        "S23_COLD_EMPTY",
    )?;
    need(
        c.blocks == c.cold_destination.join("wallet-blocks"),
        "S23_COLD_PRIVATE_CACHE",
    )?;
    new_dir(&c.blocks)?;
    let adapter = c.adapter(true)?;
    let work = c.cold_destination.join("original-open");
    new_dir(&work)?;
    let b = c.open_original(&work, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    b.contacts(&adapter.f.genesis)?;
    let enrollment = work.join("original-enrollment");
    write_private_new(&enrollment, &b.enrollment)?;
    let run = Run::private_transport(c.root.clone(), adapter, enrollment, c.clock.clone());
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let (generation, session) = recovery::epoch(&discovered.current)?;
    let observer = run.authority(
        b.pair.clone(),
        generation,
        session,
        recovery::floors(&discovered.current)?,
        &c.coordinator,
        "s23-cold-observer",
    )?;
    observer
        .verify_existing(discovered.current.statement().native.head)
        .map_err(|_| "S23_COLD_CURRENT")?;
    let mut guarded = run
        .adapter
        .archive
        .recover_discovered_sender_archive(
            &run.original()?,
            &run.backend()?,
            &b.pair,
            &discovered.current,
            &discovered.history,
            [&discovered.providers[0], &discovered.providers[1]],
            &c.cold_destination,
            &c.cold_destination.join("quarantine"),
        )
        .map_err(|_| "S23_ORIGINAL_ONLY_RECOVERY")?;
    let commands = guarded
        .pndr_sender_commands(2)
        .map_err(|_| "S23_RECOVERED_COMMANDS")?;
    need(commands.len() == 1, "S23_ONE_RECOVERED_COMMAND")?;
    let command = commands[0];
    drop(observer);
    download(&run.adapter, &selection, 0)?;
    let bound = guarded
        .verify_history(
            &run.adapter.f.genesis,
            &c.cold_destination.join("public-pages"),
            &run.adapter.f.helper,
            &run.adapter.engine,
            &run.adapter.blocks,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(180),
        )
        .map_err(|_| "S23_COLD_AUTHENTIC_HISTORY")?;
    let raw = protect::coordinator_request_for_capacity(&c.coordinator, 33, &[], CAPACITY)
        .map_err(|_| "S23_COLD_FENCE")?;
    let fence = recovery::committed(&raw, &b.pair)?;
    let before = discovered.current.statement();
    let after = fence.statement();
    let mut expected = before.native.clone();
    expected.parent = expected.head;
    need(
        after.kind == cec_core::pndr_publication::FENCE
            && after.native == expected
            && ((after.generation == generation && after.session == session)
                || (before.kind == cec_core::pndr_publication::FENCE && before == after)),
        "S23_COLD_EXACT_FENCE",
    )?;
    for domain in 0..2 {
        need(
            before.closure[domain]
                .members
                .iter()
                .all(|v| after.closure[domain].members.contains(v))
                && before.closure[domain]
                    .sets
                    .iter()
                    .all(|v| after.closure[domain].sets.contains(v)),
            "S23_COLD_COMPLETE_CLOSURE",
        )?;
    }
    let (generation, session) = recovery::epoch(&fence)?;
    let native = run.authority(
        b.pair.clone(),
        generation,
        session,
        recovery::floors(&fence)?,
        &c.coordinator,
        "s23-cold-writer",
    )?;
    native
        .verify_existing(after.native.head)
        .map_err(|_| "S23_COLD_WRITER")?;
    let (mut store, view) = bound
        .into_authorized(
            native.clone(),
            &run.adapter.f.genesis,
            &c.cold_destination.join("public-pages"),
        )
        .map_err(|_| "S23_COLD_ACTIVATION")?;
    store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_COLD_RETAINED_PIN")?;
    let wallet = store
        .joint_head()
        .map_err(|_| "S23_COLD_HEAD")?
        .wallet_identity()
        .map_err(|_| "S23_COLD_WALLET")?;
    let mut r = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: c.cold_destination.clone(),
    };
    write_private_new(
        &c.cold_destination.join("financial-projection.json"),
        &recovery::financial_projection(&mut r, command)?,
    )?;
    drop(r);
    // Reopen the imported store and verify the immutable transport row survived
    // the original archive, activation and actual disk reopen.
    let context = run.adapter.f.genesis.ledger().context();
    let q = c.cold_destination.join("quarantine");
    let head = OpenedJointHead::open_publication(
        &q.join("keyring"),
        &q.join("data/objects"),
        JointContext {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: run.adapter.f.genesis.ledger().genesis_hash(),
        },
        wallet,
        native,
    )
    .map_err(|_| "S23_COLD_DISK_REOPEN")?;
    let mut store =
        WalletStore::open_joint(&q.join("data"), head).map_err(|_| "S23_COLD_DISK_STORE")?;
    store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_COLD_DISK_PIN")?;
    let view = VerifiedIncremental::restore(
        &run.adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_COLD_DISK_HEAD")?,
        &c.cold_destination.join("public-pages"),
    )
    .map_err(|_| "S23_COLD_DISK_VIEW")?;
    let mut reopened = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: c.cold_destination.clone(),
    };
    need(
        recovery::financial_projection(&mut reopened, command)?.as_slice()
            == read_private(
                &c.cold_destination.join("financial-projection.json"),
                2 * 1024 * 1024,
            )?
            .as_slice(),
        "S23_COLD_REOPEN_EXACT",
    )?;
    marker(&c.cold_destination, "complete")
}
#[test]
fn history_download_preserves_shorter_inclusion_deadline() {
    let started = Instant::now();
    let inclusion_end = started + Duration::from_secs(240);
    assert_eq!(
        capped_history_deadline(started, inclusion_end),
        inclusion_end
    );
    assert_eq!(
        capped_history_deadline(started, started + Duration::from_secs(1800)),
        started + Duration::from_secs(900)
    );
    let expired = started - Duration::from_nanos(1);
    assert_eq!(capped_history_deadline(started, expired), expired);
}
#[test]
fn retained_outage_handoff_drops_all_old_leases_before_guarded_compare() {
    use std::{
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("writer.lock"));
            let _ = fs::remove_dir(&self.0);
        }
    }
    let root = Scratch(PathBuf::from(format!(
        "/tmp/cec-outage-handoff-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let path = root.0.join("writer.lock");
    let mut old = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    old.write_all(b"public-component-pending-state").unwrap();
    old.try_lock().unwrap();
    let first = Arc::new(old);
    let second = first.clone(); // Model the writer and protected-view leases.
    let probe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(probe.try_lock().is_err());
    drop(probe);
    let guarded = guarded_outage_compare(
        (first, second),
        || {
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|_| "COMPONENT_OPEN")?;
            file.try_lock()
                .map_err(|_| "COMPONENT_OLD_LEASE_STILL_HELD")?;
            Ok(file)
        },
        |file| {
            let mut pending = vec![];
            file.read_to_end(&mut pending)
                .map_err(|_| "COMPONENT_READ")?;
            assert_eq!(pending, b"public-component-pending-state");
            let other = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            assert!(other.try_lock().is_err()); // Compare owns the new sole lease.
            Ok(())
        },
    )
    .unwrap();
    drop(guarded);
}
#[test]
fn retained_flow_workspace_is_exact_and_default_is_unchanged() {
    let root = Path::new(SCOPE);
    let providers = root.join("p2");
    assert_eq!(
        selected_flow_work(root, &providers, None).unwrap(),
        root.join("s23-flow")
    );
    for name in [
        "s23-flow-03",
        "s23-flow-04",
        "s23-flow-05",
        "s23-flow-06",
        "s23-flow-07",
        "s23-flow-09",
        "s23-flow-11",
        "s23-flow-12",
        "s23-flow-13",
        "s23-flow-14",
    ] {
        let work = root.join(name);
        assert_eq!(
            selected_flow_work(root, &providers, Some(&work)).unwrap(),
            work
        );
        for other in ["p", "p3"] {
            assert!(selected_flow_work(root, &root.join(other), Some(&work)).is_err());
        }
    }
    for work in [
        root.join("s23-flow"),
        root.join("s23-flow-02"),
        root.join("s23-flow-08"),
        root.join("s23-flow-15"),
        root.join("s23-flow-14/extra"),
        root.join("s23-flow-06/extra"),
        root.join("s23-flow-05/extra"),
        root.join("s23-flow-04/extra"),
        root.join("r"),
        root.join("../s23-flow-03"),
    ] {
        assert!(selected_flow_work(root, &providers, Some(&work)).is_err());
    }
}
#[test]
fn retained_bootstrap_requires_exact_flow_and_frozen_evidence() {
    let root = Path::new(SCOPE);
    let providers = root.join("p2");
    let work = root.join("s23-flow-07");
    let mut r = RetainedBootstrap {
        certificate: root.join("p2/send/native-1/committed"),
        evidence: root.join("control/bootstrap-retained-07"),
        expected_pin_sha256: None,
        financial_projection_sha256: None,
    };
    assert!(retained_bootstrap_layout(root, &providers, Some(&work), Some(&r)).is_ok());
    let flow09 = root.join("s23-flow-09");
    let audit09 = root.join("control/bootstrap-archive-audit-09");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow09), Some(&r)).is_ok());
    assert!(archive_audit_layout(root, Some(&flow09), Some(&audit09)).is_ok());
    assert!(archive_audit_layout(root, Some(&work), Some(&audit09)).is_err());
    assert!(archive_audit_layout(root, Some(&flow09), Some(&root.join("control/other"))).is_err());
    let flow11 = root.join("s23-flow-11");
    let audit11 = root.join("control/bootstrap-archive-audit-11");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow11), Some(&r)).is_ok());
    assert!(archive_audit_layout(root, Some(&flow11), Some(&audit11)).is_ok());
    assert!(archive_audit_layout(root, Some(&flow11), Some(&audit09)).is_err());
    assert!(archive_audit_layout(root, Some(&flow09), Some(&audit11)).is_err());
    let flow12 = root.join("s23-flow-12");
    let outage12 = root.join("control/outage-pending-12");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow12), Some(&r)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow12), Some(&outage12)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow11), Some(&outage12)).is_err());
    assert!(
        outage_inspection_layout(
            root,
            Some(&flow12),
            Some(&root.join("control/outage-pending-14"))
        )
        .is_err()
    );
    let flow13 = root.join("s23-flow-13");
    let outage13 = root.join("control/outage-pending-13");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow13), Some(&r)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow13), Some(&outage13)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow12), Some(&outage13)).is_err());
    assert!(outage_inspection_layout(root, Some(&flow13), Some(&outage12)).is_err());
    assert!(retained_upload_only(root, &flow13));
    let flow14 = root.join("s23-flow-14");
    let outage14 = root.join("control/outage-pending-14");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow14), Some(&r)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow14), Some(&outage14)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow14), Some(&outage13)).is_err());
    assert!(outage_inspection_layout(root, Some(&flow13), Some(&outage14)).is_err());
    assert!(retained_upload_only(root, &flow14));
    for other in [
        &work,
        &flow09,
        &flow11,
        &flow12,
        &root.join("s23-flow-13/extra"),
        &root.join("s23-flow-14/extra"),
        &root.join("s23-flow-15"),
    ] {
        assert!(!retained_upload_only(root, other));
    }
    assert!(retained_bootstrap_layout(root, &providers, Some(&work), None).is_err());
    assert!(retained_bootstrap_layout(root, &providers, None, Some(&r)).is_err());
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), Some(&r)).is_err());
    r.certificate = root.join("p2/send/native-2/committed");
    assert!(retained_bootstrap_layout(root, &providers, Some(&work), Some(&r)).is_err());
    r.certificate = root.join("p2/send/native-1/committed");
    assert!(retained_evidence_hashes(&r, b"pin", b"projection").is_err());
    r.expected_pin_sha256 = Some(hex::encode(digest(b"pin")));
    assert!(retained_evidence_hashes(&r, b"pin", b"projection").is_err());
    r.financial_projection_sha256 = Some(hex::encode(digest(b"projection")));
    assert!(retained_evidence_hashes(&r, b"pin", b"projection").is_ok());
    assert!(retained_evidence_hashes(&r, b"changed", b"projection").is_err());
    assert!(retained_evidence_hashes(&r, b"pin", b"changed").is_err());
}
#[test]
fn retained_bootstrap_rejects_every_native_binding_substitution() {
    let expected = NativeBinding {
        parent: [0; 32],
        head: [1; 32],
        private_manifest: [2; 32],
        public_record: [3; 32],
        command: [4; 32],
        command_kind: 3,
        archive_digest: [5; 32],
        archive_length: 100,
    };
    assert!(retained_binding(&expected, &expected).is_ok());
    for slot in 0..8 {
        let mut changed = expected.clone();
        match slot {
            0 => changed.parent = [9; 32],
            1 => changed.head = [9; 32],
            2 => changed.private_manifest = [9; 32],
            3 => changed.public_record = [9; 32],
            4 => changed.command = [9; 32],
            5 => changed.command_kind = 1,
            6 => changed.archive_digest = [9; 32],
            _ => changed.archive_length += 1,
        }
        assert!(retained_binding(&changed, &expected).is_err());
    }
}
#[test]
fn private_history_failure_diagnostic_is_closed_and_reports_all_work() {
    use crate::runtime_history::{HistoryError, HistoryFailure, HistoryWork};
    let work = HistoryWork {
        requests_attempted: 1,
        api_busy_responses: 2,
        busy_read_retries: 3,
        last_api_error_code: None,
        last_transport_error_code: Some(19),
        response_json_bytes: 4,
        block_bytes_downloaded: 5,
        commit_bytes_downloaded: 6,
        files_written: 7,
        bytes_written: 8,
        file_sync_attempts: 9,
        directory_sync_attempts: 10,
    };
    let expected_work = " requests_attempted=1 api_busy_responses=2 busy_read_retries=3 last_api_error_code=NONE last_transport_error_code=19 response_json_bytes=4 block_bytes_downloaded=5 commit_bytes_downloaded=6 files_written=7 bytes_written=8 file_sync_attempts=9 directory_sync_attempts=10";
    for (error, class) in [
        (HistoryError::Configuration, "CONFIGURATION"),
        (HistoryError::Permissions, "PERMISSIONS"),
        (HistoryError::Busy, "BUSY"),
        (HistoryError::ApiBusy, "API_BUSY"),
        (HistoryError::ApiRefused, "API_REFUSED"),
        (HistoryError::Unavailable, "UNAVAILABLE"),
        (HistoryError::Evidence, "EVIDENCE"),
        (HistoryError::Cancelled, "CANCELLED"),
        (HistoryError::Deadline, "DEADLINE"),
        (HistoryError::Io, "IO"),
        (HistoryError::Counter, "COUNTER"),
    ] {
        assert_eq!(
            history_failure_diagnostic(&HistoryFailure { error, work }),
            format!("S23_PRIVATE_HISTORY_FAILURE class={class}{expected_work}")
        );
    }
    let failure = HistoryFailure {
        error: HistoryError::ApiRefused,
        work: HistoryWork {
            last_api_error_code: Some(7),
            last_transport_error_code: None,
            ..work
        },
    };
    assert!(
        history_failure_diagnostic(&failure)
            .contains("last_api_error_code=7 last_transport_error_code=NONE")
    );
}
#[test]
#[ignore = "fresh S23 native network, genuine isolated C Tor, original carrier and pinned local workers required"]
fn private_transport_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let c = Config::load()?;
        let phase = std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?;
        match phase.as_str() {
            "preflight" => Ok(()),
            "enroll" => c.adapter(false)?.enroll_selected(2, false),
            "contacts" => c.adapter(false)?.contacts_selected_private(1),
            "inspect_bootstrap_retained" => inspect_bootstrap_retained(&c),
            "inspect_archive" => inspect_archive(&c),
            "inspect_outage_pending" => inspect_outage_pending(&c),
            "flow" => flow(&c),
            "receive" => receive(&c),
            "cold" => cold(&c),
            _ => Err("S23_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S23_PHASE PASS"),
        Err(stage) => {
            eprintln!("S23_PHASE FAIL {stage}");
            panic!("S23_PHASE_FAILED")
        }
    }
}
