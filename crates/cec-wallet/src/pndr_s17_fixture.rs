//! Fresh S17 native-history fixture and fixed integrated case inventory.
//! Fresh resumption fixtures remain separate from the stopped operation.
pub(crate) type Check<T = ()> = std::result::Result<T, &'static str>;
pub(crate) fn need(value: bool, class: &'static str) -> Check {
    if value { Ok(()) } else { Err(class) }
}
use crate::{
    pndr_envelope::{DeliveryGrant, PinnedWorker},
    pndr_import_history::{self, HistoryPaths},
    wallet_v2::WalletV2,
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::pndr_nd1::{Context, Package, Purpose};
use cec_crypto::{FullViewingKey, Scope};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[path = "pndr_s17_capacity.rs"]
mod capacity;
#[path = "pndr_s17_cases.rs"]
mod cases;
pub(crate) use cases::NativeSnapshot;
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "pndr_s23_history_resume.rs"]
mod history_resume;
#[path = "pndr_s23_inclusion_fixture.rs"]
mod inclusion_fixture;
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "pndr_s23_pre_native.rs"]
mod pre_native;
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "pndr_s23_readiness.rs"]
mod readiness;
#[path = "pndr_s17_resume.rs"]
mod resume;

pub(crate) struct Fixture {
    pub(crate) source: PathBuf,
    pub(crate) cases: PathBuf,
    pub(crate) helper: PathBuf,
    pub(crate) genesis: ApplicationGenesis,
    pub(crate) worker: PinnedWorker,
}
pub(crate) struct Receiver {
    pub(crate) wallet: WalletV2,
    pub(crate) view: VerifiedIncremental,
    pub(crate) root: PathBuf,
}
pub(crate) fn read_private(path: &Path, cap: usize) -> Check<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "PRIVATE_READ")?;
    let m = file.metadata().map_err(|_| "PRIVATE_METADATA")?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.len() <= cap as u64,
        "PRIVATE_METADATA",
    )?;
    let mut out = Zeroizing::new(Vec::new());
    file.take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "PRIVATE_READ")?;
    need(out.len() <= cap, "PRIVATE_BOUND")?;
    Ok(out)
}
pub(crate) fn private_dir(path: &Path) -> Check {
    let m = fs::symlink_metadata(path).map_err(|_| "PRIVATE_DIRECTORY")?;
    need(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o700,
        "PRIVATE_DIRECTORY",
    )
}
pub(crate) fn new_dir(path: &Path) -> Check {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "FRESH_DIRECTORY_REQUIRED")
}
impl Fixture {
    pub(crate) fn load_s26_journey() -> Check<Self> {
        Self::load_mode_in_scope(
            "journey",
            false,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01"),
        )
    }
    pub(crate) fn load_existing_s26_journey() -> Check<Self> {
        Self::load_mode_in_scope(
            "journey",
            true,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01"),
        )
    }
    pub(crate) fn load() -> Check<Self> {
        Self::load_mode("native-main", false)
    }
    pub(crate) fn load_named(name: &str) -> Check<Self> {
        Self::load_mode(name, false)
    }
    pub(crate) fn load_s20_lifecycle() -> Check<Self> {
        Self::load_mode_in_scope(
            "native-lifecycle",
            false,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01"),
        )
    }
    pub(crate) fn load_s20_enrollment() -> Check<Self> {
        Self::load_mode_in_scope(
            "native-enrollment",
            false,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01"),
        )
    }
    pub(crate) fn load_s21_enrollment() -> Check<Self> {
        Self::load_mode_in_scope(
            "native-enrollment",
            false,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01"),
        )
    }
    pub(crate) fn load_s21_rotation() -> Check<Self> {
        Self::load_mode_in_scope(
            "native-rotation",
            false,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01"),
        )
    }
    /// Fresh S25 owner-actor qualification only. The ordinary S17 source loader
    /// still independently verifies genesis/history; no S23 runtime is imported.
    pub(crate) fn load_s25_runtime() -> Check<Self> {
        Self::load_s25_runtime_mode(false)
    }
    /// Bounded continuation of the retained pre-coordinator enrollment failure.
    /// No service setup, command admission, proof, release or actor restart is
    /// admitted here; the S25 caller additionally audits the enrolled wallet.
    pub(crate) fn load_s25_runtime_pre_coordinator() -> Check<Self> {
        Self::load_s25_runtime_mode(true)
    }
    /// Same-attempt completed financial readback only. This selects existing
    /// files and never admits enrollment, services, commands or monetary work.
    pub(crate) fn load_s25_completed_readback() -> Check<Self> {
        let root =
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline");
        for (variable, expected) in [
            ("CEC_PNDR_S17_FIXTURE_DIRECTORY", root.join("source")),
            ("CEC_PNDR_S17_CASE_DIRECTORY", root.join("cases")),
        ] {
            let selected = std::env::var_os(variable)
                .map(PathBuf::from)
                .ok_or("FIXTURE_ENVIRONMENT")?;
            need(
                selected == expected && selected.canonicalize().is_ok_and(|p| p == selected),
                "S25_READBACK_SCOPE",
            )?;
        }
        let cases = root.join("cases/runtime-api");
        for required in [
            cases.join("released-ready"),
            cases.join("alice-owner-observe.json"),
            cases.join("bob-owner-observe.json"),
            root.join("source/offline-hop-0-candidate.bin"),
            root.join("source/offline-hop-0-manifest.json"),
        ] {
            read_private(&required, 128 * 1024)?;
        }
        for absent in [
            cases.join("complete"),
            cases.join("readback-complete"),
            root.join("a.sock"),
            root.join("b.sock"),
        ] {
            need(
                matches!(fs::symlink_metadata(absent),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                "S25_READBACK_REQUIRES_STOPPED_OWNERS",
            )?;
        }
        Self::load_mode_in_scope("runtime-api", true, root)
    }
    /// One explicit same-state continuation after request discovery failed and
    /// before any monetary command. The caller audits retained native/workflow
    /// state before opening either public owner actor.
    pub(crate) fn load_s25_pre_payment_continuation(attempt: u8) -> Check<Self> {
        let root =
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline");
        for (variable, expected) in [
            ("CEC_PNDR_S17_FIXTURE_DIRECTORY", root.join("source")),
            ("CEC_PNDR_S17_CASE_DIRECTORY", root.join("cases")),
        ] {
            let selected = std::env::var_os(variable)
                .map(PathBuf::from)
                .ok_or("FIXTURE_ENVIRONMENT")?;
            need(
                selected == expected && selected.canonicalize().is_ok_and(|p| p == selected),
                "S25_PREPAYMENT_SCOPE",
            )?;
        }
        let cases = root.join("cases/runtime-api");
        for required in [
            cases.join("originals-ready"),
            cases.join("alice-owner-initial.json"),
            cases.join("bob-owner-initial.json"),
            root.join("p/bootstrap-ready"),
            root.join("gateways-ready"),
        ] {
            read_private(&required, 128 * 1024)?;
        }
        match attempt {
            1 => need(
                matches!(std::fs::symlink_metadata(cases.join("prepayment-continuation-started")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                "S25_PREPAYMENT_FIRST_CONTINUATION_ALREADY_STARTED",
            )?,
            2 | 3 => {
                need(
                    read_private(&cases.join("prepayment-continuation-started"), 64)?.as_slice()
                        == b"S25_PRIVATE_PHASE_READY\n",
                    "S25_PREPAYMENT_PRIOR_CONTINUATION_REQUIRED",
                )?;
                if attempt == 3 {
                    need(
                        read_private(&cases.join("prepayment-continuation-started-02"), 64)?
                            .as_slice()
                            == b"S25_PRIVATE_PHASE_READY\n",
                        "S25_PREPAYMENT_PRIOR_CONTINUATION_REQUIRED",
                    )?;
                }
            }
            _ => return Err("S25_PREPAYMENT_CONTINUATION_SELECTOR"),
        }
        if attempt != 3 {
            need(
                matches!(fs::symlink_metadata(cases.join("prepayment-continuation-started-02")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                "S25_PREPAYMENT_SECOND_CONTINUATION_ALREADY_STARTED",
            )?;
        }
        // These gates precede any private wallet open. This is not a general
        // resume selector after confirmation, proof or financial publication.
        for absent in [
            root.join("a.sock"),
            root.join("b.sock"),
            root.join("source/offline-hop-0-candidate.bin"),
            root.join("source/offline-hop-0-manifest.json"),
            cases.join("released-ready"),
            cases.join("complete"),
            cases.join("alice-owner-observe.json"),
            cases.join("bob-owner-observe.json"),
            cases.join("prepayment-continuation-complete"),
            cases.join("prepayment-continuation-completed-02"),
            cases.join("prepayment-continuation-started-03"),
            cases.join("prepayment-continuation-completed-03"),
        ] {
            need(
                matches!(fs::symlink_metadata(absent), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                "S25_NOT_STOPPED_PREPAYMENT_STATE",
            )?;
        }
        Self::load_mode_in_scope("runtime-api", true, root)
    }
    /// Stopped same-attempt metadata audit after the sole confirmation. This
    /// opens the existing unpublished history and admits no actor or proof.
    pub(crate) fn load_s25_retained_financial_audit() -> Check<Self> {
        let root =
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline");
        for (variable, expected) in [
            ("CEC_PNDR_S17_FIXTURE_DIRECTORY", root.join("source")),
            ("CEC_PNDR_S17_CASE_DIRECTORY", root.join("cases")),
        ] {
            let selected = std::env::var_os(variable)
                .map(PathBuf::from)
                .ok_or("FIXTURE_ENVIRONMENT")?;
            need(
                selected == expected && selected.canonicalize().is_ok_and(|p| p == selected),
                "S25_AUDIT_SCOPE",
            )?;
        }
        let cases = root.join("cases/runtime-api");
        need(
            read_private(&cases.join("prepayment-continuation-started-03"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_AUDIT_RETAINED_CONFIRMED_ATTEMPT",
        )?;
        for absent in [
            root.join("a.sock"),
            root.join("b.sock"),
            root.join("source/offline-hop-0-candidate.bin"),
            root.join("source/offline-hop-0-manifest.json"),
            cases.join("released-ready"),
            cases.join("complete"),
            cases.join("prepayment-continuation-completed-03"),
            cases.join("alice-owner-observe.json"),
            cases.join("bob-owner-observe.json"),
        ] {
            need(
                matches!(fs::symlink_metadata(absent),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                "S25_AUDIT_REQUIRES_STOPPED_UNRELEASED_STATE",
            )?;
        }
        Self::load_mode_in_scope("runtime-api", true, root)
    }
    pub(crate) fn load_s25_confirmed_continuation() -> Check<Self> {
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline/cases/runtime-api",
        );
        for name in [
            "financial-continuation-started-01",
            "financial-continuation-completed-01",
        ] {
            need(
                matches!(fs::symlink_metadata(root.join(name)),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                "S25_CONFIRMED_CONTINUATION_ALREADY_SELECTED",
            )?;
        }
        Self::load_s25_retained_financial_audit()
    }
    fn load_s25_runtime_mode(existing: bool) -> Check<Self> {
        let root =
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline");
        for (variable, expected) in [
            ("CEC_PNDR_S17_FIXTURE_DIRECTORY", root.join("source")),
            ("CEC_PNDR_S17_CASE_DIRECTORY", root.join("cases")),
        ] {
            let selected = std::env::var_os(variable)
                .map(PathBuf::from)
                .ok_or("FIXTURE_ENVIRONMENT")?;
            need(
                selected == expected
                    && selected
                        .canonicalize()
                        .is_ok_and(|canonical| canonical == selected),
                "S25_OFFLINE_FIXTURE_SCOPE",
            )?;
        }
        if existing {
            let cases = root.join("cases/runtime-api");
            for absent in [
                root.join("coordinator.plan"),
                root.join("source/offline-hop-0-candidate.bin"),
                cases.join("originals-ready"),
                cases.join("bob"),
                cases.join("alice/role-2"),
            ] {
                need(
                    matches!(fs::symlink_metadata(absent),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                    "S25_NOT_PRE_COORDINATOR",
                )?;
            }
            private_dir(&cases.join("alice/role-1"))?; // Retain the rejected replacement-key artifacts.
            private_dir(&root.join("p"))?;
            need(
                fs::read_dir(root.join("p"))
                    .map_err(|_| "S25_PRE_COORDINATOR_SCOPE")?
                    .next()
                    .is_none(),
                "S25_NOT_PRE_COORDINATOR",
            )?;
        }
        Self::load_mode_in_scope("runtime-api", existing, root)
    }
    pub(crate) fn load_existing_named(name: &str) -> Check<Self> {
        Self::load_mode(name, true)
    }
    pub(crate) fn load_s18_capacity() -> Check<Self> {
        Self::load_mode_in_scope(
            "lifecycle",
            false,
            Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/offline-07",
            ),
        )
    }
    pub(crate) fn load_existing_s18_capacity() -> Check<Self> {
        Self::load_mode_in_scope(
            "lifecycle",
            true,
            Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/offline-06",
            ),
        )
    }
    fn load_mode(name: &str, existing: bool) -> Check<Self> {
        Self::load_mode_in_scope(
            name,
            existing,
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/resumption-01"),
        )
    }
    fn load_mode_in_scope(name: &str, existing: bool, allowed_root: &Path) -> Check<Self> {
        let env_path = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or("FIXTURE_ENVIRONMENT")
        };
        let source = env_path("CEC_PNDR_S17_FIXTURE_DIRECTORY")?;
        let cases_parent = env_path("CEC_PNDR_S17_CASE_DIRECTORY")?;
        private_dir(&cases_parent)?;
        let cases = cases_parent.join(name);
        let helper = env_path("CEC_PNDR_S17_HISTORY_HELPER")?;
        let worker_path = env_path("CEC_PNDR_S17_ENVELOPE_WORKER")?;
        let canonical_scope = |path: &Path| {
            path.is_absolute()
                && path.starts_with(allowed_root)
                && !path.components().any(|part| {
                    matches!(
                        part,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
        };
        need(
            canonical_scope(&source) && canonical_scope(&cases),
            "FIXTURE_SCOPE",
        )?;
        private_dir(&source)?;
        private_dir(cases.parent().ok_or("FIXTURE_SCOPE")?)?;
        if existing {
            private_dir(&cases)?;
        } else {
            new_dir(&cases)?;
        }
        let worker_sha = hex::decode(
            std::env::var("CEC_PNDR_S17_ENVELOPE_WORKER_SHA256")
                .map_err(|_| "FIXTURE_ENVIRONMENT")?,
        )
        .map_err(|_| "WORKER_BINDING")?
        .try_into()
        .map_err(|_| "WORKER_BINDING")?;
        let worker = PinnedWorker::pin(&worker_path, worker_sha).map_err(|_| "WORKER_PIN")?;
        let metadata: serde_json::Value =
            serde_json::from_slice(&read_private(&source.join("cec-fixture.json"), 16384)?)
                .map_err(|_| "FIXTURE_METADATA")?;
        let config = hex::decode(
            metadata["config_hash_hex"]
                .as_str()
                .ok_or("FIXTURE_METADATA")?,
        )
        .map_err(|_| "FIXTURE_METADATA")?
        .try_into()
        .map_err(|_| "FIXTURE_METADATA")?;
        let engine_path = source.join("engine-genesis.json");
        let engine = read_private(&engine_path, 32 * 1024 * 1024)?;
        let genesis = ApplicationGenesis::load_pndr_evaluation(
            &helper,
            &engine_path,
            Sha256::digest(&*engine).into(),
            config,
            cec_crypto::ProfileArtifacts::embedded(),
        )
        .map_err(|error| {
            use cec_abci::genesis::BootstrapError;
            match error {
                BootstrapError::Native(error) => match error.to_string().as_str() {
                    "NATIVE_VERIFIER_IO" => "FIXTURE_GENESIS_HELPER_IO",
                    "NATIVE_VERIFIER_ENCODING" => "FIXTURE_GENESIS_HELPER_ENCODING",
                    "NATIVE_VERIFIER_BINARY_PIN_MISMATCH" => "FIXTURE_GENESIS_HELPER_PIN",
                    "NATIVE_VERIFIER_INPUT_OR_OUTPUT_LIMIT" => "FIXTURE_GENESIS_HELPER_LIMIT",
                    "NATIVE_VERIFIER_REJECTED" => "FIXTURE_GENESIS_HELPER_REJECTED",
                    "NATIVE_VERIFIER_INCOMPLETE_OUTPUT" => "FIXTURE_GENESIS_HELPER_INCOMPLETE",
                    "NATIVE_VERIFIER_CANCELLED" => "FIXTURE_GENESIS_HELPER_CANCELLED",
                    "NATIVE_VERIFIER_TIMEOUT" => "FIXTURE_GENESIS_HELPER_TIMEOUT",
                    _ => "FIXTURE_GENESIS_HELPER_CONTRACT",
                },
                BootstrapError::Wrapper(_) => "FIXTURE_GENESIS_WRAPPER",
                BootstrapError::Ledger(_) => "FIXTURE_GENESIS_LEDGER",
                BootstrapError::Crypto(_) => "FIXTURE_GENESIS_CRYPTO",
                BootstrapError::Contract => "FIXTURE_GENESIS_CONTRACT",
            }
        })?;
        if !existing {
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(cases.join("case-events.txt"))
                .map_err(|_| "CASE_EVENT_CAPTURE")?;
            EVENTS.with(|v| *v.borrow_mut() = Some(file));
        }
        Ok(Self {
            source,
            cases,
            helper,
            genesis,
            worker,
        })
    }
    fn paths<'a>(&'a self, root: &'a Path) -> OwnedPaths<'a> {
        OwnedPaths {
            fixture: self,
            engine: self.source.join("engine-genesis.json"),
            blocks: self.source.join("blocks"),
            pages: root.join("public-pages"),
        }
    }
    pub(crate) fn fresh(&self, name: &str, owner: usize, height: u64) -> Check<Receiver> {
        let root = self.cases.join(name);
        new_dir(&root)?;
        let raw = read_private(&self.source.join(format!("owner-{owner}-seed.bin")), 32)?;
        let seed = Zeroizing::new(raw.as_slice().try_into().map_err(|_| "OWNER_SEED")?);
        let owned = self.paths(&root);
        let paths = owned.borrow();
        let (wallet, view) = pndr_import_history::create_fresh(
            &root.join("wallet"),
            &root.join("keyring"),
            seed,
            &self.genesis,
            &paths,
            height,
        )
        .map_err(|_| "NATIVE_FRESH_RECEIVER")?;
        Ok(Receiver { wallet, view, root })
    }
    pub(crate) fn reopen(&self, receiver: Receiver) -> Check<Receiver> {
        let Receiver { wallet, view, root } = receiver;
        drop((view, wallet));
        let (wallet, view) = pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &self.genesis,
            &root.join("public-pages"),
        )
        .map_err(|_| "NATIVE_RECEIVER_REOPEN")?;
        Ok(Receiver { wallet, view, root })
    }
    pub(crate) fn advance(&self, receiver: &mut Receiver, height: u64) -> Check {
        let owned = self.paths(&receiver.root);
        let paths = owned.borrow();
        receiver.view =
            pndr_import_history::advance(&mut receiver.wallet, &self.genesis, &paths, height)
                .map_err(|_| "NATIVE_HISTORY_ADVANCE")?;
        Ok(())
    }
    pub(crate) fn raw(&self, name: &str) -> Check<Zeroizing<Vec<u8>>> {
        read_private(&self.source.join(name), 32768)
    }
    pub(crate) fn grant(
        &self,
        role: u8,
        generation: u64,
        purpose: Purpose,
    ) -> Check<DeliveryGrant> {
        let raw = self.raw(&format!("delivery-generation-{generation}-seed.bin"))?;
        let seed = raw.as_slice().try_into().map_err(|_| "DELIVERY_SEED")?;
        let context = self.genesis.ledger().context();
        Ok(DeliveryGrant::new(
            seed,
            Context::new(
                context.network,
                context.config,
                context.profile,
                self.genesis.ledger().genesis_hash(),
                purpose,
                role,
                generation,
            )
            .map_err(|_| "DELIVERY_CONTEXT")?,
        ))
    }
    pub(crate) fn expected_nf(
        &self,
        payment: usize,
        role_index: usize,
        owner: usize,
    ) -> Check<[u8; 32]> {
        use orchard::note::{NoteVersion, RandomSeed, Rho};
        let package = Package::decode(&self.raw(&format!("package-{payment}-{role_index}.bin"))?)
            .map_err(|_| "FIXTURE_PACKAGE")?;
        let seed = self.raw(&format!("owner-{owner}-seed.bin"))?;
        let sk = cec_crypto::SpendingKey::from_zip32_seed(&seed, 1, zip32::AccountId::ZERO)
            .map_err(|_| "OWNER_KEY")?;
        let o = &package.opening;
        let rho = Option::from(Rho::from_bytes(&o.rho)).ok_or("FIXTURE_RHO")?;
        let rseed = Option::from(RandomSeed::from_bytes(o.rseed, &rho)).ok_or("FIXTURE_RSEED")?;
        let address = Option::from(cec_crypto::Address::from_raw_address_bytes(&o.address))
            .ok_or("FIXTURE_ADDRESS")?;
        let note = Option::<cec_crypto::Note>::from(cec_crypto::Note::from_parts(
            address,
            orchard::value::NoteValue::from_raw(o.value),
            rho,
            rseed,
            NoteVersion::V3,
        ))
        .ok_or("FIXTURE_NOTE")?;
        Ok(note.nullifier(&FullViewingKey::from(&sk)).to_bytes())
    }
}
struct OwnedPaths<'a> {
    fixture: &'a Fixture,
    engine: PathBuf,
    blocks: PathBuf,
    pages: PathBuf,
}
impl OwnedPaths<'_> {
    fn borrow(&self) -> HistoryPaths<'_> {
        HistoryPaths {
            helper: &self.fixture.helper,
            engine_genesis: &self.engine,
            blocks: &self.blocks,
            pages: &self.pages,
        }
    }
}
thread_local! { static EVENTS:std::cell::RefCell<Option<fs::File>>=const{std::cell::RefCell::new(None)}; }
thread_local! {
    static FINAL_MODE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static CASE_PASSES:std::cell::Cell<u32>=const{std::cell::Cell::new(0)};
}
pub(crate) fn emit(line: &str) -> Check {
    use std::io::Write;
    if FINAL_MODE.with(|v| v.get()) {
        if let Some(name) = line
            .strip_prefix("S17_CASE ")
            .and_then(|v| v.strip_suffix(" PASS"))
        {
            let index = CASES
                .iter()
                .position(|v| *v == name)
                .ok_or("FINAL_UNREGISTERED_CASE")?;
            CASE_PASSES.with(|bits| -> Check {
                let bit = 1u32 << index;
                need(bits.get() & bit == 0, "FINAL_DUPLICATE_CASE_PASS")?;
                bits.set(bits.get() | bit);
                Ok(())
            })?;
        }
    }
    EVENTS.with(|v| {
        let mut borrow = v.borrow_mut();
        let file = borrow.as_mut().ok_or("CASE_EVENT_CAPTURE")?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_data())
            .map_err(|_| "CASE_EVENT_CAPTURE")
    })?;
    println!("{line}");
    Ok(())
}
pub(crate) fn case<T>(name: &'static str, f: impl FnOnce() -> Check<T>) -> Check<T> {
    emit(&format!("S17_CASE {name} START"))?;
    match f() {
        Ok(v) => {
            emit(&format!("S17_CASE {name} PASS"))?;
            Ok(v)
        }
        Err(class) => {
            emit(&format!("S17_CASE {name} FAIL {class}"))?;
            Err(class)
        }
    }
}

use crate::wallet_store::pndr_import::ImportDisposition;
pub(crate) fn enroll(f: &Fixture, r: &mut Receiver, role: u8, generation: u64) -> Check {
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        r.wallet
            .pndr_enroll_delivery(&mut r.view, &f.grant(role, generation, purpose)?)
            .map_err(|_| "NATIVE_DELIVERY_ENROLLMENT")?;
    }
    Ok(())
}
fn intake(f: &Fixture, r: &mut Receiver, stem: &str, reference: &str, cursor: &[u8]) -> Check<u64> {
    let frame = f.raw(&format!("{stem}-frame.bin"))?;
    let reference = if reference.is_empty() {
        None
    } else {
        Some(f.raw(&format!("{reference}-frame.bin"))?)
    };
    r.wallet
        .pndr_intake(
            &mut r.view,
            cursor,
            &frame,
            reference.as_deref().map(|x| x.as_slice()),
            &f.worker,
        )
        .map_err(|_| "NATIVE_DELIVERY_INTAKE")
}
fn publish(f: &Fixture, r: &mut Receiver, id: u64) -> Check<ImportDisposition> {
    let plan = r
        .wallet
        .pndr_prepare(&mut r.view, id, &f.worker, &f.genesis.crypto())
        .map_err(|_| "NATIVE_IMPORT_PREPARE")?;
    let disposition = r
        .wallet
        .pndr_commit(plan)
        .map_err(|_| "NATIVE_IMPORT_COMMIT")?;
    r.wallet
        .refresh_view(&mut r.view)
        .map_err(|_| "NATIVE_VIEW_REFRESH")?;
    Ok(disposition)
}
pub(crate) fn imported(f: &Fixture, r: &mut Receiver, stem: &str, reference: &str) -> Check<u64> {
    let id = intake(f, r, stem, reference, b"local-delivery-data")?;
    need(
        publish(f, r, id)? == ImportDisposition::Imported,
        "NATIVE_IMPORT_EXPECTED",
    )?;
    Ok(id)
}
pub(crate) fn note_count(r: &mut Receiver) -> Check<usize> {
    Ok(r.wallet
        .store
        .inspection_notes_and_locks()
        .map_err(|_| "NATIVE_NOTE_INSPECTION")?
        .0
        .len())
}
pub(crate) fn eligible(r: &mut Receiver, nf: [u8; 32]) -> bool {
    r.wallet.pndr_eligible(&mut r.view, nf).is_ok()
}

/// Fixed denominator, frozen before any integrated execution.
pub(crate) const CASES: [&str; 32] = [
    "T01.command_and_intent",
    "T01.changed_command_refused",
    "T01.reservation_precedes_signing",
    "T01.honest_recipient_change_capture",
    "T02.nd1_note_and_final_reference",
    "T02.recovery_keys_and_copy_inventory",
    "T02.exact_signed_outbox_recoverable",
    "T02.acyclic_complete_manifest",
    "T03.two_provider_complete_positive",
    "T03.one_copy_or_same_domain_refused",
    "T03.exact_receipt_intent",
    "T03.missing_recipient_dependency",
    "T04.missing_change_or_financial_state",
    "T04.catalog_and_key_completeness",
    "T04.readback_and_storage_uncertainty",
    "T04.capacity_and_retention",
    "T05.normal_dispatch",
    "T05.manual_and_automatic_retry",
    "T05.owner_signed_export",
    "T05.helpers_and_route_coverage",
    "T06.restored_ordinary_outbox",
    "T06.unsupported_monetary_routes",
    "T06.fence_before_escape_decision",
    "T06.escape_decision_before_fence",
    "T07.kill_signed_private",
    "T07.kill_protected_before_escape",
    "T07.kill_after_sink_before_reply",
    "T07.repeated_confirm_no_regeneration",
    "T08.errors_never_unlock",
    "T08.authentic_terminal_reconciliation",
    "T08.changed_dependency_requires_recheck",
    "T08.legacy_privacy_and_committed_closure",
];

/// These cases run in independently checked selectors/external closure.
/// No missing bit is inserted: every other named case must actually emit PASS.
fn required_main_case_mask() -> Check<u32> {
    let mut mask = 0u32;
    let mut main_count = 0;
    for (index, name) in CASES.iter().enumerate() {
        if matches!(
            *name,
            "T04.capacity_and_retention"
                | "T06.fence_before_escape_decision"
                | "T06.escape_decision_before_fence"
                | "T08.legacy_privacy_and_committed_closure"
        ) {
            continue;
        }
        mask |= 1u32 << index;
        main_count += 1;
    }
    need(main_count == 28, "FINAL_MAIN28_DECLARATION")?;
    Ok(mask)
}

/// A terminal diagnostic retains its actual 13 cases. These independent
/// negatives/crashes are omitted and therefore remain NOT_RUN in the reader;
/// this mask never substitutes for the unchanged full-main28 requirement.
fn required_terminal_case_mask() -> Check<u32> {
    let mut mask = required_main_case_mask()?;
    for name in [
        "T03.one_copy_or_same_domain_refused",
        "T03.exact_receipt_intent",
        "T03.missing_recipient_dependency",
        "T04.missing_change_or_financial_state",
        "T04.catalog_and_key_completeness",
        "T04.readback_and_storage_uncertainty",
        "T05.manual_and_automatic_retry",
        "T05.owner_signed_export",
        "T05.helpers_and_route_coverage",
        "T06.unsupported_monetary_routes",
        "T07.kill_signed_private",
        "T07.kill_protected_before_escape",
        "T07.kill_after_sink_before_reply",
        "T08.errors_never_unlock",
        "T08.changed_dependency_requires_recheck",
    ] {
        let index = CASES
            .iter()
            .position(|case| *case == name)
            .ok_or("FINAL_UNREGISTERED_CASE")?;
        mask &= !(1u32 << index);
    }
    need(mask.count_ones() == 13, "TERMINAL_FOCUSED_DECLARATION")?;
    Ok(mask)
}

pub(crate) fn write_private_new(path: &Path, bytes: &[u8]) -> Check {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "PRIVATE_FIXTURE_WRITE")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "PRIVATE_FIXTURE_SYNC")
}
impl Fixture {
    pub(crate) fn fresh_sender(&self, name: &str) -> Check<Receiver> {
        let mut alice = self.fresh(name, 1, 3)?;
        enroll(self, &mut alice, 1, 1)?;
        imported(self, &mut alice, "package-0-0", "package-0-0-reference")?;
        let nf = self.expected_nf(0, 0, 1)?;
        need(eligible(&mut alice, nf), "S17_ELIGIBLE_IMPORTED_INPUT")?;
        let mut alice = self.reopen(alice)?;
        need(eligible(&mut alice, nf), "S17_ELIGIBLE_REOPENED_INPUT")?;
        Ok(alice)
    }
}

#[test]
#[ignore = "explicit fresh S17 offline fixture required"]
fn fresh_offline_parent_is_eligible() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = (|| -> Check {
        let fixture = Fixture::load_named("development-import")?;
        let mut alice = fixture.fresh_sender("alice")?;
        need(note_count(&mut alice)? == 1, "S17_SINGLE_IMPORTED_INPUT")?;
        Ok(())
    })();
    if result.is_err() {
        eprintln!("S17_NATIVE_TEST FAIL S17_NATIVE_TEST_FAILED");
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

/// Exact originally enrolled service/recovery references. These are obtained
/// from the real independently provisioned local services before creating the
/// signed contact, never inferred from a coverage response under test.
pub(crate) struct EnrollmentRefs {
    pub(crate) recovery_key: [u8; 1216],
    pub(crate) directory: [u8; 32],
    pub(crate) arrangement: [u8; 32],
    pub(crate) policy: [u8; 32],
    pub(crate) locator: [u8; 32],
}

impl Fixture {
    pub(crate) fn original_policy(
        &self,
        owner: usize,
        role: u8,
        delivery: &[u8],
        refs: &EnrollmentRefs,
        retain: &Path,
        now: u64,
        until: u64,
    ) -> Check<crate::pndr_send_contact::CheckedReceivingPolicy> {
        let issuer = cec_crypto::pndr_contacts::ContactIssuer::generate()
            .map_err(|_| "CONTACT_ROOT_GENERATE")?;
        self.original_policy_with_issuer(owner, role, delivery, refs, retain, now, until, &issuer)
    }
    /// The owner retains this independent application issuer through its explicit
    /// private configuration. Existing callers still use the disposable wrapper.
    pub(crate) fn original_policy_with_issuer(
        &self,
        owner: usize,
        role: u8,
        delivery: &[u8],
        refs: &EnrollmentRefs,
        retain: &Path,
        now: u64,
        until: u64,
        issuer: &cec_crypto::pndr_contacts::ContactIssuer,
    ) -> Check<crate::pndr_send_contact::CheckedReceivingPolicy> {
        use cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
        need(
            delivery.len() == 1216
                && [refs.directory, refs.arrangement, refs.policy, refs.locator]
                    .iter()
                    .all(|v| *v != [0; 32]),
            "CONTACT_ENROLLMENT_REFS",
        )?;
        let seed = self.raw(&format!("owner-{owner}-seed.bin"))?;
        let sk = cec_crypto::SpendingKey::from_zip32_seed(&seed, 1, zip32::AccountId::ZERO)
            .map_err(|_| "OWNER_KEY")?;
        let scope = if role == 2 {
            Scope::Internal
        } else {
            Scope::External
        };
        let address = FullViewingKey::from(&sk)
            .address_at(0u32, scope)
            .to_raw_address_bytes();
        let root = issuer.public_key().contact_exchange_bytes();
        let domain = self.genesis.ledger().context();
        let context = Context::new(
            domain.network,
            domain.config,
            domain.profile,
            self.genesis.ledger().genesis_hash(),
            Purpose::Note,
            role,
            1,
        )
        .map_err(|_| "CONTACT_CONTEXT")?;
        let mut body = Vec::with_capacity(BUNDLE_BODY_LEN + 64);
        body.extend(b"PNDRS08B\x01");
        body.extend(1u16.to_be_bytes());
        body.extend(root);
        for domain in [
            context.network(),
            context.config(),
            context.profile(),
            context.genesis(),
        ] {
            body.extend(domain);
        }
        body.extend(1u64.to_be_bytes());
        body.extend([0; 32]);
        body.extend(now.to_be_bytes());
        body.extend(until.to_be_bytes());
        body.push(3);
        body.extend(address);
        body.extend(1u64.to_be_bytes());
        body.extend(delivery);
        body.extend(1u64.to_be_bytes());
        body.extend(refs.recovery_key);
        body.push(0);
        for suite in [0x647au16, 1, 3] {
            body.extend(suite.to_be_bytes());
        }
        for field in [refs.directory, refs.arrangement, refs.policy, refs.locator] {
            body.extend(field);
        }
        body.push(1);
        need(body.len() == BUNDLE_BODY_LEN, "CONTACT_CANONICAL_BODY")?;
        let signature = issuer.sign_bundle(&body).map_err(|_| "CONTACT_SIGN")?;
        body.extend(signature);
        new_dir(retain)?;
        write_private_new(&retain.join("independent-root.bin"), &root)?;
        write_private_new(&retain.join("signed-original-bundle.bin"), &body)?;
        // The sender never receives issuer authority or recipient delivery seed.
        let saved_root = read_private(&retain.join("independent-root.bin"), 32)?;
        crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            &body,
            saved_root
                .as_slice()
                .try_into()
                .map_err(|_| "CONTACT_ROOT_LENGTH")?,
            &context,
            now,
        )
        .map_err(|_| "CONTACT_CHECKED_ORIGINAL")
    }
}

pub(crate) struct RecoveryEnrollment {
    pub(crate) original: crate::wallet_store::pndr_recovery::Original,
    pub(crate) backend: PathBuf,
    pub(crate) public_key: [u8; 1216],
    pub(crate) protected_key: crate::wallet_store::pndr_recovery::CheckedRecoveryKey,
}
impl Fixture {
    /// Receiver-owned provisioning happens before any new payment intent.
    /// Only `public_key` and the opaque protected record enter sender planning.
    pub(crate) fn recovery_enrollment(
        &self,
        receiver: &mut Receiver,
        role: u8,
        worker: &crate::wallet_store::pndr_recovery::PinnedArchiveWorker,
        delivery_seed: &[u8],
        root: &Path,
    ) -> Check<RecoveryEnrollment> {
        use crate::wallet_store::pndr_recovery;
        new_dir(root)?;
        need(delivery_seed.len() == 32, "DELIVERY_SEED")?;
        let original = pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
            .map_err(|_| "ORIGINAL_NATIVE_ENROLLMENT")?;
        let backend = root.join("original-recovery-backend");
        worker
            .enroll_original(&original, &backend, root)
            .map_err(|_| "ORIGINAL_OWNER_ENROLLMENT")?;
        let domain = self.genesis.ledger().context();
        let note_context = Context::new(
            domain.network,
            domain.config,
            domain.profile,
            self.genesis.ledger().genesis_hash(),
            Purpose::Note,
            role,
            1,
        )
        .map_err(|_| "DELIVERY_CONTEXT")?;
        let reference_context = Context::new(
            domain.network,
            domain.config,
            domain.profile,
            self.genesis.ledger().genesis_hash(),
            Purpose::LaterReference,
            role,
            1,
        )
        .map_err(|_| "DELIVERY_CONTEXT")?;
        let seed32: [u8; 32] = delivery_seed.try_into().map_err(|_| "DELIVERY_SEED")?;
        let protected_key = worker
            .protect_delivery_key(
                &original,
                &backend,
                &note_context,
                &reference_context,
                &seed32,
                root,
            )
            .map_err(|_| "ENROLLED_DELIVERY_KEY_PROTECTION")?;
        let public_key = protected_key
            .recovery_public()
            .try_into()
            .map_err(|_| "ORIGINAL_RECOVERY_PUBLIC_KEY")?;
        Ok(RecoveryEnrollment {
            original,
            backend,
            public_key,
            protected_key,
        })
    }
}

pub(crate) struct NativeCandidate {
    pub(crate) alice: Receiver,
    pub(crate) command: [u8; 32],
}
fn encode_private(value: &impl serde::Serialize) -> Check<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(|_| "NATIVE_PRIVATE_CODEC")
}
impl Fixture {
    pub(crate) fn prepare_native_candidate(
        &self,
        mut alice: Receiver,
        recipient: &crate::pndr_send_contact::CheckedReceivingPolicy,
        sender: &crate::pndr_send_contact::CheckedReceivingPolicy,
        sealer: &crate::pndr_seal::PinnedSealWorker,
        authority: Option<std::sync::Arc<cec_abci::pndr_publication::Authority>>,
    ) -> Check<NativeCandidate> {
        use crate::{PaymentRequest, WalletError, wallet_v2::pndr_send::PndrBegin};
        use rand_core::{OsRng, RngCore};
        let mut command = [0; 32];
        OsRng.fill_bytes(&mut command);
        let receiver = Option::<cec_crypto::Address>::from(
            cec_crypto::Address::from_raw_address_bytes(&recipient.destination()),
        )
        .ok_or("NATIVE_DESTINATION")?;
        let request = PaymentRequest {
            network: self.genesis.ledger().context().network,
            receiver,
            amount: 500,
        };
        let before = alice
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .clone();
        let (proof, reopened) = case("T01.command_and_intent", || {
            let proof = match alice
                .wallet
                .pndr_begin_send(
                    &mut alice.view,
                    command,
                    &request,
                    recipient,
                    sender,
                    recipient.trusted_now().max(sender.trusted_now()),
                )
                .map_err(|_| "NATIVE_BEGIN_SEND")?
            {
                PndrBegin::Proof(proof) => proof,
                PndrBegin::Retained => return Err("NATIVE_NEW_COMMAND_EXPECTED"),
            };
            need(proof.command_id() == command, "NATIVE_STABLE_COMMAND")?;
            let intent = alice
                .wallet
                .store
                .intent_data(&command)
                .map_err(|_| "NATIVE_INTENT_READ")?;
            let saved = alice
                .wallet
                .store
                .pndr_send_request(&command)
                .map_err(|_| "NATIVE_REQUEST_READ")?
                .ok_or("NATIVE_REQUEST_READ")?;
            need(
                intent.id == command
                    && intent.amount == 500
                    && intent.change == 199
                    && intent.original.is_none()
                    && saved.amount == 500
                    && saved.fee == 1
                    && saved.recipient_policy == recipient.signed_bundle()
                    && saved.sender_policy == sender.signed_bundle()
                    && saved.completion_reserve >= 32768
                    && intent.inputs == vec![self.expected_nf(0, 0, 1)?],
                "NATIVE_DURABLE_COMMAND_ASSOCIATION",
            )?;
            let retained_metadata = alice
                .wallet
                .store
                .metadata()
                .map_err(|_| "NATIVE_METADATA")?;
            need(
                retained_metadata.completion.ordinary_open > before.completion.ordinary_open
                    && retained_metadata.completion.object_assigned_highwater
                        > before.completion.object_assigned_highwater
                    && retained_metadata.completion.head_assigned_highwater
                        > before.completion.head_assigned_highwater
                    && retained_metadata.completion.object_remaining > 0
                    && retained_metadata.completion.head_remaining > 0,
                "NATIVE_COMPLETION_CAPACITY_RESERVED",
            )?;
            let intent_bytes = encode_private(&intent)?;
            let request_bytes = encode_private(&saved)?;
            let mut reopened = if let Some(authority) = authority {
                self.reopen_with_authority(alice, authority)?
            } else {
                self.reopen(alice)?
            };
            need(
                encode_private(
                    &reopened
                        .wallet
                        .store
                        .intent_data(&command)
                        .map_err(|_| "NATIVE_INTENT_READ")?,
                )? == intent_bytes
                    && encode_private(
                        &reopened
                            .wallet
                            .store
                            .pndr_send_request(&command)
                            .map_err(|_| "NATIVE_REQUEST_READ")?
                            .ok_or("NATIVE_REQUEST_READ")?,
                    )? == request_bytes,
                "NATIVE_REOPEN_INTENT_ASSOCIATION",
            )?;
            Ok((proof, reopened))
        })?;
        alice = reopened;
        case("T01.changed_command_refused", || {
            let snapshot = encode_private(
                alice
                    .wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?,
            )?;
            for changed in [
                PaymentRequest {
                    network: request.network,
                    receiver: request.receiver,
                    amount: 501,
                },
                PaymentRequest {
                    network: request.network,
                    receiver: FullViewingKey::from(
                        &cec_crypto::SpendingKey::from_zip32_seed(
                            &self.raw("owner-0-seed.bin")?,
                            1,
                            zip32::AccountId::ZERO,
                        )
                        .map_err(|_| "OWNER_KEY")?,
                    )
                    .address_at(0u32, Scope::External),
                    amount: 500,
                },
            ] {
                need(
                    matches!(
                        alice.wallet.pndr_begin_send(
                            &mut alice.view,
                            command,
                            &changed,
                            recipient,
                            sender,
                            recipient.trusted_now().max(sender.trusted_now())
                        ),
                        Err(WalletError::Request)
                    ),
                    "CHANGED_COMMAND_EXACT_REQUEST_REFUSAL",
                )?;
            }
            let alternate_issuer = cec_crypto::pndr_contacts::ContactIssuer::generate()
                .map_err(|_| "CONTACT_ROOT_GENERATE")?;
            let alternate_root = alternate_issuer.public_key().contact_exchange_bytes();
            let mut changed_body =
                recipient.signed_bundle()[..cec_crypto::pndr_contacts::BUNDLE_BODY_LEN].to_vec();
            changed_body[11..43].copy_from_slice(&alternate_root);
            changed_body[cec_crypto::pndr_contacts::BUNDLE_BODY_LEN - 2] ^= 1;
            let signature = alternate_issuer
                .sign_bundle(&changed_body)
                .map_err(|_| "CONTACT_SIGN")?;
            changed_body.extend(signature);
            let changed_policy = crate::pndr_send_contact::CheckedReceivingPolicy::verify(
                &changed_body,
                alternate_root,
                recipient.context(),
                recipient.trusted_now(),
            )
            .map_err(|_| "CHANGED_POLICY_CHECKED")?;
            need(
                matches!(
                    alice.wallet.pndr_begin_send(
                        &mut alice.view,
                        command,
                        &request,
                        &changed_policy,
                        sender,
                        recipient.trusted_now().max(sender.trusted_now())
                    ),
                    Err(WalletError::Request)
                ),
                "CHANGED_POLICY_EXACT_COMMAND_REFUSAL",
            )?;
            let verified_later = |policy: &crate::pndr_send_contact::CheckedReceivingPolicy| {
                let root: [u8; 32] = policy.signed_bundle()[11..43]
                    .try_into()
                    .map_err(|_| "CONTACT_ROOT_LENGTH")?;
                crate::pndr_send_contact::CheckedReceivingPolicy::verify(
                    policy.signed_bundle(),
                    root,
                    policy.context(),
                    policy.trusted_now() + 1,
                )
                .map_err(|_| "LATER_SAME_POLICY_REVERIFIED")
            };
            let recipient_later = verified_later(recipient)?;
            let sender_later = verified_later(sender)?;
            need(
                matches!(
                    alice.wallet.pndr_begin_send(
                        &mut alice.view,
                        command,
                        &request,
                        &recipient_later,
                        &sender_later,
                        recipient_later
                            .trusted_now()
                            .max(sender_later.trusted_now())
                    ),
                    Ok(PndrBegin::Retained)
                ),
                "LATER_NOW_SAME_COMMAND_RETAINED",
            )?;
            need(
                matches!(
                    alice.wallet.pndr_begin_send(
                        &mut alice.view,
                        command,
                        &request,
                        recipient,
                        sender,
                        recipient.trusted_now().max(sender.trusted_now())
                    ),
                    Ok(PndrBegin::Retained)
                ) && encode_private(
                    alice
                        .wallet
                        .store
                        .metadata()
                        .map_err(|_| "NATIVE_METADATA")?,
                )? == snapshot,
                "CHANGED_COMMAND_PRESERVES_ORIGINAL",
            )
        })?;
        case("T01.reservation_precedes_signing", || {
            let intent = alice
                .wallet
                .store
                .intent_data(&command)
                .map_err(|_| "NATIVE_INTENT_READ")?;
            need(
                intent.change_index == Some(before.next_change) && intent.witnesses.len() == 1,
                "NATIVE_RESERVED_CHANGE_AND_PATH",
            )?;
            let (_, locks) = alice
                .wallet
                .store
                .inspection_notes_and_locks()
                .map_err(|_| "NATIVE_LOCK_INSPECTION")?;
            need(
                locks.len() == 1
                    && locks[0].0 == intent.inputs[0]
                    && locks[0].1.original == command,
                "NATIVE_RESERVATION_BEFORE_PROOF",
            )?;
            need(
                alice
                    .wallet
                    .store
                    .pndr_outbox(&command)
                    .map_err(|_| "NATIVE_OUTBOX_READ")?
                    .is_none(),
                "NO_SIGNED_BYTES_BEFORE_PROOF",
            )?;
            let mut blocked = command;
            blocked[0] ^= 1;
            need(
                matches!(
                    alice.wallet.pndr_begin_send(
                        &mut alice.view,
                        blocked,
                        &request,
                        recipient,
                        sender,
                        recipient.trusted_now().max(sender.trusted_now())
                    ),
                    Err(WalletError::Insufficient)
                ),
                "FAILED_RESERVATION_PREVENTS_PROOF",
            )?;
            Ok(())
        })?;
        case("T01.honest_recipient_change_capture", || {
            alice
                .wallet
                .refresh_view(&mut alice.view)
                .map_err(|_| "NATIVE_VIEW_REFRESH")?;
            emit("S17_OPERATION PROOF START")?;
            let result = alice
                .wallet
                .pndr_prove_current(
                    &mut alice.view,
                    &self.genesis.crypto(),
                    proof,
                    recipient.trusted_now().max(sender.trusted_now()),
                )
                .map_err(|_| "NATIVE_PROOF_JOB")?;
            emit("S17_OPERATION PROOF PASS")?;
            let tx = alice
                .wallet
                .pndr_commit_signed(&mut alice.view, &self.genesis.crypto(), result)
                .map_err(|_| "NATIVE_SIGNED_COMMIT")?;
            alice
                .wallet
                .refresh_view(&mut alice.view)
                .map_err(|_| "NATIVE_VIEW_REFRESH")?;
            let outbox = alice
                .wallet
                .store
                .pndr_outbox(&command)
                .map_err(|_| "NATIVE_OUTBOX_READ")?
                .ok_or("NATIVE_OUTBOX_READ")?;
            need(
                outbox.tx == tx && outbox.packages.len() == 2 && outbox.references.len() == 2,
                "NATIVE_RECIPIENT_AND_CHANGE_CAPTURE",
            )?;
            let public =
                cec_crypto::pndr_public::parse(&outbox.bytes).map_err(|_| "NATIVE_PUBLIC_PARSE")?;
            let mut slots = Vec::new();
            for (i, raw) in outbox.packages.iter().enumerate() {
                let package = Package::decode(raw).map_err(|_| "NATIVE_PACKAGE_DECODE")?;
                need(
                    package.role == (i + 1) as u8
                        && package.eid == outbox.eid
                        && package.opening.value == [500, 199][i]
                        && package.opening.address
                            == [recipient.destination(), sender.destination()][i]
                        && public.effects.actions[package.slot as usize].cmx == package.opening.cmx,
                    "NATIVE_SHUFFLED_CAPTURE_ASSOCIATION",
                )?;
                slots.push(package.slot);
            }
            need(
                slots[0] != slots[1] && public.effects.balance == 1,
                "NATIVE_SHUFFLED_CAPTURE_DISTINCT",
            )?;
            // The ordinary monetary verifier independently checks these exact
            // retained bytes. Inclusion is deliberately absent before the gate.
            let replay = cec_abci::observer::VerifiedReplay::replay_until(
                &self.genesis,
                &self.helper,
                &self.source.join("engine-genesis.json"),
                &self.source.join("blocks"),
                3,
                std::time::Instant::now() + std::time::Duration::from_secs(120),
            )
            .map_err(|_| "AUTHENTIC_BASELINE_REPLAY")?;
            need(
                replay.ledger().state_hash() == alice.view.state_hash(),
                "AUTHENTIC_SENDER_SNAPSHOT",
            )?;
            self.genesis
                .crypto()
                .verify_checked_payment(
                    &outbox.bytes,
                    &replay.ledger().payment_context(),
                    &replay.ledger().genesis_hash(),
                    replay.ledger().accepted_roots(),
                    replay.ledger().descriptor().payment_profile(),
                )
                .map_err(|_| "NATIVE_SIGNED_INDEPENDENT_VERIFY")?;
            need(
                alice
                    .view
                    .applied(&tx)
                    .map_err(|_| "NATIVE_HISTORY_QUERY")?
                    .is_none(),
                "NEW_CANDIDATE_NOT_PREACCEPTED",
            )
        })?;
        // Protecting the new candidate uses the genuine product public-key-only
        // caller, not the fixture process used for the historical parent note.
        case("T02.nd1_note_and_final_reference", || {
            alice
                .wallet
                .pndr_seal_outbox(
                    &mut alice.view,
                    command,
                    sealer,
                    std::time::Duration::from_secs(30),
                    recipient.trusted_now().max(sender.trusted_now()),
                )
                .map_err(|_| "NATIVE_PRODUCT_SEAL")?;
            let first = alice
                .wallet
                .store
                .pndr_frames(&command)
                .map_err(|_| "NATIVE_FRAMES_READ")?
                .ok_or("NATIVE_FRAMES_READ")?;
            need(first.len() == 2, "NATIVE_COMPLETE_FRAMES")?;
            let exact = alice
                .wallet
                .store
                .pndr_outbox(&command)
                .map_err(|_| "NATIVE_OUTBOX_READ")?
                .ok_or("NATIVE_OUTBOX_READ")?;
            for (i, row) in first.iter().enumerate() {
                let seed = self.raw(&format!(
                    "{}-delivery-seed.bin",
                    if i == 0 { "recipient" } else { "sender" }
                ))?;
                for (purpose, frame) in [
                    (Purpose::Note, &row.note),
                    (Purpose::LaterReference, &row.reference),
                ] {
                    let domain = self.genesis.ledger().context();
                    let context = Context::new(
                        domain.network,
                        domain.config,
                        domain.profile,
                        self.genesis.ledger().genesis_hash(),
                        purpose,
                        (i + 1) as u8,
                        1,
                    )
                    .map_err(|_| "DELIVERY_CONTEXT")?;
                    let grant = DeliveryGrant::new(
                        seed.as_slice().try_into().map_err(|_| "DELIVERY_SEED")?,
                        context,
                    );
                    let opened = crate::pndr_envelope::open(
                        &self.worker,
                        &grant,
                        frame,
                        std::time::Duration::from_secs(30),
                    )
                    .map_err(|_| "SEPARATE_RECEIVER_OPEN")?;
                    need(
                        opened.request_bound() && opened.child_exit_code() == 0,
                        "SEPARATE_RECEIVER_BOUND_OPEN",
                    )?;
                    let plaintext = match purpose {
                        Purpose::Note => opened
                            .package()
                            .map_err(|_| "SEPARATE_RECEIVER_NOTE")?
                            .encode()
                            .map_err(|_| "SEPARATE_RECEIVER_NOTE")?,
                        Purpose::LaterReference => opened
                            .reference()
                            .map_err(|_| "SEPARATE_RECEIVER_REFERENCE")?
                            .encode()
                            .map_err(|_| "SEPARATE_RECEIVER_REFERENCE")?,
                    };
                    let expected = if purpose == Purpose::Note {
                        &exact.packages[i]
                    } else {
                        &exact.references[i]
                    };
                    need(
                        plaintext.as_slice() == expected.as_slice(),
                        "SEPARATE_RECEIVER_EXACT_CONTENT",
                    )?;
                }
            }
            alice
                .wallet
                .pndr_seal_outbox(
                    &mut alice.view,
                    command,
                    sealer,
                    std::time::Duration::from_secs(30),
                    recipient.trusted_now().max(sender.trusted_now()),
                )
                .map_err(|_| "NATIVE_EXACT_SEAL_RETRY")?;
            need(
                alice
                    .wallet
                    .store
                    .pndr_frames(&command)
                    .map_err(|_| "NATIVE_FRAMES_READ")?
                    == Some(first),
                "NATIVE_EXACT_RETAINED_FRAMES",
            )
        })?;
        Ok(NativeCandidate { alice, command })
    }
}

pub(crate) struct ProviderProcess {
    executable: fs::File,
    child: std::process::Child,
    pub(crate) endpoint: PathBuf,
    pub(crate) root: PathBuf,
}
impl ProviderProcess {
    pub(crate) fn start(
        root: &Path,
        alice: &RecoveryEnrollment,
        bob: &RecoveryEnrollment,
        provider_path: &Path,
        provider_hash: [u8; 32],
        archive_path: &Path,
        archive_hash: [u8; 32],
    ) -> Check<Self> {
        Self::start_selected(
            root,
            alice,
            bob,
            provider_path,
            provider_hash,
            archive_path,
            archive_hash,
            false,
        )
    }
    pub(crate) fn start_s19(
        root: &Path,
        alice: &RecoveryEnrollment,
        bob: &RecoveryEnrollment,
        provider_path: &Path,
        provider_hash: [u8; 32],
        archive_path: &Path,
        archive_hash: [u8; 32],
    ) -> Check<Self> {
        Self::start_selected(
            root,
            alice,
            bob,
            provider_path,
            provider_hash,
            archive_path,
            archive_hash,
            true,
        )
    }
    fn start_selected(
        root: &Path,
        alice: &RecoveryEnrollment,
        bob: &RecoveryEnrollment,
        provider_path: &Path,
        provider_hash: [u8; 32],
        archive_path: &Path,
        archive_hash: [u8; 32],
        original_recovery: bool,
    ) -> Check<Self> {
        use std::{
            io::Read,
            os::{fd::AsRawFd, unix::process::CommandExt},
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        new_dir(root)?;
        let alice_original = root.join("alice-original");
        let bob_original = root.join("bob-original");
        write_private_new(&alice_original, &alice.original.0)?;
        write_private_new(&bob_original, &bob.original.0)?;
        let clock = root.join("clock");
        write_private_new(&clock, &100u64.to_be_bytes())?;
        let mut plan = if original_recovery {
            b"PNDRS19D\x01"
        } else {
            b"PNDRS17D\x01"
        }
        .to_vec();
        plan.push(1);
        for path in [
            root,
            &alice_original,
            &bob_original,
            &clock,
            &alice.backend,
            archive_path,
        ] {
            let bytes = path.to_str().ok_or("PROVIDER_PLAN_PATH")?.as_bytes();
            need(bytes.len() <= 1000, "PROVIDER_PLAN_PATH")?;
            plan.extend((bytes.len() as u32).to_be_bytes());
            plan.extend(bytes);
        }
        plan.extend(archive_hash);
        let plan_path = root.join("provider-plan");
        write_private_new(&plan_path, &plan)?;
        let mut executable = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(provider_path)
            .map_err(|_| "PROVIDER_EXECUTABLE_PIN")?;
        let m = executable
            .metadata()
            .map_err(|_| "PROVIDER_EXECUTABLE_PIN")?;
        need(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o222 == 0
                && m.mode() & 0o111 != 0
                && m.len() > 0
                && m.len() < 2 * 1024 * 1024 * 1024,
            "PROVIDER_EXECUTABLE_PIN",
        )?;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = executable
                .read(&mut buffer)
                .map_err(|_| "PROVIDER_EXECUTABLE_PIN")?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        need(
            <[u8; 32]>::from(hash.finalize()) == provider_hash,
            "PROVIDER_EXECUTABLE_PIN",
        )?;
        let private_new = |path: &Path| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|_| "PROVIDER_CAPTURE_CREATE")
        };
        let stdout = private_new(&root.join("stdout"))?;
        let stderr = private_new(&root.join("stderr"))?;
        let fd = executable.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{fd}"));
        command
            .arg(&plan_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0
                    || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                    || libc::fcntl(fd, libc::F_SETFD, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                libc::umask(0o077);
                Ok(())
            });
        }
        let child = command.spawn().map_err(|_| "PROVIDER_CHILD_SPAWN")?;
        let mut process = Self {
            executable,
            child,
            endpoint: root.join("c.sock"),
            root: root.to_path_buf(),
        };
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            if process.endpoint.exists()
                && root.join("enrollment").is_file()
                && root.join("writer-context").is_file()
            {
                break;
            }
            need(
                process
                    .child
                    .try_wait()
                    .map_err(|_| "PROVIDER_CHILD_WAIT")?
                    .is_none(),
                "PROVIDER_CHILD_PREMATURE_EXIT",
            )?;
            need(Instant::now() < deadline, "PROVIDER_START_TIMEOUT")?;
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(process)
    }
}
impl Drop for ProviderProcess {
    fn drop(&mut self) {
        use std::{
            os::unix::process::ExitStatusExt,
            time::{Duration, Instant},
        };
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    unsafe {
                        libc::kill(-(self.child.id() as i32), libc::SIGKILL);
                    }
                    let _ = self.child.kill();
                    break self.child.wait().ok();
                }
            }
        };
        let receipt = serde_json::json!({"actual_exit":status.and_then(|s|s.code()),"actual_signal":status.and_then(|s|s.signal())});
        if let Ok(raw) = serde_json::to_vec(&receipt) {
            let _ = write_private_new(&self.root.join("wait.json"), &raw);
        }
    }
}

impl Fixture {
    pub(crate) fn bootstrap_native_publication(
        &self,
        alice: &mut Receiver,
        original: &crate::wallet_store::pndr_recovery::Original,
        provider: &ProviderProcess,
        verifier_path: &Path,
        verifier_hash: [u8; 32],
    ) -> Check<std::sync::Arc<cec_abci::pndr_publication::Authority>> {
        let enrollment = read_private(&provider.root.join("enrollment"), 16384)?;
        let capacity = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| "PROVIDER_NATIVE_CAPACITY")?
            .0
            .capacity;
        let transport = std::sync::Arc::new(
            cec_abci::pndr_transport::UnixTransport::new_for_capacity(&provider.endpoint, capacity)
                .map_err(|_| "PROVIDER_NATIVE_TRANSPORT")?,
        );
        let transport = inclusion_fixture::wrap(self, transport)?;
        self.bootstrap_native_publication_transport(
            alice,
            original,
            provider,
            verifier_path,
            verifier_hash,
            transport,
        )
    }
    fn bootstrap_native_publication_transport(
        &self,
        alice: &mut Receiver,
        original: &crate::wallet_store::pndr_recovery::Original,
        provider: &ProviderProcess,
        verifier_path: &Path,
        verifier_hash: [u8; 32],
        transport: std::sync::Arc<dyn cec_abci::pndr_publication::Transport>,
    ) -> Check<std::sync::Arc<cec_abci::pndr_publication::Authority>> {
        use cec_abci::pndr_publication::{Authority, Floor};
        let enrollment = read_private(&provider.root.join("enrollment"), 16384)?;
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| "PROVIDER_ORIGINAL_ENROLLMENT")?;
        let writer = read_private(&provider.root.join("writer-context"), 40)?;
        need(writer.len() == 40, "PROVIDER_WRITER_CONTEXT")?;
        let generation = u64::from_be_bytes(
            writer[..8]
                .try_into()
                .map_err(|_| "PROVIDER_WRITER_CONTEXT")?,
        );
        let session = writer[8..]
            .try_into()
            .map_err(|_| "PROVIDER_WRITER_CONTEXT")?;
        let verifier_root = self.cases.join("native-archive-verifier");
        new_dir(&verifier_root)?;
        let verifier = std::sync::Arc::new(
            cec_abci::pndr_archive::Verifier::pin(verifier_path, verifier_hash, &verifier_root, 60)
                .map_err(|_| "NATIVE_ARCHIVE_VERIFIER_PIN")?,
        );
        let floor = Floor::genesis(&pair).map_err(|_| "PROVIDER_ORIGINAL_FLOOR")?;

        let authority = std::sync::Arc::new(
            Authority::connect(pair, generation, session, [floor; 2], transport, verifier)
                .map_err(|_| "NATIVE_PUBLICATION_AUTHORITY")?,
        );
        let archive = self.cases.join("initial-native.archive");
        crate::wallet_store::pndr_recovery::export_joint(
            &mut alice.wallet.store,
            original,
            &archive,
        )
        .map_err(|_| "NATIVE_BOOTSTRAP_ARCHIVE")?;
        let bytes = read_private(&archive, 1_300_000)?;
        alice
            .wallet
            .store
            .bootstrap_pndr_publication(authority.clone(), bytes.to_vec())
            .map_err(|_| "NATIVE_PUBLICATION_BOOTSTRAP")?;
        alice
            .wallet
            .refresh_view(&mut alice.view)
            .map_err(|_| "NATIVE_VIEW_REFRESH")?;
        alice
            .wallet
            .store
            .check_native_writable()
            .map_err(|_| "NATIVE_SHARED_WRITER_CHECK")?;
        Ok(authority)
    }
    pub(crate) fn reopen_with_authority(
        &self,
        receiver: Receiver,
        authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
    ) -> Check<Receiver> {
        let Receiver { wallet, view, root } = receiver;
        drop((view, wallet));
        self.open_with_authority(root, authority)
    }
    pub(crate) fn open_with_authority(
        &self,
        root: PathBuf,
        authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
    ) -> Check<Receiver> {
        use crate::wallet_store::WalletStore;
        use cec_abci::joint_head::{Context as NativeContext, OpenedJointHead};
        private_dir(&root)?;
        let indexed = root.join("wallet/indexed-objects-v2");
        let keyring = root.join("keyring");
        let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
        let context = self.genesis.ledger().context();
        let head = OpenedJointHead::open_publication(
            &keyring,
            &indexed.join("objects"),
            NativeContext {
                network: context.network,
                config: context.config,
                genesis: self.genesis.ledger().genesis_hash(),
                profile: context.profile,
            },
            identity
                .as_slice()
                .try_into()
                .map_err(|_| "NATIVE_REOPEN_IDENTITY")?,
            authority,
        )
        .map_err(|error| {
            if std::env::var_os("CEC_PNDR_READINESS_PROVIDER_ROOT").is_some() {
                eprintln!("S23_READINESS_REOPEN_CLASS {error:?}");
            }
            "NATIVE_SHARED_REOPEN"
        })?;
        let store = WalletStore::open_joint(&indexed, head).map_err(|_| "NATIVE_SHARED_REOPEN")?;
        let view = VerifiedIncremental::restore(
            &self.genesis,
            store.joint_head().map_err(|_| "NATIVE_SHARED_REOPEN")?,
            &root.join("public-pages"),
        )
        .map_err(|_| "NATIVE_SHARED_VIEW_REOPEN")?;
        Ok(Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root,
        })
    }
}

fn role_env(prefix: &str) -> Check<(PathBuf, [u8; 32])> {
    let path = std::env::var_os(prefix)
        .map(PathBuf::from)
        .ok_or("FIXTURE_ENVIRONMENT")?;
    let hash = std::env::var(format!("{prefix}_SHA256")).map_err(|_| "FIXTURE_ENVIRONMENT")?;
    let hash = hex::decode(hash)
        .map_err(|_| "WORKER_BINDING")?
        .try_into()
        .map_err(|_| "WORKER_BINDING")?;
    Ok((path, hash))
}
fn private_sink(path: &Path) -> Check<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "OWNED_SINK_CREATE")
}
struct OwnedEscape(std::sync::Arc<cec_abci::pndr_publication::Authority>);
impl crate::pndr_send_protection::EscapeAuthority for OwnedEscape {
    fn commit_escape(
        &mut self,
        protection: &crate::pndr_send_protection::CheckedProtection,
        intent: &crate::pndr_send_protection::EscapeIntent,
    ) -> crate::pndr_send_protection::Result<crate::pndr_send_protection::EscapeDecision> {
        crate::pndr_send_protection::EscapeAuthority::commit_escape(
            &mut crate::pndr_send_protection::NativeEscapeAuthority { authority: &self.0 },
            protection,
            intent,
        )
    }
}

fn native_join(final_mode: bool) -> Check {
    native_join_order(final_mode, None)
}
fn native_join_order(final_mode: bool, fence_order: Option<cases::EscapePause>) -> Check {
    native_join_scenario(final_mode, fence_order, false, false)
}
fn native_join_scenario(
    final_mode: bool,
    fence_order: Option<cases::EscapePause>,
    capacity_mode: bool,
    terminal_focus: bool,
) -> Check {
    use crate::{
        pndr_send_protection::{
            self as protect, Dependency, Obligation, ProtectionSource, Role, Scope as OwnerScope,
            SocketProtectionSource,
        },
        runtime_actor::{
            RuntimeActor,
            pndr_send_actor::{Coordinator, PndrSendBackend},
        },
        runtime_ipc::{self, ResponseStatus, TypedRuntimeCommand},
        wallet_store::pndr_recovery::{CheckedSenderArchive, PinnedArchiveWorker},
    };
    use std::sync::{Arc, Mutex};
    let assurance_until = if capacity_mode { 140 } else { 180 };
    FINAL_MODE.with(|v| v.set(final_mode));
    CASE_PASSES.with(|v| v.set(0));
    let case_root = match fence_order {
        Some(cases::EscapePause::BeforeDecision) => "native-fence-before",
        Some(cases::EscapePause::AfterDecision) => "native-fence-after",
        None if capacity_mode => "native-capacity-expiry",
        None if final_mode => "native-final",
        None => "native-join",
    };
    let f = Fixture::load_named(case_root)?;
    if capacity_mode {
        emit("S17_CASE T04.capacity_and_retention START")?;
    }
    let result = (|| -> Check {
        let session = f
            .cases
            .parent()
            .and_then(Path::parent)
            .ok_or("FIXTURE_SCOPE")?;
        let mut alice = f.fresh_sender("alice")?;
        let mut bob = f.fresh("bob", 2, 3)?;
        let (archive_path, archive_hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
        let archive_worker = PinnedArchiveWorker::pin(&archive_path, archive_hash)
            .map_err(|_| "ARCHIVE_OWNER_PIN")?;
        let sender_seed = f.raw("sender-delivery-seed.bin")?;
        let recipient_seed = f.raw("recipient-delivery-seed.bin")?;
        let sender_recovery = f.recovery_enrollment(
            &mut alice,
            2,
            &archive_worker,
            &sender_seed,
            &f.cases.join("sender-recovery"),
        )?;
        let recipient_recovery = f.recovery_enrollment(
            &mut bob,
            1,
            &archive_worker,
            &recipient_seed,
            &f.cases.join("recipient-recovery"),
        )?;
        need(
            sender_recovery.protected_key.delivery_public()
                == f.raw("sender-delivery-public.bin")?.as_slice()
                && recipient_recovery.protected_key.delivery_public()
                    == f.raw("recipient-delivery-public.bin")?.as_slice(),
            "ORIGINAL_DELIVERY_KEYS_MATCH",
        )?;
        // Recipient native stores/recovery secrets stay on this separate receiver
        // side. The sender receives authenticated public material and ciphertext.
        drop(bob);
        let (provider_path, provider_hash) = role_env("CEC_PNDR_S17_PROVIDER_WORKER")?;
        let provider = ProviderProcess::start(
            &session.join(if final_mode { "f" } else { "p" }),
            &sender_recovery,
            &recipient_recovery,
            &provider_path,
            provider_hash,
            &archive_path,
            archive_hash,
        )?;
        let enrollment = read_private(&provider.root.join("enrollment"), 16384)?;
        let (_, recipient_refs, sender_refs) =
            protect::enrollment_context(&enrollment).map_err(|_| "PROVIDER_ORIGINAL_ENROLLMENT")?;
        let refs =
            |original: &RecoveryEnrollment, r: protect::EnrolledContactReferences| EnrollmentRefs {
                recovery_key: original.public_key,
                directory: r.directory,
                arrangement: r.arrangement,
                policy: r.policy,
                locator: original.protected_key.digest(),
            };
        let recipient = f.original_policy(
            2,
            1,
            recipient_recovery.protected_key.delivery_public(),
            &refs(&recipient_recovery, recipient_refs),
            &f.cases.join("recipient-contact"),
            100,
            900,
        )?;
        let sender = f.original_policy(
            1,
            2,
            sender_recovery.protected_key.delivery_public(),
            &refs(&sender_recovery, sender_refs),
            &f.cases.join("sender-contact"),
            100,
            900,
        )?;
        let (verifier_path, verifier_hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
        let (seal_path, seal_hash) = role_env("CEC_PNDR_S17_SEAL_WORKER")?;
        let sealer = crate::pndr_seal::PinnedSealWorker::pin(&seal_path, seal_hash)
            .map_err(|_| "PRODUCT_SEAL_WORKER_PIN")?;
        let NativeCandidate {
            alice: mut alice,
            command,
        } = f.prepare_native_candidate(alice, &recipient, &sender, &sealer, None)?;
        if final_mode && !terminal_focus {
            alice = resume::signed_private_kill(&f, alice, command)?;
        }
        let native = f.bootstrap_native_publication(
            &mut alice,
            &sender_recovery.original,
            &provider,
            &verifier_path,
            verifier_hash,
        )?;
        case("T02.recovery_keys_and_copy_inventory", || {
            need(
                sender_recovery.protected_key.ciphertext().len() > 32
                    && recipient_recovery.protected_key.ciphertext().len() > 32
                    && sender_recovery.protected_key.digest() == sender.locator()
                    && recipient_recovery.protected_key.digest() == recipient.locator()
                    && sender.recovery_key() == sender_recovery.protected_key.recovery_public()
                    && recipient.recovery_key()
                        == recipient_recovery.protected_key.recovery_public(),
                "ORIGINAL_KEY_DEPENDENCIES",
            )
        })?;
        let raw_copies = protect::coordinator_request(&provider.endpoint, 24, &[])
            .map_err(|_| "NATIVE_COPY_INVENTORY")?;
        let mut copies = PrivateCursor::new(&raw_copies);
        let n = copies.byte()? as usize;
        need(n > 0 && n <= 54, "NATIVE_COPY_INVENTORY_BOUND")?;
        let mut native_copies = Vec::new();
        for _ in 0..n {
            let kind = copies.byte()?;
            let bytes = copies.blob(65536)?.to_vec();
            need(kind <= 2, "NATIVE_COPY_KIND")?;
            native_copies.push((kind, bytes));
        }
        copies.end()?;
        let latest = native_copies
            .iter()
            .rposition(|(kind, _)| *kind == 0)
            .ok_or("NATIVE_COPY_LATEST_CAPSULE")?;
        let latest_stream = native_copies
            .iter()
            .skip(latest + 1)
            .take_while(|(kind, _)| *kind == 1)
            .map(|(_, bytes)| bytes.clone())
            .collect::<Vec<_>>();
        need(!latest_stream.is_empty(), "NATIVE_COPY_LATEST_STREAM")?;
        emit("S17_CASE T02.exact_signed_outbox_recoverable START")?;
        let archive: CheckedSenderArchive = (|| {
            archive_worker
                .audit_existing_sender_archive(
                    &mut alice.wallet.store,
                    &sender_recovery.original,
                    &sender_recovery.backend,
                    command,
                    &native_copies[latest].1,
                    &latest_stream,
                    &f.cases,
                )
                .map_err(|_| "EXACT_OWNER_ARCHIVE_ROUNDTRIP")
        })()?;
        let outbox = alice
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "NATIVE_OUTBOX_READ")?
            .ok_or("NATIVE_OUTBOX_READ")?;
        let frames = alice
            .wallet
            .store
            .pndr_frames(&command)
            .map_err(|_| "NATIVE_FRAMES_READ")?
            .ok_or("NATIVE_FRAMES_READ")?;
        let mut nodes = Vec::new();
        let mut objects: Vec<(OwnerScope, Vec<u8>)> = Vec::new();
        let mut add = |scope: OwnerScope, role: Role, bytes: &[u8], ancestors: Vec<usize>| {
            let i = nodes.len();
            nodes.push(Dependency {
                scope,
                role,
                digest: Sha256::digest(bytes).into(),
                length: bytes.len() as u32,
                generation: 1,
                ancestors,
            });
            objects.push((scope, bytes.to_vec()));
            i
        };
        let recipient_key = add(
            OwnerScope::Recipient,
            Role::RecoveryKey,
            recipient_recovery.protected_key.ciphertext(),
            vec![],
        );
        add(
            OwnerScope::Recipient,
            Role::Note,
            &frames[0].note,
            vec![recipient_key],
        );
        add(
            OwnerScope::Recipient,
            Role::FinalReference,
            &frames[0].reference,
            vec![recipient_key],
        );
        let sender_key = add(
            OwnerScope::Sender,
            Role::RecoveryKey,
            sender_recovery.protected_key.ciphertext(),
            vec![],
        );
        add(
            OwnerScope::Sender,
            Role::Note,
            &frames[1].note,
            vec![sender_key],
        );
        add(
            OwnerScope::Sender,
            Role::FinalReference,
            &frames[1].reference,
            vec![sender_key],
        );
        for (kind, bytes) in &native_copies {
            let role = match kind {
                0 => Role::OwnerCapsule,
                1 => Role::FinancialArchive,
                2 => Role::OwnerControl,
                _ => return Err("NATIVE_COPY_KIND"),
            };
            add(OwnerScope::Sender, role, bytes, vec![]);
        }
        let obligation = Obligation {
            command,
            candidate: Sha256::digest(&outbox.bytes).into(),
            local_state: archive.local_state(),
            nodes,
        };
        obligation
            .identity()
            .map_err(|_| "COMPLETE_ACYCLIC_OBLIGATION")?;
        let dispatch_path = session.join(if final_mode {
            "final-dispatch.bin"
        } else {
            "dispatch.bin"
        });
        let export_path = session.join(if final_mode {
            "final-export.bin"
        } else {
            "export.bin"
        });
        let dispatch = Arc::new(Mutex::new(private_sink(&dispatch_path)?));
        let export = Arc::new(Mutex::new(private_sink(&export_path)?));
        let root = alice.root.clone();
        let local_command = alice
            .wallet
            .pndr_local_command_id(command)
            .map_err(|_| "NATIVE_LOCAL_COMMAND_ASSOCIATION")?;
        let coordinator = Arc::new(Mutex::new(Coordinator {
            wallet: alice.wallet,
            view: alice.view,
            crypto: self_checked_crypto()?,
            command,
            native: native.clone(),
            escape: Box::new(OwnedEscape(native)),
            protection: None,
            protection_source: None,
            archive: Some(archive.clone()),
            dispatch,
            export,
            export_path: export_path.to_str().ok_or("OWNED_EXPORT_PATH")?.into(),
            successful_sinks: 0,
        }));
        let actor_endpoint = session.join(if final_mode { "final.sock" } else { "a.sock" });
        let (backend, observations) = crate::pndr_s17_observed_actor::wrap(
            PndrSendBackend::new(coordinator.clone()),
            &f.cases.join("actor-observations"),
        )?;
        let actor =
            RuntimeActor::start(&actor_endpoint, backend).map_err(|_| "NATIVE_ACTOR_START")?;
        let release = || {
            observations.call(
                &actor_endpoint,
                TypedRuntimeCommand::Release {
                    command_id: local_command.clone(),
                },
            )
        };
        need(
            release()?.backend.status == ResponseStatus::Refused
                && fs::metadata(&dispatch_path)
                    .map_err(|_| "OWNED_SINK_METADATA")?
                    .len()
                    == 0,
            "NO_EGRESS_BEFORE_PROTECTION",
        )?;
        let upload_bytes = |omit_recipient: bool| {
            let mut slots = [0u8; 2];
            let mut selected = Vec::new();
            for (i, (scope, bytes)) in objects.iter().enumerate() {
                let owner = match scope {
                    OwnerScope::Recipient => 0,
                    OwnerScope::Sender => 1,
                };
                let slot = slots[owner];
                slots[owner] += 1;
                if omit_recipient
                    && *scope == OwnerScope::Recipient
                    && matches!(obligation.nodes[i].role, Role::Note | Role::FinalReference)
                {
                    continue;
                }
                selected.push((owner as u8, slot, bytes));
            }
            let mut out = vec![selected.len() as u8];
            for (scope, slot, bytes) in selected {
                out.extend([scope, slot]);
                out.extend((bytes.len() as u32).to_be_bytes());
                out.extend(bytes);
            }
            out
        };
        if capacity_mode {
            let actor_cases = cases::ActorCases::new(
                &actor_endpoint,
                &coordinator,
                &local_command,
                &observations,
            );
            capacity::before_upload(
                &f,
                &provider.endpoint,
                &coordinator,
                &actor_cases,
                &frames[0].note,
                &recipient,
                &recipient_recovery,
                &archive_worker,
            )?;
        }
        if !terminal_focus {
            protect::coordinator_request(&provider.endpoint, 18, &upload_bytes(true))
                .map_err(|_| "PARTIAL_RECIPIENT_DURABLE_UPLOAD")?;
            let mut partial_source = SocketProtectionSource::enrolled(
                provider.endpoint.clone(),
                &enrollment,
                obligation.clone(),
                archive.clone(),
                provider.root.join("clock"),
                assurance_until,
            )
            .map_err(|_| "ORIGINAL_PROTECTION_SOURCE")?;
            case("T03.missing_recipient_dependency", || {
                need(
                    matches!(partial_source.refresh(), Err(protect::Error::Incomplete)),
                    "RECIPIENT_DEPENDENCY_EXACT_INCOMPLETE",
                )?;
                coordinator
                    .lock()
                    .map_err(|_| "NATIVE_COORDINATOR_LOCK")?
                    .protection_source = Some(observations.source(Box::new(partial_source)));
                let before = {
                    let mut c = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
                    cases::NativeSnapshot::take(&mut c.wallet, command)?
                };
                let response = release()?;
                // This remains the actual IPC response, including Unknown. The separate
                // observer journal captures the exact new real backend completion.
                write_private_new(
                    &f.cases.join("recipient-gap-dispatch-response"),
                    &encode_private(&response.ipc)?,
                )?;
                response.protection_error(protect::Error::Incomplete)?;
                let exported = observations.call(
                    &actor_endpoint,
                    TypedRuntimeCommand::Export {
                        command_id: local_command.clone(),
                        path: export_path.to_str().ok_or("OWNED_EXPORT_PATH")?.into(),
                    },
                )?;
                exported.protection_error(protect::Error::Incomplete)?;
                let resumed = observations.call(&actor_endpoint, TypedRuntimeCommand::Resume)?;
                need(
                    resumed.backend.status == ResponseStatus::Accepted,
                    "AUTOMATIC_RETRY_TRIGGER_ACCEPTED",
                )?;
                observations.automatic_error(&resumed, protect::Error::Incomplete)?;
                let mut c = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
                before.matches(&mut c.wallet, command)?;
                need(
                    c.successful_sinks == 0
                        && fs::metadata(&dispatch_path)
                            .map_err(|_| "OWNED_SINK_METADATA")?
                            .len()
                            == 0
                        && fs::metadata(&export_path)
                            .map_err(|_| "OWNED_SINK_METADATA")?
                            .len()
                            == 0,
                    "RECIPIENT_GAP_ZERO_EGRESS_OR_NATIVE_MUTATION",
                )
            })?;
        }
        // Stop/reap the earlier Resume-enabled actor before complete protection can
        // make an automatic turn eligible for this operation's first escape.
        actor
            .shutdown()
            .map_err(|_| "PROTECTED_PRE_ESCAPE_ACTOR_SHUTDOWN")?;
        protect::coordinator_request(&provider.endpoint, 18, &upload_bytes(false))
            .map_err(|_| "ORIGINAL_RECIPIENT_DEPENDENCY_REPAIR")?;
        let mut source = SocketProtectionSource::enrolled(
            provider.endpoint.clone(),
            &enrollment,
            obligation.clone(),
            archive.clone(),
            provider.root.join("clock"),
            assurance_until,
        )
        .map_err(|_| "ORIGINAL_PROTECTION_SOURCE")?;
        let checked = source.refresh().map_err(|error| match error {
            protect::Error::Incomplete => "COMPLETE_ORIGINAL_PROTECTION_INCOMPLETE",
            protect::Error::Receipt => "COMPLETE_ORIGINAL_PROTECTION_RECEIPT",
            protect::Error::Readback => "COMPLETE_ORIGINAL_PROTECTION_READBACK",
            protect::Error::Catalog => "COMPLETE_ORIGINAL_PROTECTION_CATALOG",
            protect::Error::Retention => "COMPLETE_ORIGINAL_PROTECTION_RETENTION",
            protect::Error::Domain => "COMPLETE_ORIGINAL_PROTECTION_DOMAIN",
            protect::Error::Changed => "COMPLETE_ORIGINAL_PROTECTION_CHANGED",
            protect::Error::Authority => "COMPLETE_ORIGINAL_PROTECTION_AUTHORITY",
        })?;
        case("T02.acyclic_complete_manifest", || {
            need(
                checked.identity()
                    == obligation
                        .identity()
                        .map_err(|_| "COMPLETE_ACYCLIC_OBLIGATION")?,
                "EXACT_READBACK_MANIFEST_JOIN",
            )?;
            let mut missing = obligation.clone();
            missing.nodes[1].ancestors.clear();
            need(
                matches!(missing.identity(), Err(protect::Error::Incomplete)),
                "MISSING_KEY_ANCESTOR_EXACT_REFUSAL",
            )
        })?;
        // An actual absent provider index stays UNKNOWN through the native
        // recovery API. It cannot rewrite the retained payment or its locks.
        {
            let mut c = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
            let before = cases::NativeSnapshot::take(&mut c.wallet, command)?;
            let native = c.native.clone();
            need(
                matches!(
                    c.wallet.store.pndr_recovered_exposure(&command, &native),
                    Ok(crate::wallet_store::pndr_send_store::ExposureObservation::Unknown)
                ),
                "EMPTY_PROVIDER_LOOKUP_REMAINS_UNKNOWN",
            )?;
            before.matches(&mut c.wallet, command)?;
        }
        // The genuine second crash occurs before this operation's FIRST decision.
        let (coordinator, protected_context) = if final_mode && !terminal_focus {
            let context = resume::save_protected(
                &f,
                &root,
                command,
                &provider,
                &sender_recovery,
                &enrollment,
                &obligation,
                &dispatch_path,
                &export_path,
            )?;
            let c = Arc::try_unwrap(coordinator)
                .map_err(|_| "PROTECTED_PRE_ESCAPE_EXCLUSIVE_COORDINATOR")?
                .into_inner()
                .map_err(|_| "PROTECTED_PRE_ESCAPE_EXCLUSIVE_COORDINATOR")?;
            // This controlled fresh operation has not requested an escape with
            // complete coverage. Empty lookup DATA does not prove global absence
            // or clear the native candidate's conservative possible exposure.
            need(
                cases::sink_bytes(&c.dispatch)?.is_empty()
                    && cases::sink_bytes(&c.export)?.is_empty()
                    && c.native
                        .lookup_escapes(command, obligation.candidate)
                        .map_err(|error| match error {
                            cec_abci::pndr_publication::Error::Unavailable => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_UNAVAILABLE"
                            }
                            cec_abci::pndr_publication::Error::Guarded => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_GUARDED"
                            }
                            cec_abci::pndr_publication::Error::Stale => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_STALE"
                            }
                            cec_abci::pndr_publication::Error::Fork => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_FORK"
                            }
                            cec_abci::pndr_publication::Error::Protocol => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_PROTOCOL"
                            }
                            cec_abci::pndr_publication::Error::Permissions => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_PERMISSIONS"
                            }
                            cec_abci::pndr_publication::Error::Io => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_IO"
                            }
                            cec_abci::pndr_publication::Error::UnknownDecision => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_UNKNOWN_DECISION"
                            }
                            cec_abci::pndr_publication::Error::Historical => {
                                "PROTECTED_PRE_ESCAPE_LOOKUP_HISTORICAL"
                            }
                        })?
                        .is_empty(),
                "PROTECTED_PRE_ESCAPE_NO_RECORDED_DECISION_OR_SINK",
            )?;
            let c = resume::protected_kill(
                &f,
                c,
                &root,
                &context,
                crate::pndr_s17_kill_tests::Boundary::Protected,
                &provider,
                &enrollment,
                &obligation,
                &dispatch_path,
                &export_path,
            )?;
            (Arc::new(Mutex::new(c)), Some(context))
        } else {
            (coordinator, None)
        };
        // This NEW observer owns the restarted actor and its NEW exact source.
        // Never nest the old observer wrapper or reuse its completion state.
        let (backend, observations) = crate::pndr_s17_observed_actor::wrap(
            PndrSendBackend::new(coordinator.clone()),
            &f.cases.join("release-actor-observations"),
        )?;
        {
            let mut c = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
            c.protection_source = Some(observations.source(Box::new(source)));
        }
        let actor = RuntimeActor::start(&actor_endpoint, backend)
            .map_err(|_| "PROTECTED_PRE_ESCAPE_ACTOR_RESTART")?;
        let release = || {
            observations.call(
                &actor_endpoint,
                TypedRuntimeCommand::Release {
                    command_id: local_command.clone(),
                },
            )
        };
        // Isolated fence orderings must race this operation's FIRST decision.
        // The shared main fixture independently establishes the normal positive.
        if fence_order.is_none() {
            case("T03.two_provider_complete_positive", || {
                case("T05.normal_dispatch", || {
                    need(
                        release()?.backend.status == ResponseStatus::Accepted,
                        "NATIVE_GATE_RELEASE_POSITIVE",
                    )?;
                    let got = read_private(&dispatch_path, cec_crypto::pndr_public::T_LEN)?;
                    need(
                        got.as_slice() == outbox.bytes.as_slice(),
                        "NATIVE_GATE_EXACT_SINK",
                    )?;
                    let state = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
                    need(state.successful_sinks == 1, "ONE_REAL_ACTOR_SINK")
                })
            })?;
        }
        // The same genuine post-positive change/journal negative runs in development
        // and final qualification; it contributes this fixed case exactly once.
        if fence_order.is_none() && !terminal_focus {
            let clock = provider.root.join("clock");
            let checks = cases::ProtectionCases {
                endpoint: &provider.endpoint,
                enrollment: &enrollment,
                obligation: &obligation,
                archive: &archive,
                clock: &clock,
                until: assurance_until,
                actor: cases::ActorCases::new(
                    &actor_endpoint,
                    &coordinator,
                    &local_command,
                    &observations,
                ),
            };
            case("T04.missing_change_or_financial_state", || {
                checks.missing_change_and_financial()
            })?;
        }
        if capacity_mode {
            let actor_cases = cases::ActorCases::new(
                &actor_endpoint,
                &coordinator,
                &local_command,
                &observations,
            );
            capacity::expire(
                &f,
                &provider.endpoint,
                &enrollment,
                &obligation,
                &archive,
                &provider.root.join("clock"),
                &coordinator,
                &actor_cases,
                &observations,
            )?;
            actor.shutdown().map_err(|_| "CAPACITY_ACTOR_SHUTDOWN")?;
            drop(coordinator);
            drop(provider);
            return Ok(());
        }
        let recovered =
            provider.discover_original(false, &f.cases.join("sender-original-discovery"))?;
        let pair = protect::enrollment_context(&enrollment)
            .map_err(|_| "PROVIDER_ORIGINAL_ENROLLMENT")?
            .0;
        {
            let mut c = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
            let token = archive_worker
                .audit_discovered_sender_archive(
                    &mut c.wallet.store,
                    &sender_recovery.original,
                    &sender_recovery.backend,
                    command,
                    &pair,
                    [&recovered[0], &recovered[1]],
                    &f.cases,
                )
                .map_err(|_| "POST_PROTECTION_ORIGINAL_OWNER_RECOVERY")?;
            need(
                token.local_state() == archive.local_state()
                    && token.candidate() == archive.candidate(),
                "POST_PROTECTION_SAME_OBLIGATION",
            )?;
        }
        emit("S17_CASE T02.exact_signed_outbox_recoverable PASS")?;
        if let Some(order) = fence_order {
            let name = match order {
                cases::EscapePause::BeforeDecision => "T06.fence_before_escape_decision",
                cases::EscapePause::AfterDecision => "T06.escape_decision_before_fence",
            };
            // START precedes behavior; PASS includes actual cold native reopening.
            case(name, || {
                let clock = provider.root.join("clock");
                let checks = cases::ProtectionCases {
                    endpoint: &provider.endpoint,
                    enrollment: &enrollment,
                    obligation: &obligation,
                    archive: &archive,
                    clock: &clock,
                    until: assurance_until,
                    actor: cases::ActorCases::new(
                        &actor_endpoint,
                        &coordinator,
                        &local_command,
                        &observations,
                    ),
                };
                let ordered = checks.ordered_fence(order);
                drop(checks);
                let shutdown = actor.shutdown().map_err(|_| "FENCE_ACTOR_SHUTDOWN");
                let before = ordered?;
                shutdown?;
                let c = Arc::try_unwrap(coordinator)
                    .map_err(|_| "FENCE_EXCLUSIVE_COORDINATOR")?
                    .into_inner()
                    .map_err(|_| "FENCE_EXCLUSIVE_COORDINATOR")?;
                resume::fenced_cold_reopen(
                    &f,
                    &root,
                    c,
                    before,
                    &provider,
                    &enrollment,
                    &obligation,
                    order,
                )
            })?;
            drop(provider);
            return Ok(());
        }
        if final_mode {
            let receiver = Option::<cec_crypto::Address>::from(
                cec_crypto::Address::from_raw_address_bytes(&recipient.destination()),
            )
            .ok_or("FINAL_NATIVE_DESTINATION")?;
            let request = crate::PaymentRequest {
                network: f.genesis.ledger().context().network,
                receiver,
                amount: 500,
            };
            let clock = provider.root.join("clock");
            let actor_cases = cases::ActorCases::new(
                &actor_endpoint,
                &coordinator,
                &local_command,
                &observations,
            );
            let protection_cases = cases::ProtectionCases {
                endpoint: &provider.endpoint,
                enrollment: &enrollment,
                obligation: &obligation,
                archive: &archive,
                clock: &clock,
                until: assurance_until,
                actor: cases::ActorCases::new(
                    &actor_endpoint,
                    &coordinator,
                    &local_command,
                    &observations,
                ),
            };
            if !terminal_focus {
                case("T03.one_copy_or_same_domain_refused", || {
                    protection_cases.one_copy_and_same_domain()
                })?;
                case("T03.exact_receipt_intent", || {
                    protection_cases.exact_receipt_intent()
                })?;
                case("T04.catalog_and_key_completeness", || {
                    protection_cases.catalog_and_key_completeness()
                })?;
                case("T04.readback_and_storage_uncertainty", || {
                    protection_cases.readback_and_lost_ack()
                })?;
                case("T05.manual_and_automatic_retry", || {
                    actor_cases.manual_and_automatic_retry()
                })?;
                case("T05.owner_signed_export", || {
                    actor_cases.owner_signed_export()
                })?;
                case("T05.helpers_and_route_coverage", || {
                    actor_cases.helper_serialization_and_cancel()
                })?;
                case("T06.unsupported_monetary_routes", || {
                    actor_cases.unsupported_routes(&request)
                })?;
            }
            // Completion also requires one native recipient credit after genuine
            // inclusion. Keep this case unfinished until the terminal phase below.
            emit("S17_CASE T07.repeated_confirm_no_regeneration START")?;
            if let Err(class) = actor_cases.repeated_confirm(&request, &recipient, &sender) {
                emit(&format!(
                    "S17_CASE T07.repeated_confirm_no_regeneration FAIL {class}"
                ))?;
                return Err(class);
            }
            if !terminal_focus {
                case("T08.errors_never_unlock", || {
                    actor_cases.genuine_not_found_retains()?;
                    let readonly = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&dispatch_path)
                        .map_err(|_| "FINAL_OWNED_READ_ONLY_SINK")?;
                    actor_cases.actual_sink_failure_retains(readonly)
                })?;
                case("T08.changed_dependency_requires_recheck", || {
                    protection_cases.changed_dependency_requires_recheck()
                })?;
            }
        }
        actor.shutdown().map_err(|_| "NATIVE_ACTOR_SHUTDOWN")?;
        if final_mode {
            let c = Arc::try_unwrap(coordinator)
                .map_err(|_| "FINAL_EXCLUSIVE_COORDINATOR")?
                .into_inner()
                .map_err(|_| "FINAL_EXCLUSIVE_COORDINATOR")?;
            let c = if terminal_focus {
                c
            } else {
                let context = protected_context.ok_or("PROTECTED_PRE_ESCAPE_CONTEXT_REQUIRED")?;
                resume::protected_kill(
                    &f,
                    c,
                    &root,
                    &context,
                    crate::pndr_s17_kill_tests::Boundary::SinkReceived,
                    &provider,
                    &enrollment,
                    &obligation,
                    &dispatch_path,
                    &export_path,
                )?
            };
            let c = case("T06.restored_ordinary_outbox", || {
                let c = resume::normal_archive_restore(
                    &f,
                    c,
                    &provider,
                    &sender_recovery,
                    &enrollment,
                    &obligation,
                    &archive_worker,
                )?;
                let coordinator = Arc::new(Mutex::new(c));
                let (backend, restored_observations) = crate::pndr_s17_observed_actor::wrap(
                    PndrSendBackend::new(coordinator.clone()),
                    &f.cases.join("restored-actor-observations"),
                )?;
                {
                    let mut c = coordinator.lock().map_err(|_| "NATIVE_COORDINATOR_LOCK")?;
                    let source = c
                        .protection_source
                        .take()
                        .ok_or("FINAL_NORMAL_RESTORE_SOURCE")?;
                    c.protection_source = Some(restored_observations.source(source));
                }
                let actor = RuntimeActor::start(&actor_endpoint, backend)
                    .map_err(|_| "FINAL_NORMAL_RESTORE_ACTOR")?;
                let result = {
                    let checks = cases::ActorCases::new(
                        &actor_endpoint,
                        &coordinator,
                        &local_command,
                        &restored_observations,
                    );
                    checks
                        .authenticated_possible_exposure()
                        .and_then(|_| checks.manual_and_automatic_retry())
                };
                // Reap the actor even when the real restored retry check refuses.
                let shutdown = actor
                    .shutdown()
                    .map_err(|_| "FINAL_NORMAL_RESTORE_ACTOR_SHUTDOWN");
                result?;
                shutdown?;
                Arc::try_unwrap(coordinator)
                    .map_err(|_| "FINAL_TERMINAL_EXCLUSIVE_COORDINATOR")?
                    .into_inner()
                    .map_err(|_| "FINAL_TERMINAL_EXCLUSIVE_COORDINATOR")
            })?;
            case("T08.authentic_terminal_reconciliation", || {
                resume::terminal_reconciliation(
                    &f,
                    c,
                    &provider,
                    &sender_recovery,
                    &recipient_recovery,
                    &archive_worker,
                )
            })?;
            // The real terminal helper has now established a single recipient
            // credit despite reimport of the same actual released packet.
            emit("S17_CASE T07.repeated_confirm_no_regeneration PASS")?;
        } else {
            drop(coordinator);
        }
        drop(provider);
        if terminal_focus {
            need(
                CASE_PASSES.with(|v| v.get()) == required_terminal_case_mask()?,
                "TERMINAL_FOCUSED_CASES_INCOMPLETE",
            )?;
        } else if final_mode {
            need(
                CASE_PASSES.with(|v| v.get()) == required_main_case_mask()?,
                "FINAL_MAIN28_INCOMPLETE",
            )?;
        }
        Ok(())
    })();
    if capacity_mode {
        match &result {
            Ok(()) => emit("S17_CASE T04.capacity_and_retention PASS")?,
            Err(class) => emit(&format!("S17_CASE T04.capacity_and_retention FAIL {class}"))?,
        }
    }
    result
}
fn self_checked_crypto() -> Check<cec_crypto::NativeCrypto> {
    cec_crypto::NativeCrypto::checked_new().map_err(|_| "CHECKED_NATIVE_STARTUP")
}
struct PrivateCursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> PrivateCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("PRIVATE_WIRE_BOUND")?;
        let value = self.bytes.get(self.at..end).ok_or("PRIVATE_WIRE_BOUND")?;
        self.at = end;
        Ok(value)
    }
    fn byte(&mut self) -> Check<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, max: usize) -> Check<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "PRIVATE_WIRE_BOUND")?)
            as usize;
        need(n <= max, "PRIVATE_WIRE_BOUND")?;
        self.take(n)
    }
    fn end(&self) -> Check {
        need(self.at == self.bytes.len(), "PRIVATE_WIRE_TRAILING")
    }
}
#[test]
#[ignore = "explicit fresh S17 native/provider fixture required"]
fn native_protected_outbox_join() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = native_join(false);
    if let Err(class) = result {
        let _ = emit(&format!("S17_NATIVE_TEST FAIL {class}"));
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

#[test]
#[ignore = "explicit fresh S17 fixed32 qualification required"]
fn native_protected_outbox_cases() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = native_join(true);
    if let Err(class) = result {
        let _ = emit(&format!("S17_NATIVE_TEST FAIL {class}"));
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

#[test]
#[ignore = "fresh S17 terminal diagnostic only; independent omitted cases remain NOT_RUN"]
fn native_terminal_reconciliation() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    // A fresh exclusive parent uses the same native-final layout and pins.
    let result = native_join_scenario(true, None, false, true);
    if let Err(class) = result {
        let _ = emit(&format!("S17_NATIVE_TEST FAIL {class}"));
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

#[test]
#[ignore = "retained S17 terminal suffix diagnostic; no writer or financial mutation"]
fn retained_terminal_public_replay() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = resume::retained_terminal_public_replay();
    if let Err(class) = result {
        eprintln!("S17_NATIVE_TEST FAIL {class}");
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

#[test]
#[ignore = "owned S17 kill supervisor only"]
fn native_sender_crash_child() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = resume::child();
    if result.is_err() {
        eprintln!("S17_NATIVE_TEST FAIL CRASH_CHILD_BOUNDARY");
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

#[test]
#[ignore = "independently fresh funded S17 fence-before fixture required"]
fn native_fence_before_escape() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = native_join_order(false, Some(cases::EscapePause::BeforeDecision));
    if let Err(class) = result {
        let _ = emit(&format!("S17_NATIVE_TEST FAIL {class}"));
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}
#[test]
#[ignore = "independently fresh funded S17 escape-before fixture required"]
fn native_escape_before_fence() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = native_join_order(false, Some(cases::EscapePause::AfterDecision));
    if let Err(class) = result {
        let _ = emit(&format!("S17_NATIVE_TEST FAIL {class}"));
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

pub(crate) type DiscoveredObjects = Vec<([u8; 140], Vec<u8>)>;
impl ProviderProcess {
    /// The child receives only its ORIGINAL kit path and private output sink.
    /// The request carries no upload-member list, object hash or new locator.
    pub(crate) fn discover_original(
        &self,
        recipient: bool,
        captures: &Path,
    ) -> Check<[DiscoveredObjects; 2]> {
        self.discover_original_for_capacity(
            recipient,
            captures,
            cec_core::pndr_publication::Capacity::Legacy,
        )
    }
    pub(crate) fn discover_original_for_capacity(
        &self,
        recipient: bool,
        captures: &Path,
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Check<[DiscoveredObjects; 2]> {
        discover_original_pinned(&self.executable, &self.root, recipient, captures, capacity)
    }
    pub(crate) fn discover_original_with_worker_for_capacity(
        worker_path: &Path,
        expected: [u8; 32],
        original_root: &Path,
        recipient: bool,
        captures: &Path,
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Check<[DiscoveredObjects; 2]> {
        use std::io::Read;
        let mut executable = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(worker_path)
            .map_err(|_| "ORIGINAL_DISCOVERY_WORKER_PIN")?;
        let metadata = executable
            .metadata()
            .map_err(|_| "ORIGINAL_DISCOVERY_WORKER_PIN")?;
        need(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o222 == 0
                && metadata.mode() & 0o111 != 0
                && metadata.mode() & 0o7000 == 0
                && metadata.len() > 0
                && metadata.len() <= 2 * 1024 * 1024 * 1024,
            "ORIGINAL_DISCOVERY_WORKER_PIN",
        )?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = executable
                .read(&mut buffer)
                .map_err(|_| "ORIGINAL_DISCOVERY_WORKER_PIN")?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        need(
            <[u8; 32]>::from(hash.finalize()) == expected,
            "ORIGINAL_DISCOVERY_WORKER_PIN",
        )?;
        discover_original_pinned(&executable, original_root, recipient, captures, capacity)
    }
}
fn discover_original_pinned(
    executable: &fs::File,
    original_root: &Path,
    recipient: bool,
    captures: &Path,
    capacity: cec_core::pndr_publication::Capacity,
) -> Check<[DiscoveredObjects; 2]> {
    use std::{
        io::Write,
        os::{
            fd::AsRawFd,
            unix::process::{CommandExt, ExitStatusExt},
        },
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    new_dir(captures)?;
    let kit = original_root.join(if recipient {
        "recipient-original"
    } else {
        "sender-original"
    });
    let output = captures.join("objects");
    let mut request = b"PNDRS17D\x01".to_vec();
    request.push(3);
    for path in [&kit, &output] {
        let bytes = path.to_str().ok_or("ORIGINAL_DISCOVERY_PATH")?.as_bytes();
        request.extend((bytes.len() as u32).to_be_bytes());
        request.extend(bytes);
    }
    let request_path = captures.join("request");
    write_private_new(&request_path, &request)?;
    let private_new = |p: &Path| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)
            .map_err(|_| "ORIGINAL_DISCOVERY_CAPTURE")
    };
    let stdout = private_new(&captures.join("stdout"))?;
    let stderr = private_new(&captures.join("stderr"))?;
    let fd = executable.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{fd}"));
    command
        .arg(&request_path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                || libc::fcntl(fd, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| "ORIGINAL_DISCOVERY_SPAWN")?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err("ORIGINAL_DISCOVERY_TIMEOUT");
            }
        }
    };
    let mut wait = private_new(&captures.join("wait.json"))?;
    wait.write_all(
        &serde_json::to_vec(
            &serde_json::json!({"actual_exit":status.code(),"actual_signal":status.signal()}),
        )
        .map_err(|_| "ORIGINAL_DISCOVERY_WAIT")?,
    )
    .and_then(|_| wait.sync_all())
    .map_err(|_| "ORIGINAL_DISCOVERY_WAIT")?;
    need(
        status.code() == Some(0)
            && read_private(&captures.join("stderr"), 4096)?.is_empty()
            && read_private(&captures.join("stdout"), 4096)?.as_slice()
                == b"S17_MAILBOX_DRIVER PASS\n",
        "ORIGINAL_DISCOVERY_CHILD_RESULT",
    )?;
    let limit = 10 + 2 * (1 + capacity.max_members() * (140 + 4 + 65536));
    let bytes = read_private(&output, limit)?;
    decode_original_discovery_for_capacity(&bytes, capacity)
}
pub(crate) fn decode_original_discovery_for_capacity(
    bytes: &[u8],
    capacity: cec_core::pndr_publication::Capacity,
) -> Check<[DiscoveredObjects; 2]> {
    let limit = 10 + 2 * (1 + capacity.max_members() * (140 + 4 + 65536));
    need(bytes.len() <= limit, "ORIGINAL_DISCOVERY_BOUND")?;
    let mut r = PrivateCursor::new(bytes);
    need(r.take(10)? == b"PNDRS17RD\x01", "ORIGINAL_DISCOVERY_TAG")?;
    let mut providers = Vec::new();
    for _ in 0..2 {
        let n = r.byte()? as usize;
        need(n <= capacity.max_members(), "ORIGINAL_DISCOVERY_BOUND")?;
        let mut objects = Vec::new();
        for _ in 0..n {
            let association = r
                .take(140)?
                .try_into()
                .map_err(|_| "ORIGINAL_DISCOVERY_ASSOCIATION")?;
            let value = r.blob(65536)?.to_vec();
            objects.push((association, value));
        }
        providers.push(objects);
    }
    r.end()?;
    providers.try_into().map_err(|_| "ORIGINAL_DISCOVERY_BOUND")
}

#[test]
#[ignore = "independently fresh genesis/keys/providers for complete S17 case16 required"]
fn native_capacity_and_expired_assurance() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_NATIVE_TEST FAIL PANIC")));
    let result = native_join_scenario(false, None, true, false);
    if let Err(class) = result {
        let _ = emit(&format!("S17_NATIVE_TEST FAIL {class}"));
    }
    assert!(result.is_ok(), "S17_NATIVE_TEST_FAILED");
}

#[test]
#[ignore = "owned fresh recovery closure child only"]
fn native_history_recovery_child() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_CLOSURE_CHILD FAIL PANIC")));
    let result = inclusion_fixture::crash_child();
    if let Err(class) = result {
        eprintln!("S23_CLOSURE_CHILD FAIL {class}");
    }
    assert!(result.is_ok(), "CLOSURE_CHILD_FAILED");
}
