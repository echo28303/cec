//! Common local CLI startup; all credentials remain in the owner-only writer.
use crate::{
    application::CecApplication,
    client_trust::{
        ClientClock, ClientTrust, CurrentObservation, GuardMode, IndependentHeaderPin, SystemClock,
        guarded_observe,
    },
    genesis::ApplicationGenesis,
    observer::VerifiedReplay,
    transport::TransportLimits,
};
use cec_core::{Id, dpos_synthetic_candidate::SyntheticCandidate};
use cec_store::{
    DurableWriter, EnrolledWriterAdmission, ProvisionedIdentity, WriterConfig, WriterResourceLimits,
};
use std::{collections::BTreeMap, fs, net::SocketAddr, path::Path, sync::Arc};

/// Maintained absolute native startup/replay allowance for public readers.
pub const PUBLIC_NATIVE_WAIT: std::time::Duration = crate::native::DEFAULT_NATIVE_WAIT;

pub type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

#[path = "genesis_audit.rs"]
mod genesis_audit;
#[path = "native_genesis_audit.rs"]
mod native_genesis_audit;
#[cfg(test)]
#[path = "operational_entry_cli_tests.rs"]
mod operational_entry_cli_tests;
#[cfg(test)]
#[path = "s11_local_service_tests.rs"]
mod s11_local_service_tests;
#[cfg(test)]
#[path = "s11_retained_replay_tests.rs"]
mod s11_retained_replay_tests;

/// Local operational-entry admission policy, shared by pristine creation and
/// retained opening. Consensus capacities and ordinary writer defaults stay owned
/// by their existing implementations.
pub(super) fn operational_entry_writer_limits() -> WriterResourceLimits {
    WriterResourceLimits {
        proof_workers: 2,
        queued_verifications: 64,
        max_pending_votes: 4096,
        max_journal_bytes: 68_719_476_736,
        ..Default::default()
    }
}

/// Current NAM material and independently selected initialization pins. This
/// file belongs to the reviewed launch configuration, never to app-state.
pub struct NamProfileFiles {
    artifacts: Arc<cec_nam::proof::Artifacts>,
    trust: cec_ledger::InitializationTrust,
}
impl NamProfileFiles {
    pub fn load(directory: &Path) -> CliResult<Self> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pins {
            schema: String,
            genesis_artifact: String,
            proof: String,
            policy: String,
            descriptor: String,
        }
        let path = directory.join("initialization-trust.json");
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.len() > 4096 {
            return Err("invalid NAM initialization pins".into());
        }
        let pins: Pins = serde_json::from_slice(&fs::read(path)?)?;
        if pins.schema != "cec-nam-initialization-trust-v1" {
            return Err("unsupported NAM initialization pins".into());
        }
        let id = |value: &str| -> CliResult<Id> {
            if value.len() != 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid NAM initialization identity".into());
            }
            Ok(hex::decode(value)?
                .try_into()
                .map_err(|_| "NAM identity length")?)
        };
        let trust = cec_ledger::InitializationTrust {
            genesis: cec_nam::genesis::Trust {
                artifact: id(&pins.genesis_artifact)?,
                proof: id(&pins.proof)?,
                policy: id(&pins.policy)?,
            },
            descriptor: id(&pins.descriptor)?,
        };
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive()?);
        if artifacts.identity() != trust.genesis.proof {
            // These are public proving-material identities. Keep provenance
            // failures useful without exporting parameters or private state.
            eprintln!(
                "NAM_PUBLIC_PROFILE_IDENTITY compiled={} source={} retained={}",
                hex::encode(artifacts.identity()),
                hex::encode(artifacts.source_identity()),
                hex::encode(trust.genesis.proof),
            );
            return Err("NAM compiled proof material differs from launch pin".into());
        }
        for file in ["nam-parameters.bin", "nam-verifier.bin", "Cargo.lock"] {
            let path = directory.join(file);
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() || metadata.len() > 4 * 1024 * 1024 {
                return Err("invalid NAM public material".into());
            }
        }
        artifacts
            .check_material(
                &fs::read(directory.join("nam-parameters.bin"))?,
                &fs::read(directory.join("nam-verifier.bin"))?,
            )
            .map_err(|_| "NAM retained public material differs from compiled derivation")?;
        if fs::read(directory.join("Cargo.lock"))? != include_bytes!("../../../Cargo.lock") {
            return Err("NAM dependency lock differs from compiled derivation".into());
        }
        Ok(Self { artifacts, trust })
    }
    /// Public-material-only initialization shared by standalone readers and node
    /// admission. A schema selects the maintained parser, never its authority:
    /// that loader still checks the exact descriptor, permit and observer pins.
    /// No wallet, writer, credential or network service is opened here.
    pub fn load_application(
        &self,
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        authorization: Option<&[u8]>,
        deadline: std::time::Instant,
    ) -> CliResult<ApplicationGenesis> {
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Some(authorization) = authorization {
            let permit =
                cec_core::cj::parse(authorization, cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)?;
            if permit.get("schema_version").and_then(|v| v.as_str())
                == Some(cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA)
            {
                // This executable selects one exact local primary independently
                // of the incoming permit; the protocol identity has no path.
                return Ok(ApplicationGenesis::load_b10_integrated_local_with_cancel(
                    helper,
                    engine_genesis,
                    expected_engine_sha256,
                    expected_config_hash,
                    self.artifacts.clone(),
                    &self.trust,
                    authorization,
                    Path::new(cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT),
                    cancel,
                    deadline,
                )?);
            }
            if permit.get("schema_version").and_then(|v| v.as_str())
                == Some(cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA)
            {
                // This executable selects one exact local primary independently
                // of the incoming permit; the protocol identity has no path.
                return Ok(ApplicationGenesis::load_b10_lifetime_local_with_cancel(
                    helper,
                    engine_genesis,
                    expected_engine_sha256,
                    expected_config_hash,
                    self.artifacts.clone(),
                    &self.trust,
                    authorization,
                    Path::new(cec_core::pndr_dpos_b10_p7_binding::RUN_ROOT),
                    cancel,
                    deadline,
                )?);
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if matches!(
                permit.get("schema_version").and_then(|v| v.as_str()),
                Some(
                    cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
                )
            ) {
                let root = crate::genesis::retained_configured_root(engine_genesis)?;
                let load = if permit["schema_version"]
                    == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
                {
                    ApplicationGenesis::load_b10_owner_frontier_local_with_cancel
                } else {
                    ApplicationGenesis::load_b10_retained_local_with_cancel
                };
                return Ok(load(
                    helper,
                    engine_genesis,
                    expected_engine_sha256,
                    expected_config_hash,
                    self.artifacts.clone(),
                    &self.trust,
                    authorization,
                    root,
                    cancel,
                    deadline,
                )?);
            }
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            {
                let _ = authorization;
                return Err("local authorization is unavailable in this build".into());
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                let load = match permit.get("schema_version").and_then(|v| v.as_str()) {
                    Some(cec_core::pndr_dpos_b10_p5_binding::AUTHORIZATION_SCHEMA) => {
                        ApplicationGenesis::load_b10_swap_local_with_cancel
                    }
                    Some(cec_core::pndr_dpos_b10_p4_binding::AUTHORIZATION_SCHEMA) => {
                        ApplicationGenesis::load_b10_conditional_local_with_cancel
                    }
                    Some(cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA) => {
                        ApplicationGenesis::load_dpos_b04_local_with_cancel
                    }
                    Some(cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA) => {
                        ApplicationGenesis::load_dpos_b06_local_with_cancel
                    }
                    Some("cec-swaps-s08-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s08_local_with_cancel
                    }
                    Some("cec-swaps-s18-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s18_local_with_cancel
                    }
                    Some("cec-swaps-s09-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s09_local_with_cancel
                    }
                    Some("cec-swaps-s07-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s07_local_with_cancel
                    }
                    Some("cec-swaps-s06-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s06_local_with_cancel
                    }
                    Some("cec-swaps-s05-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s05_local_with_cancel
                    }
                    Some("cec-swaps-s04-local-network-authorization-v1") => {
                        ApplicationGenesis::load_swaps_s04_local_with_cancel
                    }
                    Some(
                        "cec-dpos-s06-local-network-authorization-v3"
                        | cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA,
                    ) => ApplicationGenesis::load_dpos_s06_local_with_cancel,
                    Some("cec-nam-s12-local-network-authorization-v1") => {
                        ApplicationGenesis::load_nam_s12_local_with_cancel
                    }
                    Some("cec-nam-s10-local-network-authorization-v1") => {
                        ApplicationGenesis::load_nam_s10_local_with_cancel
                    }
                    Some("cec-dpos-s05-p11-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p11_local_with_cancel
                    }
                    Some("cec-dpos-s05-p10-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p10_local_with_cancel
                    }
                    Some("cec-dpos-s05-p9-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p9_local_with_cancel
                    }
                    Some("cec-dpos-s05-p7-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p7_local_with_cancel
                    }
                    Some("cec-dpos-s05-p6-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p6_local_with_cancel
                    }
                    Some("cec-dpos-s05-p5-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p5_local_with_cancel
                    }
                    Some("cec-dpos-s05-p3-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_p3_local_with_cancel
                    }
                    Some("cec-dpos-i5-local-network-authorization-v1") => {
                        ApplicationGenesis::load_dpos_i5_local_with_cancel
                    }
                    Some("cec-nam-local-network-authorization-v1") => {
                        ApplicationGenesis::load_nam_local_with_cancel
                    }
                    _ => return Err("unsupported local authorization".into()),
                };
                return Ok(load(
                    helper,
                    engine_genesis,
                    expected_engine_sha256,
                    expected_config_hash,
                    self.artifacts(),
                    self.trust(),
                    authorization,
                    cancel,
                    deadline,
                )?);
            }
        }
        let genesis = ApplicationGenesis::load_nam_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            self.artifacts(),
            self.trust(),
            cancel,
            deadline,
        )?;
        if genesis.ledger().staking().is_some() {
            return Err("DPoS requires its separate local authorization".into());
        }
        Ok(genesis)
    }
    pub fn artifacts(&self) -> Arc<cec_nam::proof::Artifacts> {
        self.artifacts.clone()
    }
    pub fn trust(&self) -> &cec_ledger::InitializationTrust {
        &self.trust
    }
}

pub struct NodeOptions {
    values: BTreeMap<String, String>,
    audit_dpos_genesis: bool,
    audit_dpos_native_genesis: bool,
    dpos_operational_entry: bool,
    dpos_native_lifecycle: bool,
    dpos_authority_continuity: bool,
    pub create: bool,
    pub inspect: bool,
    pub replay: bool,
    pub s07_client_observe: bool,
    dpos_synthetic_client_observe: Option<SyntheticCandidate>,
    pub participation_history: bool,
    pub s07_development: bool,
    pub create_client_guard: bool,
    pub recover_client_guard: bool,
}
impl NodeOptions {
    pub fn parse(arguments: impl Iterator<Item = String>) -> CliResult<Self> {
        let mut arguments = arguments;
        let mut result = Self {
            values: BTreeMap::new(),
            audit_dpos_genesis: false,
            audit_dpos_native_genesis: false,
            dpos_operational_entry: false,
            dpos_native_lifecycle: false,
            dpos_authority_continuity: false,
            create: false,
            inspect: false,
            replay: false,
            s07_client_observe: false,
            dpos_synthetic_client_observe: None,
            participation_history: false,
            s07_development: false,
            create_client_guard: false,
            recover_client_guard: false,
        };
        while let Some(key) = arguments.next() {
            let candidate = match key.as_str() {
                "--dpos-s01-client-observe" => Some(SyntheticCandidate::S01),
                "--dpos-s02-client-observe" => Some(SyntheticCandidate::S02),
                _ => None,
            };
            if let Some(candidate) = candidate {
                if result.dpos_synthetic_client_observe.replace(candidate).is_some() {
                    return Err("duplicate or crossed synthetic observation switch".into());
                }
                continue;
            }
            let switch = match key.as_str() {
                "--audit-dpos-genesis" => Some(&mut result.audit_dpos_genesis),
                "--audit-dpos-native-genesis" => Some(&mut result.audit_dpos_native_genesis),
                "--dpos-operational-entry" => Some(&mut result.dpos_operational_entry),
                "--dpos-native-lifecycle" => Some(&mut result.dpos_native_lifecycle),
                "--dpos-authority-continuity" => Some(&mut result.dpos_authority_continuity),
                "--create" => Some(&mut result.create),
                "--inspect" => Some(&mut result.inspect),
                "--replay" => Some(&mut result.replay),
                "--s07-client-observe" => Some(&mut result.s07_client_observe),
                "--participation-history" => Some(&mut result.participation_history),
                "--s07-development" => Some(&mut result.s07_development),
                "--create-client-guard" => Some(&mut result.create_client_guard),
                "--recover-client-guard" => Some(&mut result.recover_client_guard),
                _ => None,
            };
            if let Some(switch) = switch {
                if *switch {
                    return Err("duplicate switch".into());
                }
                *switch = true;
                continue;
            }
            if ![
                "--nam-genesis",
                "--genesis",
                "--genesis-sha256",
                "--config-hash",
                "--native-helper",
                "--profile",
                "--store",
                "--identity",
                "--listen",
                "--blocks",
                "--height",
                "--dpos-local-authorization",
                "--engine-rpc",
                "--reopen-native-history",
                "--financial-admission",
                "--trusted-header",
                "--client-guard",
            ]
            .contains(&key.as_str())
            {
                return Err("unknown option".into());
            }
            let value = arguments.next().ok_or("missing option value")?;
            if result.values.insert(key, value).is_some() {
                return Err("duplicate option".into());
            }
        }
        result.validate_modes()?;
        Ok(result)
    }
    fn operational_native(&self) -> bool {
        self.dpos_operational_entry || self.dpos_native_lifecycle || self.dpos_authority_continuity
    }
    fn validate_modes(&self) -> CliResult<()> {
        if self.dpos_synthetic_client_observe.is_some() {
            const REQUIRED: [&str; 9] = [
                "--genesis",
                "--genesis-sha256",
                "--config-hash",
                "--native-helper",
                "--profile",
                "--engine-rpc",
                "--dpos-local-authorization",
                "--height",
                "--trusted-header",
            ];
            if !cfg!(feature = "pndr-local-network-candidate")
                || self.audit_dpos_genesis
                || self.audit_dpos_native_genesis
                || self.operational_native()
                || self.create
                || self.inspect
                || self.replay
                || self.s07_client_observe
                || self.participation_history
                || self.s07_development
                || self.create_client_guard
                || self.recover_client_guard
                || self.values.len() != REQUIRED.len()
            {
                return Err("synthetic client observation requires its nine read-only options".into());
            }
            for key in REQUIRED {
                let value = self.value(key)?;
                if value.is_empty() || value.starts_with("--") {
                    return Err("synthetic client observation requires nonempty options".into());
                }
            }
            self.id("--genesis-sha256")?;
            self.id("--config-hash")?;
            self.observation_height()?;
            return Ok(());
        }
        if self.participation_history {
            const REQUIRED: [&str; 8] = [
                "--genesis",
                "--genesis-sha256",
                "--config-hash",
                "--native-helper",
                "--profile",
                "--blocks",
                "--height",
                "--trusted-header",
            ];
            if self.audit_dpos_genesis
                || self.audit_dpos_native_genesis
                || self.operational_native()
                || self.create
                || self.inspect
                || self.replay
                || self.s07_client_observe
                || self.s07_development
                || self.create_client_guard
                || self.recover_client_guard
                || self.values.len() != REQUIRED.len()
                || self
                    .values
                    .keys()
                    .any(|key| !REQUIRED.contains(&key.as_str()))
            {
                return Err(
                    "participation history accepts only its eight public read-only options".into(),
                );
            }
            for key in REQUIRED {
                let value = self.value(key)?;
                if value.is_empty() || value.starts_with("--") {
                    return Err("participation history requires nonempty public options".into());
                }
            }
            self.id("--genesis-sha256")?;
            self.id("--config-hash")?;
            let height = self.observation_height()?;
            if height > crate::participation::MAX_OBSERVATION_DUTIES {
                return Err("participation history exceeds its bounded diagnostic range".into());
            }
            return Ok(());
        }

        if self.values.contains_key("--financial-admission") && !self.dpos_authority_continuity {
            return Err("financial admission requires the closed B03 capability".into());
        }
        if self.operational_native() {
            return self.validate_operational_entry();
        }
        if self.values.contains_key("--reopen-native-history") {
            return Err("--reopen-native-history requires retained operational entry".into());
        }
        if self.audit_dpos_native_genesis {
            if self.audit_dpos_genesis
                || self.create
                || self.inspect
                || self.replay
                || self.s07_client_observe
                || self.s07_development
                || self.create_client_guard
                || self.recover_client_guard
                || self.values.len() != 5
                || self.values.keys().any(|key| {
                    ![
                        "--genesis",
                        "--genesis-sha256",
                        "--config-hash",
                        "--native-helper",
                        "--profile",
                    ]
                    .contains(&key.as_str())
                })
            {
                return Err("native genesis audit accepts only its five required options".into());
            }
            for name in ["--genesis", "--native-helper", "--profile"] {
                let value = self.value(name)?;
                if value.is_empty() || value.starts_with("--") {
                    return Err("native genesis audit requires nonempty option paths".into());
                }
            }
            self.id("--genesis-sha256")?;
            self.id("--config-hash")?;
            return Ok(());
        }
        if self.audit_dpos_genesis {
            if self.create
                || self.inspect
                || self.replay
                || self.s07_client_observe
                || self.s07_development
                || self.create_client_guard
                || self.recover_client_guard
                || self.values.len() != 2
                || self
                    .values
                    .keys()
                    .any(|key| !["--nam-genesis", "--profile"].contains(&key.as_str()))
            {
                return Err("genesis audit accepts only --nam-genesis and --profile".into());
            }
            for name in ["--nam-genesis", "--profile"] {
                let value = self.value(name)?;
                if value.is_empty() || value.starts_with("--") {
                    return Err("genesis audit requires nonempty option paths".into());
                }
            }
            return Ok(());
        }
        if self.values.contains_key("--nam-genesis") {
            return Err("--nam-genesis requires --audit-dpos-genesis".into());
        }
        if (self.replay && (self.create || self.inspect))
            || (self.s07_client_observe && (self.replay || self.create || self.inspect))
        {
            return Err("incompatible modes".into());
        }
        if self.s07_development && !self.replay {
            return Err("--s07-development is restricted to historical --replay".into());
        }
        if self.create_client_guard && self.recover_client_guard {
            return Err("client guard create and recovery are mutually exclusive".into());
        }
        let guarded = self.values.contains_key("--client-guard");
        if (guarded || self.create_client_guard || self.recover_client_guard)
            && !self.s07_client_observe
        {
            return Err("client guard options require --s07-client-observe".into());
        }
        if (self.create_client_guard || self.recover_client_guard) && !guarded {
            return Err("client guard create/recovery requires --client-guard PATH".into());
        }
        if self.values.contains_key("--trusted-header") && !self.s07_client_observe {
            return Err("--trusted-header requires --s07-client-observe".into());
        }
        if self.s07_client_observe || self.s07_development || self.participation_history {
            if [
                "--store",
                "--identity",
                "--listen",
                "--engine-rpc",
                "--dpos-local-authorization",
            ]
            .iter()
            .any(|key| self.values.contains_key(*key))
            {
                return Err("S07 public readers do not accept writer, service or local-authorization options".into());
            }
            for key in [
                "--profile",
                "--genesis",
                "--genesis-sha256",
                "--config-hash",
                "--native-helper",
                "--blocks",
                "--height",
            ] {
                self.value(key)?;
            }
        }
        if self.s07_client_observe {
            self.value("--trusted-header")?;
            self.observation_height()?;
        }
        Ok(())
    }
    /// Repeated by every callable startup boundary, before public material or
    /// private writer access. No recovery/projection checks are duplicated here.
    fn validate_operational_entry(&self) -> CliResult<()> {
        if !cfg!(feature = "pndr-local-network-candidate") {
            return Err("operational entry is unavailable in this build".into());
        }
        const REQUIRED: [&str; 9] = [
            "--genesis",
            "--genesis-sha256",
            "--config-hash",
            "--native-helper",
            "--profile",
            "--store",
            "--identity",
            "--listen",
            "--engine-rpc",
        ];
        let history = self.values.get("--reopen-native-history");
        let admission = self.values.get("--financial-admission");
        if !self.operational_native()
            || [
                self.dpos_operational_entry,
                self.dpos_native_lifecycle,
                self.dpos_authority_continuity,
            ]
            .into_iter()
            .filter(|v| *v)
            .count()
                != 1
            || self.audit_dpos_genesis
            || self.audit_dpos_native_genesis
            || self.inspect
            || self.replay
            || self.s07_client_observe
            || self.s07_development
            || self.create_client_guard
            || self.recover_client_guard
            || (self.create && history.is_some())
            || self.values.len()
                != REQUIRED.len()
                    + usize::from(history.is_some())
                    + usize::from(admission.is_some())
            || self.values.keys().any(|key| {
                !REQUIRED.contains(&key.as_str())
                    && key != "--reopen-native-history"
                    && key != "--financial-admission"
            })
        {
            return Err(
                "operational entry requires its nine options; history is only allowed for retained opening".into(),
            );
        }
        // Validate each original key, rather than allowing history to replace a
        // required value. Complete cheap syntax checks before filesystem access.
        for key in REQUIRED {
            let value = self.value(key)?;
            if value.is_empty() || value.starts_with("--") {
                return Err("operational entry requires nonempty option values".into());
            }
        }
        if history.is_some_and(|value| {
            value.is_empty() || value.starts_with("--") || !Path::new(value).is_absolute()
        }) {
            return Err("operational entry history requires a nonempty absolute directory".into());
        }
        for key in [
            "--genesis",
            "--native-helper",
            "--profile",
            "--store",
            "--identity",
        ] {
            if !self.path(key)?.is_absolute() {
                return Err("operational entry requires nonempty absolute paths".into());
            }
        }
        self.id("--genesis-sha256")?;
        self.id("--config-hash")?;
        let listen: SocketAddr = self.value("--listen")?.parse()?;
        if !listen.ip().is_loopback() || listen.port() == 0 {
            return Err("operational entry ABCI requires nonzero numeric loopback".into());
        }
        let rpc = self
            .value("--engine-rpc")?
            .strip_prefix("http://")
            .ok_or("operational entry RPC requires loopback HTTP")?;
        let endpoint: SocketAddr = rpc.strip_suffix('/').unwrap_or(rpc).parse()?;
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
            return Err("operational entry RPC requires nonzero numeric loopback".into());
        }
        // Keep the canonical pathname used by both the live verifier and the
        // projection owner. Ownership/mode/inode checks remain with that owner.
        let genesis = self.path("--genesis")?;
        let parent = genesis
            .parent()
            .ok_or("operational entry genesis has no config directory")?;
        if genesis.file_name().and_then(|v| v.to_str()) != Some("genesis.json")
            || parent.file_name().and_then(|v| v.to_str()) != Some("config")
            || parent.parent().is_none()
            || genesis.canonicalize()?.as_os_str() != genesis.as_os_str()
        {
            return Err("operational entry requires canonical <home>/config/genesis.json".into());
        }
        if history.is_some_and(|value| !Path::new(value).is_dir()) {
            return Err("operational entry history requires an existing directory".into());
        }
        Ok(())
    }
    fn require_operational_entry_genesis(&self, genesis: &ApplicationGenesis) -> CliResult<()> {
        let descriptor = genesis.ledger().descriptor();
        if (self.dpos_native_lifecycle != descriptor.dpos_native_lifecycle())
            || (self.dpos_authority_continuity != descriptor.dpos_authority_continuity())
            || (self.dpos_operational_entry != descriptor.dpos_operational_entry())
            || descriptor.network_admission_allowed()
            || descriptor.staking_config().is_none_or(|config| {
                config.local_profile
                    != if self.dpos_authority_continuity {
                        cec_ledger::staking::authority_continuity_profile()
                    } else if self.dpos_native_lifecycle {
                        cec_ledger::staking::native_lifecycle_profile()
                    } else {
                        cec_ledger::staking::operational_entry_profile()
                    }
            })
            || genesis.engine_sha256() != self.id("--genesis-sha256")?
            || genesis.ledger().context().config != self.id("--config-hash")?
        {
            return Err("operational entry requires its pinned closed operational genesis".into());
        }
        Ok(())
    }
    fn observation_height(&self) -> CliResult<u64> {
        let height: u64 = self.value("--height")?.parse()?;
        if height == 0 || height.checked_add(1).is_none() {
            return Err("observation height must be positive and have an F+1 header".into());
        }
        Ok(height)
    }
    pub fn value(&self, name: &str) -> CliResult<&str> {
        self.values
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("missing {name}").into())
    }
    pub fn path(&self, name: &str) -> CliResult<&Path> {
        Ok(Path::new(self.value(name)?))
    }
    fn id(&self, name: &str) -> CliResult<Id> {
        Ok(crate::genesis::decode_hex(self.value(name)?, 32)?
            .try_into()
            .map_err(|_| "invalid identity length")?)
    }
    pub fn load_genesis(&self, profile: &NamProfileFiles) -> CliResult<Arc<ApplicationGenesis>> {
        self.validate_modes()?;
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(candidate) = self.dpos_synthetic_client_observe {
            use std::{
                io::Read,
                os::unix::fs::{MetadataExt, OpenOptionsExt},
            };
            const MAX_AUTHORIZATION: u64 = cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES as u64;
            let engine = self.path("--genesis")?;
            let root = crate::genesis::dpos_synthetic_configured_root(engine, candidate)?;
            let permit = self.path("--dpos-local-authorization")?;
            if permit != root.join("authorization.json") {
                return Err(
                    "synthetic client observation requires its selected authorization path".into(),
                );
            }
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(permit)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o7777 != 0o600
                || metadata.nlink() != 1
                || metadata.len() > MAX_AUTHORIZATION
            {
                return Err("invalid bounded synthetic candidate authorization".into());
            }
            let mut bytes = Vec::new();
            file.take(MAX_AUTHORIZATION + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_AUTHORIZATION {
                return Err("invalid bounded synthetic candidate authorization".into());
            }
            let loader = match candidate {
                SyntheticCandidate::S01 => ApplicationGenesis::load_dpos_s01_candidate_with_cancel,
                SyntheticCandidate::S02 => ApplicationGenesis::load_dpos_s02_candidate_with_cancel,
            };
            return Ok(Arc::new(
                loader(
                    self.path("--native-helper")?,
                    engine,
                    self.value("--engine-rpc")?,
                    self.id("--genesis-sha256")?,
                    self.id("--config-hash")?,
                    profile.artifacts(),
                    profile.trust(),
                    &bytes,
                    root,
                    Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    std::time::Instant::now() + PUBLIC_NATIVE_WAIT,
                )?,
            ));
        }
        if self.participation_history {
            return Ok(Arc::new(ApplicationGenesis::load_participation_history(
                self.path("--native-helper")?,
                self.path("--genesis")?,
                self.path("--blocks")?,
                self.id("--genesis-sha256")?,
                self.id("--config-hash")?,
                profile.artifacts(),
                profile.trust(),
            )?));
        }
        if self.operational_native() {
            let loader = if self.dpos_authority_continuity {
                ApplicationGenesis::load_authority_continuity
            } else if self.dpos_native_lifecycle {
                ApplicationGenesis::load_native_lifecycle
            } else {
                ApplicationGenesis::load_operational_entry
            };
            let genesis = loader(
                &self.path("--native-helper")?.canonicalize()?,
                self.path("--genesis")?,
                self.value("--engine-rpc")?,
                self.id("--genesis-sha256")?,
                self.id("--config-hash")?,
                profile.artifacts(),
                profile.trust(),
            )?;
            self.require_operational_entry_genesis(&genesis)?;
            return Ok(Arc::new(genesis));
        }
        if self.s07_client_observe || self.s07_development || self.participation_history {
            // Explicit reader-only selection. This loader independently checks
            // the S07 descriptor, closed admission and pinned native verifier.
            return Ok(Arc::new(ApplicationGenesis::load_s07_component(
                self.path("--native-helper")?,
                self.path("--genesis")?,
                self.path("--blocks")?,
                self.id("--genesis-sha256")?,
                self.id("--config-hash")?,
                profile.artifacts(),
                profile.trust(),
            )?));
        }
        let authorization = self
            .values
            .get("--dpos-local-authorization")
            .map(|path| -> CliResult<Vec<u8>> {
                let metadata = fs::symlink_metadata(path)?;
                if !metadata.is_file() || metadata.len() > 64 * 1024 {
                    return Err("invalid bounded DPoS authorization".into());
                }
                Ok(fs::read(path)?)
            })
            .transpose()?;
        Ok(Arc::new(profile.load_application(
            self.path("--native-helper")?,
            self.path("--genesis")?,
            self.id("--genesis-sha256")?,
            self.id("--config-hash")?,
            authorization.as_deref(),
            std::time::Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )?))
    }

    pub fn load_writer(&self, genesis: &ApplicationGenesis) -> CliResult<Arc<DurableWriter>> {
        self.validate_modes()?;
        if self.operational_native() {
            self.require_operational_entry_genesis(genesis)?;
        } else if genesis.ledger().descriptor().dpos_operational_native() {
            return Err("operational entry writer requires --dpos-operational-entry".into());
        }
        if self.dpos_synthetic_client_observe.is_some()
            || self.participation_history
            || self.s07_client_observe
            || self.s07_development
            || (!self.operational_native() && genesis.ledger().descriptor().dpos_s07_core())
        {
            return Err("S07 DEVELOPMENT readers cannot open a writer".into());
        }
        let config = WriterConfig {
            database: self.path("--store")?.to_path_buf(),
            identity: self.path("--identity")?.to_path_buf(),
        };
        if let Some(path) = self.values.get("--financial-admission") {
            use std::io::Read;
            const MAX_ADMISSION: u64 = 64 * 1024 * 1024;
            let mut bytes = Vec::new();
            fs::File::open(path)?
                .take(MAX_ADMISSION + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_ADMISSION {
                return Err("financial admission exceeds its authenticated finite domain".into());
            }
            let replay = self
                .values
                .get("--reopen-native-history")
                .map(|path| genesis.ledger().replay_history_verifier(Path::new(path)))
                .transpose()?;
            let admission = if let Some(replay) = &replay {
                EnrolledWriterAdmission::decode_public_with_history_verifier(
                    genesis.ledger().clone(),
                    &bytes,
                    replay,
                )?
            } else {
                EnrolledWriterAdmission::decode_public(genesis.ledger().clone(), &bytes)?
            };
            let resources = operational_entry_writer_limits();
            let writer = if self.create {
                let identity = ProvisionedIdentity::open_unbound(&config.identity)?;
                DurableWriter::create_nam_enrolled(config, identity, &admission, resources)?
            } else if let Some(history) = &replay {
                DurableWriter::open_nam_enrolled_with_history_verifier(
                    config, &admission, resources, history,
                )?
            } else {
                DurableWriter::open_nam_enrolled(config, &admission, resources)?
            };
            return Ok(Arc::new(writer));
        }
        Ok(Arc::new(if self.create {
            let identity = ProvisionedIdentity::open_unbound(&config.identity)?;
            if self.operational_native() {
                DurableWriter::create_nam_with_limits(
                    config,
                    identity,
                    genesis.ledger().clone(),
                    operational_entry_writer_limits(),
                )?
            } else {
                DurableWriter::create_nam(config, identity, genesis.ledger().clone())?
            }
        } else if self.operational_native() {
            if let Some(history) = self.values.get("--reopen-native-history") {
                // This derives only a per-opening replay dependency. The live
                // genesis, writer ledgers and application keep their RPC source.
                let history = genesis
                    .ledger()
                    .replay_history_verifier(Path::new(history))?;
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config,
                    genesis.ledger().clone(),
                    operational_entry_writer_limits(),
                    &history,
                )?
            } else {
                DurableWriter::open_nam_with_limits(
                    config,
                    genesis.ledger().clone(),
                    operational_entry_writer_limits(),
                )?
            }
        } else {
            DurableWriter::open_nam(config, genesis.ledger().clone())?
        }))
    }
    pub fn application(
        &self,
    ) -> CliResult<(
        CecApplication,
        Arc<DurableWriter>,
        SocketAddr,
        TransportLimits,
    )> {
        self.validate_modes()?;
        if self.dpos_synthetic_client_observe.is_some()
            || self.s07_client_observe
            || self.s07_development
            || self.participation_history
        {
            return Err("read-only observation cannot start a service".into());
        }
        let profile_path = if self.operational_native() {
            self.path("--profile")?.canonicalize()?
        } else {
            self.path("--profile")?.to_path_buf()
        };
        let profile = NamProfileFiles::load(&profile_path)?;
        let genesis = self.load_genesis(&profile)?;
        let writer = self.load_writer(&genesis)?;
        let listen = self.value("--listen")?.parse::<SocketAddr>()?;
        if !listen.ip().is_loopback() {
            return Err("ABCI requires loopback".into());
        }
        let limits = TransportLimits {
            max_frame_bytes: genesis.transport_frame_bytes(),
            ..TransportLimits::default()
        };
        let application = if self.operational_native() {
            let constructor = if self.dpos_authority_continuity {
                CecApplication::new_dpos_authority_continuity
            } else if self.dpos_native_lifecycle {
                CecApplication::new_dpos_native_lifecycle
            } else {
                CecApplication::new_dpos_operational_entry
            };
            constructor(
                Arc::clone(&writer),
                genesis,
                self.path("--genesis")?,
                self.value("--engine-rpc")?,
            )?
        } else if genesis.ledger().staking().is_some() {
            CecApplication::new_dpos_i5(
                Arc::clone(&writer),
                genesis,
                self.path("--genesis")?,
                self.value("--engine-rpc")?,
            )?
        } else {
            CecApplication::new(Arc::clone(&writer), genesis)?
        };
        Ok((application, writer, listen, limits))
    }
    /// Exact current-observation handler shared with genuine offline tests.
    /// The injected clock is a test seam; the executable always uses SystemClock.
    /// Supplying an authenticated genesis avoids deriving public material twice.
    pub(crate) fn observe_s07_with_clock(
        &self,
        genesis: Arc<ApplicationGenesis>,
        clock: &mut impl ClientClock,
    ) -> CliResult<CurrentObservation> {
        self.validate_modes()?;
        if !self.s07_client_observe {
            return Err("current observation requires --s07-client-observe".into());
        }
        if !genesis.ledger().descriptor().dpos_s07_core()
            || genesis.ledger().descriptor().network_admission_allowed()
        {
            return Err("current observation requires closed S07 DEVELOPMENT genesis".into());
        }
        if genesis.engine_sha256() != self.id("--genesis-sha256")?
            || genesis.ledger().context().config != self.id("--config-hash")?
        {
            return Err("S07 observation genesis differs from explicit launch pins".into());
        }
        let height = self.observation_height()?;
        let pin = IndependentHeaderPin::load(self.path("--trusted-header")?)?;
        if pin.header_height() != height.checked_add(1).ok_or("S07 header height overflow")? {
            return Err("independent trusted header must be exactly F+1 for --height F".into());
        }
        if let Some(guard_path) = self.values.get("--client-guard") {
            let mode = if self.create_client_guard {
                GuardMode::Create
            } else if self.recover_client_guard {
                GuardMode::Recover
            } else {
                GuardMode::Open
            };
            // Guard selection is mandatory: propagate every storage/trust
            // refusal without attempting one-shot or historical observation.
            return Ok(guarded_observe(
                &genesis,
                self.path("--native-helper")?,
                self.path("--genesis")?,
                self.path("--blocks")?,
                pin,
                clock,
                std::time::Instant::now() + PUBLIC_NATIVE_WAIT,
                Path::new(guard_path),
                mode,
            )?);
        }
        let mut trust = ClientTrust::bootstrap(
            &genesis,
            self.path("--native-helper")?,
            self.path("--genesis")?,
            self.path("--blocks")?,
            pin,
            clock,
            std::time::Instant::now() + PUBLIC_NATIVE_WAIT,
        )?;
        Ok(trust.observe(clock)?)
    }
    pub fn execute(self) -> CliResult<()> {
        self.validate_modes()?;
        if self.audit_dpos_native_genesis {
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let report = self.audit_dpos_native_genesis(&profile)?;
            return report.write_to(&mut std::io::stdout().lock());
        }
        if self.audit_dpos_genesis {
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let report = self.audit_dpos_genesis(&profile)?;
            return report.write_to(&mut std::io::stdout().lock());
        }
        if self.participation_history {
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let genesis = self.load_genesis(&profile)?;
            let report = crate::participation::observe_history(
                &genesis,
                self.path("--native-helper")?,
                self.path("--genesis")?,
                self.path("--blocks")?,
                self.observation_height()?,
                IndependentHeaderPin::load(self.path("--trusted-header")?)?,
                &mut SystemClock,
                std::time::Instant::now() + PUBLIC_NATIVE_WAIT,
            )?;
            // Publish only after native completion/EOF/exit, CEC replay, exact
            // independent cut join and complete projection have all succeeded.
            println!("{}", serde_json::to_string(&report)?);
        } else if let Some(candidate) = self.dpos_synthetic_client_observe {
            let pin = IndependentHeaderPin::load(self.path("--trusted-header")?)?;
            if pin.header_height()
                != self
                    .observation_height()?
                    .checked_add(1)
                    .ok_or("synthetic candidate header height overflow")?
            {
                return Err("independent trusted header must be exactly F+1 for --height F".into());
            }
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let genesis = self.load_genesis(&profile)?;
            let engine = self.path("--genesis")?;
            let blocks = crate::genesis::retained_native_history_path(&genesis, engine)?;
            let bootstrap = match candidate {
                SyntheticCandidate::S01 => ClientTrust::bootstrap_dpos_s01_candidate,
                SyntheticCandidate::S02 => ClientTrust::bootstrap_dpos_s02_candidate,
            };
            let mut clock = SystemClock;
            let mut trust = bootstrap(
                &genesis,
                self.path("--native-helper")?,
                engine,
                &blocks,
                pin,
                &mut clock,
                std::time::Instant::now() + PUBLIC_NATIVE_WAIT,
            )?;
            println!(
                "{}",
                serde_json::to_string(&trust.observe(&mut clock)?)?
            );
        } else if self.s07_client_observe {
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let genesis = self.load_genesis(&profile)?;
            let observation = self.observe_s07_with_clock(genesis, &mut SystemClock)?;
            println!("{}", serde_json::to_string(&observation)?);
        } else if self.replay {
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let genesis = self.load_genesis(&profile)?;
            let replay = VerifiedReplay::replay(
                &genesis,
                self.path("--native-helper")?,
                self.path("--genesis")?,
                self.path("--blocks")?,
                self.value("--height")?.parse()?,
            )?;
            let ledger = replay.ledger();
            println!(
                "{}",
                serde_json::json!({"status":"VERIFIED_SIGNED_FULL_REPLAY","height":ledger.height(),"state_hash":hex::encode(ledger.state_hash()),
                "root":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"spent_count":ledger.spent_count(),"issued_atomic":ledger.issued().to_string(),
                "collected_fees_atomic":ledger.collected_fees().to_string(),"native_tip":hex::encode(replay.native_tip()),"verified_blocks":replay.blocks().len()})
            );
        } else if self.inspect {
            let profile = NamProfileFiles::load(self.path("--profile")?)?;
            let genesis = self.load_genesis(&profile)?;
            let writer = self.load_writer(&genesis)?;
            let head = writer.committed_head()?;
            let status = writer.status()?;
            let next = writer.checkpoint_record(head.height + 1)?;
            println!(
                "{}",
                serde_json::json!({"height":head.height,"state_hash":hex::encode(head.state_hash),"root":hex::encode(head.root),"tree_size":head.tree_size,
                "reserve_count":status.reserve_count,"signing_halted":status.signing_halted,"durable_sequence":status.durable_sequence,
                "prepared":next.map(|r|serde_json::json!({"height":r.height,"input_hash":hex::encode(r.input_hash),"engine_block_hash":hex::encode(r.engine_block_hash),"state_hash":hex::encode(r.state_hash),"entries":r.entries.len()}))})
            );
        } else {
            let (application, _writer, listen, limits) = self.application()?;
            crate::transport::serve_loopback_with_limits(listen, application, limits)?;
        }
        Ok(())
    }
}
