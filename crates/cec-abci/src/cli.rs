//! Common local CLI startup; all credentials remain in the owner-only writer.
use crate::{
    application::CecApplication, genesis::ApplicationGenesis, observer::VerifiedReplay,
    transport::TransportLimits,
};
use cec_core::Id;
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use std::{collections::BTreeMap, fs, net::SocketAddr, path::Path, sync::Arc};

pub type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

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
    pub fn artifacts(&self) -> Arc<cec_nam::proof::Artifacts> {
        self.artifacts.clone()
    }
    pub fn trust(&self) -> &cec_ledger::InitializationTrust {
        &self.trust
    }
}

pub struct NodeOptions {
    values: BTreeMap<String, String>,
    pub create: bool,
    pub inspect: bool,
    pub replay: bool,
}
impl NodeOptions {
    pub fn parse(arguments: impl Iterator<Item = String>) -> CliResult<Self> {
        let mut arguments = arguments;
        let mut result = Self {
            values: BTreeMap::new(),
            create: false,
            inspect: false,
            replay: false,
        };
        while let Some(key) = arguments.next() {
            let switch = match key.as_str() {
                "--create" => Some(&mut result.create),
                "--inspect" => Some(&mut result.inspect),
                "--replay" => Some(&mut result.replay),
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
        if result.replay && (result.create || result.inspect) {
            return Err("incompatible modes".into());
        }
        Ok(result)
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
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        if self.values.contains_key("--dpos-local-authorization") {
            return Err("local DPoS authorization is unavailable in this build".into());
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(path) = self.values.get("--dpos-local-authorization") {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_file() || metadata.len() > 64 * 1024 {
                return Err("invalid bounded DPoS authorization".into());
            }
            return Ok(Arc::new(ApplicationGenesis::load_dpos_i5_local(
                self.path("--native-helper")?,
                self.path("--genesis")?,
                self.id("--genesis-sha256")?,
                self.id("--config-hash")?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(path)?,
            )?));
        }
        let genesis = ApplicationGenesis::load_nam(
            self.path("--native-helper")?,
            self.path("--genesis")?,
            self.id("--genesis-sha256")?,
            self.id("--config-hash")?,
            profile.artifacts(),
            profile.trust(),
        )?;
        if genesis.ledger().staking().is_some() {
            return Err("DPoS requires its separate local authorization".into());
        }
        Ok(Arc::new(genesis))
    }

    pub fn load_writer(&self, genesis: &ApplicationGenesis) -> CliResult<Arc<DurableWriter>> {
        let config = WriterConfig {
            database: self.path("--store")?.to_path_buf(),
            identity: self.path("--identity")?.to_path_buf(),
        };
        Ok(Arc::new(if self.create {
            let identity = ProvisionedIdentity::open_unbound(&config.identity)?;
            DurableWriter::create_nam(config, identity, genesis.ledger().clone())?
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
        let profile = NamProfileFiles::load(self.path("--profile")?)?;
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
        let application = if genesis.ledger().staking().is_some() {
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
    pub fn execute(self) -> CliResult<()> {
        if self.replay {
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
                "root":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"spent_count":ledger.spends().len(),"issued_atomic":ledger.issued().to_string(),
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
