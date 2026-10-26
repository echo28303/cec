//! Common local CLI startup; all credentials remain in the owner-only writer.
use crate::{
    application::CecApplication, genesis::ApplicationGenesis, observer::VerifiedReplay,
    transport::TransportLimits,
};
use cec_core::Id;
use cec_crypto::ProfileArtifacts;
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

pub type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

pub struct ProfileFiles {
    profile: Vec<u8>,
    lock: Vec<u8>,
    key: Vec<u8>,
    cargo: Vec<u8>,
}
impl ProfileFiles {
    pub fn load(directory: &Path) -> CliResult<Self> {
        fn read(path: PathBuf) -> CliResult<Vec<u8>> {
            if fs::metadata(&path)?.len() > 64 * 1024 * 1024 {
                return Err("oversized public profile artifact".into());
            }
            Ok(fs::read(path)?)
        }
        Ok(Self {
            profile: read(directory.join("crypto-profile.json"))?,
            lock: read(directory.join("crypto-lock.json"))?,
            key: read(directory.join("verification-key.bin"))?,
            cargo: read(directory.join("Cargo.lock"))?,
        })
    }
    pub fn artifacts(&self) -> ProfileArtifacts<'_> {
        ProfileArtifacts {
            profile: Some(&self.profile),
            lock: Some(&self.lock),
            verification_key: Some(&self.key),
            cargo_lock: Some(&self.cargo),
        }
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
    pub fn load_genesis(&self, profile: &ProfileFiles) -> CliResult<Arc<ApplicationGenesis>> {
        Ok(Arc::new(ApplicationGenesis::load(
            self.path("--native-helper")?,
            self.path("--genesis")?,
            self.id("--genesis-sha256")?,
            self.id("--config-hash")?,
            profile.artifacts(),
        )?))
    }
    pub fn load_writer(
        &self,
        genesis: &ApplicationGenesis,
        profile: &ProfileFiles,
    ) -> CliResult<Arc<DurableWriter>> {
        let config = WriterConfig {
            database: self.path("--store")?.to_path_buf(),
            identity: self.path("--identity")?.to_path_buf(),
        };
        Ok(Arc::new(if self.create {
            let identity = ProvisionedIdentity::open_unbound(&config.identity)?;
            DurableWriter::create(
                config,
                identity,
                genesis.ledger().clone(),
                profile.artifacts(),
            )?
        } else {
            DurableWriter::open(config, genesis.ledger().clone(), profile.artifacts())?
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
        let profile = ProfileFiles::load(self.path("--profile")?)?;
        let genesis = self.load_genesis(&profile)?;
        let writer = self.load_writer(&genesis, &profile)?;
        let listen = self.value("--listen")?.parse::<SocketAddr>()?;
        if !listen.ip().is_loopback() {
            return Err("ABCI requires loopback".into());
        }
        let limits = TransportLimits {
            max_frame_bytes: genesis.transport_frame_bytes(),
            ..TransportLimits::default()
        };
        let application = CecApplication::new(Arc::clone(&writer), genesis)?;
        Ok((application, writer, listen, limits))
    }
    pub fn execute(self) -> CliResult<()> {
        if self.replay {
            let profile = ProfileFiles::load(self.path("--profile")?)?;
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
            let profile = ProfileFiles::load(self.path("--profile")?)?;
            let genesis = self.load_genesis(&profile)?;
            let writer = self.load_writer(&genesis, &profile)?;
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
