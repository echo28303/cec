//! Exact private local operator fixture selection. The caller supplies the separately
//! selected manifest digest. No process arguments come from that manifest.
use crate::runtime::{self, Config};
use cec_api::{Code, Result, id};
use cec_core::{Id, dpos_s01_candidate as profile};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const METADATA_MAX: u64 = 1024 * 1024;
const EXECUTABLE_MAX: u64 = 1024 * 1024 * 1024;
const CACHE_TAG: &[u8] = b"cec-s10-disposable-node-cache-v1\n";
const CACHE_COMPONENT: &[u8] = b"S10 disposable owned component\n";
const SLOT: &str = "v3";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct NetworkContext {
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Roles {
    node: String,
    guard: String,
    engine: String,
    helper: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    source_commit: String,
    authorization_sha256_hex: String,
    node_config_sha256_hex: String,
    roles: Roles,
    #[serde(default)]
    signer_public_key_hex: Option<String>,
    #[serde(default)]
    signer_key_file_sha256_hex: Option<String>,
    #[serde(default)]
    initial_journal_sha256_hex: Option<String>,
    #[serde(default)]
    initial_file_pv_sha256_hex: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    uid: u32,
    mode: u32,
}

impl From<&Metadata> for Identity {
    fn from(m: &Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            uid: m.uid(),
            mode: m.mode(),
        }
    }
}

// Content is hashed once at selection. An inode/content/permission change
// invalidates that selection and never silently triggers adoption of new bytes.
#[derive(PartialEq, Eq)]
struct Stamp {
    identity: Identity,
    size: u64,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl From<&Metadata> for Stamp {
    fn from(m: &Metadata) -> Self {
        Self {
            identity: m.into(),
            size: m.len(),
            links: m.nlink(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

struct FilePin(PathBuf, Stamp);
impl FilePin {
    fn check(&self) -> Result<()> {
        if Stamp::from(&private_file(&self.0)?) == self.1 {
            Ok(())
        } else {
            Err(Code::WrongNetwork)
        }
    }

    fn check_at(&self, directory: &File, name: &str) -> Result<()> {
        use rustix::fs::{AtFlags, statat};
        let m =
            statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| Code::StorageFailure)?;
        let expected = &self.1;
        if m.st_dev != expected.identity.device
            || m.st_ino != expected.identity.inode
            || m.st_uid != expected.identity.uid
            || m.st_mode != expected.identity.mode
            || m.st_size as u64 != expected.size
            || m.st_nlink as u64 != expected.links
            || (m.st_mtime as i64, m.st_mtime_nsec as i64) != expected.modified
            || (m.st_ctime as i64, m.st_ctime_nsec as i64) != expected.changed
        {
            return Err(Code::WrongNetwork);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fixture {
    S10,
    S11,
    S12,
}

pub struct Selection {
    pub(super) root: PathBuf,
    pub(super) slot: PathBuf,
    pub(super) config: Config,
    pub(super) digest: Id,
    pub(super) authorization_sha256: String,
    pub(super) genesis_artifact: Id,
    pub(super) source_commit: String,
    pub(super) roles: Roles,
    pub(super) native_config_sha256: Id,
    pub(super) minimum_available_bytes: u64,
    pub(super) minimum_available_inodes: u64,
    pub(super) endpoints: [SocketAddr; 5],
    pub(super) fixture_rpc: [SocketAddr; 6],
    context: NetworkContext,
    directories: Vec<(PathBuf, Identity)>,
    files: Vec<FilePin>,
    cache: Option<(PathBuf, Identity, FilePin, FilePin)>,
    signer: Option<SignerPins>,
    fixture: Fixture,
}

struct SignerPins {
    public_key: Id,
    initial_history: [FilePin; 2],
    journal_identity: Identity,
    owner_lock: FilePin,
}

impl Selection {
    pub fn read(root: &Path, expected_manifest_sha: Id) -> Result<Self> {
        Self::read_for(root, expected_manifest_sha, Fixture::S10)
    }

    pub(super) fn read_signer(root: &Path, expected_manifest_sha: Id) -> Result<Self> {
        Self::read_for(root, expected_manifest_sha, Fixture::S11)
    }

    pub(super) fn read_operator(root: &Path, expected_manifest_sha: Id) -> Result<Self> {
        Self::read_for(root, expected_manifest_sha, Fixture::S12)
    }

    fn read_for(root: &Path, expected_manifest_sha: Id, fixture: Fixture) -> Result<Self> {
        let (prefix, filename, schema) = match fixture {
            Fixture::S10 => (
                "s10-",
                "s10-operator.json",
                "cec-s10-local-node-selection-v1",
            ),
            Fixture::S11 => (
                "s11-",
                "s11-operator.json",
                "cec-s11-local-signer-selection-v1",
            ),
            Fixture::S12 => (
                "s12-",
                "s12-operator.json",
                "cec-s12-local-operator-selection-v1",
            ),
        };
        if !runtime::local_operator_root_name(root).is_some_and(|name| name.starts_with(prefix)) {
            return Err(Code::WrongProfile);
        }
        let slot = root.join(SLOT);
        let bin = root.join("bin");
        let home = slot.join("engine");
        let native_config = home.join("config");
        let profile_dir = root.join("profile");
        let guard = slot.join("guard");
        let writer = slot.join("writer");
        let database = writer.join("db");
        let identity = writer.join("identity");
        let directories = [
            root.to_path_buf(),
            slot.clone(),
            bin.clone(),
            home.join("data"),
            home,
            native_config.clone(),
            profile_dir.clone(),
            guard.clone(),
            writer,
            database.clone(),
            identity.clone(),
            root.join("history"),
        ]
        .into_iter()
        .map(|path| Ok((path.clone(), Identity::from(&private_directory(&path)?))))
        .collect::<Result<Vec<_>>>()?;

        let (manifest_pin, raw) = read_pinned(&root.join(filename), 4096, expected_manifest_sha)?;
        let manifest: Manifest = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
        if manifest.schema != schema
            || manifest.source_commit.len() != 40
            || !manifest
                .source_commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Code::WrongProfile);
        }
        let auth_path = root.join("authorization.json");
        let (auth_pin, auth_raw) = read_pinned(
            &auth_path,
            METADATA_MAX,
            id(&manifest.authorization_sha256_hex)?,
        )?;
        let authorization =
            cec_core::cj::parse(&auth_raw, METADATA_MAX as usize).map_err(|_| Code::Malformed)?;
        if authorization["schema_version"] != profile::AUTHORIZATION_SCHEMA
            || authorization["run_root"].as_str() != root.to_str()
            || authorization["source_commit"] != manifest.source_commit
            || id_value(&authorization["local_profile_hex"])? != profile::profile()
        {
            return Err(Code::WrongProfile);
        }
        let context = NetworkContext {
            network: id_value(&authorization["network_id_hex"])?,
            configuration: id_value(&authorization["config_hash_hex"])?,
            profile: id_value(&authorization["proof_profile_id_hex"])?,
            genesis: id_value(&authorization["genesis_hash_hex"])?,
        };

        let config_path = slot.join("node.json");
        let (config_pin, _) = read_pinned(
            &config_path,
            METADATA_MAX,
            id(&manifest.node_config_sha256_hex)?,
        )?;
        let config = runtime::read_config(&config_path)?;
        config_pin.check()?;
        let genesis = native_config.join("genesis.json");
        let observer = bin.join("helper");
        if config.dpos_b07_local_service
            || config.dpos_b08_local_service
            || config.dpos_operational_entry
            || config.selected_financial_history()?.is_some()
            || config.private_api_unix.is_some()
            || config.pndr_local_authorization.as_ref() != Some(&auth_path)
            || config.engine_genesis != genesis
            || config.native_observer != observer
            || config.profile_dir != profile_dir
            || config.database != database
            || config.identity != identity
            || config.transport_key != slot.join("transport.key")
            || config.metrics_token != slot.join("metrics.token")
            || config.anchor_sync.guard_directory != guard
            || id(&config.config_hash_hex)? != context.configuration
            || config.engine_genesis_sha256_hex != authorization["engine_genesis_sha256_hex"]
            || config.anchor_sync.run_id != authorization["run_id"]
        {
            return Err(Code::WrongProfile);
        }
        let nodes = authorization["nodes"].as_array().ok_or(Code::Malformed)?;
        let mut fixture_rpc = [config.engine_rpc; 6];
        if nodes.len() != fixture_rpc.len() {
            return Err(Code::WrongProfile);
        }
        for (node, address) in nodes.iter().zip(&mut fixture_rpc) {
            *address = loopback_endpoint(&node["engine_rpc"])?;
        }
        let selected = nodes.get(3).ok_or(Code::WrongProfile)?;
        if selected["engine_node_id"] != config.engine_node_id
            || selected["api_address"] != config.api_address.to_string()
            || selected["abci_address"] != config.abci_address.to_string()
            || selected["engine_rpc"] != config.engine_rpc.to_string()
        {
            return Err(Code::WrongProfile);
        }
        let financial_port: u16 = selected["transport_address"]
            .as_str()
            .and_then(|address| address.strip_prefix("/ip4/127.0.0.1/tcp/"))
            .and_then(|port| port.parse().ok())
            .filter(|port| *port != 0)
            .ok_or(Code::WrongNetwork)?;
        let endpoints = [
            config.abci_address,
            config.api_address,
            config.engine_rpc,
            loopback_endpoint(&selected["engine_p2p_address"])?,
            ([127, 0, 0, 1], financial_port).into(),
        ];
        let native_config_path = native_config.join("config.toml");
        if selected["engine_config_path"].as_str() != native_config_path.to_str() {
            return Err(Code::WrongProfile);
        }
        let native_config_sha256 = id_value(&selected["engine_config_sha256_hex"])?;
        let (native_config_pin, _) =
            read_pinned(&native_config_path, METADATA_MAX, native_config_sha256)?;
        let (genesis_pin, _) = read_pinned(
            &genesis,
            METADATA_MAX,
            id(&config.engine_genesis_sha256_hex)?,
        )?;
        let mut files = vec![
            manifest_pin,
            auth_pin,
            config_pin,
            native_config_pin,
            genesis_pin,
        ];
        for (role, authorization_key, digest) in [
            ("node", "node_sha256_hex", &manifest.roles.node),
            ("guard", "guard_sha256_hex", &manifest.roles.guard),
            ("engine", "engine_sha256_hex", &manifest.roles.engine),
            ("helper", "observer_sha256_hex", &manifest.roles.helper),
        ] {
            if authorization["native_artifacts"][authorization_key] != *digest {
                return Err(Code::WrongNetwork);
            }
            files.push(executable_pin(&bin.join(role), id(digest)?)?);
        }
        // The native preflight authenticates this profile material against
        // genesis and its ordinary compiled proof/lock identities.
        for file in [
            "initialization-trust.json",
            "nam-parameters.bin",
            "nam-verifier.bin",
            "Cargo.lock",
        ] {
            let path = profile_dir.join(file);
            files.push(FilePin(path.clone(), Stamp::from(&private_file(&path)?)));
        }
        let minimum_available_bytes = authorization["execution"]["min_free_bytes"]
            .as_u64()
            .filter(|floor| *floor > 0)
            .ok_or(Code::WrongProfile)?
            .max(config.minimum_free_disk_bytes);
        let minimum_available_inodes = authorization["execution"]["min_free_inodes"]
            .as_u64()
            .filter(|floor| *floor > 0)
            .ok_or(Code::WrongProfile)?;

        let signer = match (
            fixture != Fixture::S10,
            manifest.signer_public_key_hex,
            manifest.signer_key_file_sha256_hex,
            manifest.initial_journal_sha256_hex,
            manifest.initial_file_pv_sha256_hex,
        ) {
            (true, Some(public_key), Some(key_sha), Some(journal_sha), Some(state_sha)) => {
                let public_key = id(&public_key)?;
                if id_value(&selected["comet_public_key_hex"])? != public_key {
                    return Err(Code::WrongNetwork);
                }
                let key_path = native_config.join("priv_validator_key.json");
                // Hash the private key file without interpreting or projecting its contents.
                let key = hashed_file(&key_path, id(&key_sha)?, 4096, true)?;
                let journal = guard.join("journal.bin");
                let (journal_pin, initial) =
                    read_pinned(&journal, METADATA_MAX, id(&journal_sha)?)?;
                let created = journal_create_record(&initial)?;
                let identity = &created["data"];
                if identity["public_key"] != hex::encode(public_key)
                    || identity["key_sha256"] != key_sha
                    || identity["node_id"] != config.engine_node_id
                    || identity["home"].as_str() != slot.join("engine").to_str()
                    || identity["guard_directory"].as_str() != guard.to_str()
                {
                    return Err(Code::WrongNetwork);
                }
                let file_pv = hashed_file(
                    &slot.join("engine/data/priv_validator_state.json"),
                    id(&state_sha)?,
                    4096,
                    true,
                )?;
                let owner_lock = guard.join("owner.lock");
                let owner_lock_meta = private_file(&owner_lock)?;
                if owner_lock_meta.nlink() != 1 || public_key == [0; 32] {
                    return Err(Code::LocalAuthRequired);
                }
                files.push(key);
                Some(SignerPins {
                    public_key,
                    journal_identity: journal_pin.1.identity,
                    initial_history: [journal_pin, file_pv],
                    owner_lock: FilePin(owner_lock, Stamp::from(&owner_lock_meta)),
                })
            }
            (false, None, None, None, None) => None,
            _ => return Err(Code::WrongProfile),
        };
        let cache = if signer.is_none() {
            let cache = slot.join("s10-disposable-cache");
            let cache_id = Identity::from(&private_directory(&cache)?);
            let (owner_pin, _) =
                read_pinned(&cache.join("owner"), 4096, Sha256::digest(CACHE_TAG).into())?;
            let payload = cache.join("component.cache");
            let (payload_pin, _) =
                read_pinned(&payload, 4096, Sha256::digest(CACHE_COMPONENT).into())?;
            if payload_pin.1.identity.device != cache_id.device {
                return Err(Code::WrongProfile);
            }

            Some((cache, cache_id, owner_pin, payload_pin))
        } else {
            None
        };
        let selected = Self {
            root: root.to_path_buf(),
            slot,
            config,
            digest: expected_manifest_sha,
            authorization_sha256: manifest.authorization_sha256_hex,
            genesis_artifact: id_value(&authorization["genesis_artifact_hex"])?,
            source_commit: manifest.source_commit,
            roles: manifest.roles,
            native_config_sha256,
            minimum_available_bytes,
            minimum_available_inodes,
            endpoints,
            fixture_rpc,
            context,
            directories,
            files,
            cache,
            signer,
            fixture,
        };
        selected.check()?;
        Ok(selected)
    }

    pub fn context(&self) -> NetworkContext {
        self.context
    }

    pub(super) fn is_s12(&self) -> bool {
        self.fixture == Fixture::S12
    }

    pub fn disjoint_from(&self, path: &Path) -> Result<bool> {
        let other = path.canonicalize().map_err(|_| Code::StorageFailure)?;
        Ok(!self.root.starts_with(&other) && !other.starts_with(&self.root))
    }

    pub(super) fn signer_public_key(&self) -> Option<Id> {
        self.signer.as_ref().map(|value| value.public_key)
    }

    pub(super) fn check_initial_signer(&self) -> Result<()> {
        if let Some(signer) = &self.signer {
            signer.initial_history.iter().try_for_each(FilePin::check)?;
        }
        Ok(())
    }

    pub(super) fn check_guard_image(&self, pid: u32) -> Result<()> {
        let path = self.root.join("bin/guard");
        let pin = self
            .files
            .iter()
            .find(|pin| pin.0 == path)
            .ok_or(Code::WrongProfile)?;
        let image = fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| Code::Unavailable)?;
        if Stamp::from(&image) != pin.1 {
            return Err(Code::WrongNetwork);
        }
        Ok(())
    }

    pub(super) fn check(&self) -> Result<()> {
        self.check_directory_identities()?;
        self.files.iter().try_for_each(FilePin::check)?;
        if let Some(signer) = &self.signer {
            signer.owner_lock.check()?;
            let journal = private_file(&self.slot.join("guard/journal.bin"))?;
            if journal.nlink() != 1 || Identity::from(&journal) != signer.journal_identity {
                return Err(Code::RecoveryGuarded);
            }
        }
        Ok(())
    }

    pub(super) fn check_directory_identities(&self) -> Result<()> {
        for (path, expected) in &self.directories {
            if Identity::from(&private_directory(path)?) != *expected {
                return Err(Code::WrongNetwork);
            }
        }
        Ok(())
    }

    pub(super) fn check_cache(&self) -> Result<()> {
        let (directory, expected, owner, payload) =
            self.cache.as_ref().ok_or(Code::WrongProfile)?;
        if Identity::from(&private_directory(directory)?) != *expected {
            return Err(Code::WrongNetwork);
        }
        owner.check()?;
        payload.check()
    }

    pub(super) fn remove_cache_file(&self) -> Result<()> {
        use rustix::fs::{AtFlags, Mode, OFlags, open, unlinkat};
        self.check_cache()?;
        let (directory, expected, owner, payload) =
            self.cache.as_ref().ok_or(Code::WrongProfile)?;
        let opened = File::from(
            open(
                directory,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Code::StorageFailure)?,
        );
        if Identity::from(&opened.metadata().map_err(|_| Code::StorageFailure)?) != *expected {
            return Err(Code::WrongNetwork);
        }
        owner.check_at(&opened, "owner")?;
        payload.check_at(&opened, "component.cache")?;
        unlinkat(&opened, "component.cache", AtFlags::empty()).map_err(|_| Code::StorageFailure)?;
        opened.sync_all().map_err(|_| Code::StorageFailure)
    }

    pub(super) fn node_digest(&self) -> &str {
        &self.roles.node
    }
}

// Only the enrollment record from the independently pinned pristine journal
// is needed to tie the expected key file hash to its public key and paths.
fn journal_create_record(raw: &[u8]) -> Result<Value> {
    let prefix: [u8; 4] = raw
        .get(..4)
        .ok_or(Code::RecoveryGuarded)?
        .try_into()
        .map_err(|_| Code::RecoveryGuarded)?;
    let length = u32::from_be_bytes(prefix) as usize;
    let bytes = raw
        .get(4..)
        .and_then(|body| body.get(..length))
        .ok_or(Code::RecoveryGuarded)?;
    let create: Value = serde_json::from_slice(bytes).map_err(|_| Code::RecoveryGuarded)?;
    if create["sequence"].as_u64() != Some(1) || create["kind"] != "CREATE" {
        return Err(Code::RecoveryGuarded);
    }
    Ok(create)
}

fn id_value(v: &Value) -> Result<Id> {
    id(v.as_str().ok_or(Code::Malformed)?)
}

fn loopback_endpoint(value: &Value) -> Result<SocketAddr> {
    let address: SocketAddr = value
        .as_str()
        .ok_or(Code::Malformed)?
        .parse()
        .map_err(|_| Code::Malformed)?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(Code::WrongNetwork);
    }
    Ok(address)
}

pub(super) fn private_directory(path: &Path) -> Result<Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Code::StorageFailure)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o7777 != 0o700
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || path.canonicalize().map_err(|_| Code::StorageFailure)? != path
    {
        return Err(Code::LocalAuthRequired);
    }
    Ok(metadata)
}

pub(super) fn private_file(path: &Path) -> Result<Metadata> {
    let m = fs::symlink_metadata(path).map_err(|_| Code::StorageFailure)?;
    if !m.is_file()
        || m.mode() & 0o7077 != 0
        || m.uid() != rustix::process::geteuid().as_raw()
        || path.canonicalize().map_err(|_| Code::StorageFailure)? != path
    {
        return Err(Code::LocalAuthRequired);
    }
    Ok(m)
}

fn read_pinned(path: &Path, max: u64, digest: Id) -> Result<(FilePin, Vec<u8>)> {
    let meta = private_file(path)?;
    if meta.nlink() != 1 || meta.len() > max {
        return Err(Code::LocalAuthRequired);
    }
    let raw = runtime::private(path, max)?;
    let pin = FilePin(path.to_path_buf(), Stamp::from(&meta));
    pin.check()?;
    if Id::from(Sha256::digest(&raw)) != digest {
        return Err(Code::WrongNetwork);
    }
    Ok((pin, raw))
}

fn executable_pin(path: &Path, digest: Id) -> Result<FilePin> {
    if private_file(path)?.mode() & 0o7777 != 0o500 {
        return Err(Code::LocalAuthRequired);
    }
    // Immutable managed artifacts may share links to a frozen object. Custody
    // files need exclusively owned links.
    hashed_file(path, digest, EXECUTABLE_MAX, false)
}

fn hashed_file(path: &Path, digest: Id, max: u64, exclusive: bool) -> Result<FilePin> {
    let meta = private_file(path)?;
    if (exclusive && meta.nlink() != 1) || meta.len() == 0 || meta.len() > max {
        return Err(Code::LocalAuthRequired);
    }
    let file = File::open(path).map_err(|_| Code::StorageFailure)?;
    if Stamp::from(&file.metadata().map_err(|_| Code::StorageFailure)?) != Stamp::from(&meta) {
        return Err(Code::WrongNetwork);
    }
    let mut sha = Sha256::new();
    let size =
        io::copy(&mut file.take(meta.len() + 1), &mut sha).map_err(|_| Code::StorageFailure)?;
    let pin = FilePin(path.to_path_buf(), Stamp::from(&meta));
    pin.check()?;
    if size != meta.len() || Id::from(sha.finalize()) != digest {
        return Err(Code::WrongNetwork);
    }
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    struct OwnedDirectory(PathBuf);
    impl OwnedDirectory {
        fn create() -> Self {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let directory = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("cec-s10-pin-test-{}", hex::encode(nonce)));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            Self(directory)
        }

        fn private_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }
    impl Drop for OwnedDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn private_selection_refuses_links_public_modes_and_changed_bytes() {
        let directory = OwnedDirectory::create();
        let raw = b"owned fixture metadata";
        let path = directory.private_file("pin", raw);
        let digest = Sha256::digest(raw).into();
        let (pin, _) = read_pinned(&path, 4096, digest).unwrap();
        let alias = directory.0.join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(read_pinned(&path, 4096, digest).is_err());
        fs::remove_file(&alias).unwrap();
        symlink(&path, &alias).unwrap();
        assert!(private_file(&alias).is_err());
        fs::write(&path, b"changed fixture bytes").unwrap();
        assert!(pin.check().is_err());
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_directory(&directory.0).is_err());
    }

    #[test]
    fn cache_name_revalidation_uses_original_directory_fd_and_inode() {
        let directory = OwnedDirectory::create();
        let basename = "component.cache";
        let path = directory.private_file(basename, b"disposable cache");
        let pin = FilePin(path.clone(), Stamp::from(&private_file(&path).unwrap()));
        let opened = File::open(&directory.0).unwrap();
        pin.check_at(&opened, basename).unwrap();
        let backup = directory.0.join("original");
        fs::rename(&path, &backup).unwrap();
        let replacement = directory.private_file(basename, b"disposable cache");
        assert!(pin.check_at(&opened, basename).is_err());
        fs::remove_file(replacement).unwrap();
        symlink(&backup, &path).unwrap();
        assert!(pin.check_at(&opened, basename).is_err());
        assert!(backup.is_file());
    }
}
