//! Exact private S10 fixture selection. The caller supplies the separately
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

pub struct Selection {
    pub(super) root: PathBuf,
    pub(super) slot: PathBuf,
    pub(super) config: Config,
    pub(super) digest: Id,
    pub(super) authorization_sha256: String,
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
    cache: (PathBuf, Identity, FilePin, FilePin),
}

impl Selection {
    pub fn read(root: &Path, expected_manifest_sha: Id) -> Result<Self> {
        if !profile::checked_run_root(root)
            || !root
                .file_name()
                .and_then(|p| p.to_str())
                .is_some_and(|name| {
                    name.len() <= 64
                        && name.starts_with("s10-")
                        && name.len() > 4
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
        {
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

        let (manifest_pin, raw) =
            read_pinned(&root.join("s10-operator.json"), 4096, expected_manifest_sha)?;
        let manifest: Manifest = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
        if manifest.schema != "cec-s10-local-node-selection-v1"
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

        let cache = slot.join("s10-disposable-cache");
        let cache_id = Identity::from(&private_directory(&cache)?);
        let (owner_pin, _) =
            read_pinned(&cache.join("owner"), 4096, Sha256::digest(CACHE_TAG).into())?;
        let payload = cache.join("component.cache");
        let (payload_pin, _) = read_pinned(&payload, 4096, Sha256::digest(CACHE_COMPONENT).into())?;
        if payload_pin.1.identity.device != cache_id.device {
            return Err(Code::WrongProfile);
        }

        let selected = Self {
            root: root.to_path_buf(),
            slot,
            config,
            digest: expected_manifest_sha,
            authorization_sha256: manifest.authorization_sha256_hex,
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
            cache: (cache, cache_id, owner_pin, payload_pin),
        };
        selected.check()?;
        Ok(selected)
    }

    pub fn context(&self) -> NetworkContext {
        self.context
    }

    pub fn disjoint_from(&self, path: &Path) -> Result<bool> {
        let other = path.canonicalize().map_err(|_| Code::StorageFailure)?;
        Ok(!self.root.starts_with(&other) && !other.starts_with(&self.root))
    }

    pub(super) fn check(&self) -> Result<()> {
        self.check_directory_identities()?;
        self.files.iter().try_for_each(FilePin::check)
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
        let (directory, expected, owner, payload) = &self.cache;
        if Identity::from(&private_directory(directory)?) != *expected {
            return Err(Code::WrongNetwork);
        }
        owner.check()?;
        payload.check()
    }

    pub(super) fn remove_cache_file(&self) -> Result<()> {
        use rustix::fs::{AtFlags, Mode, OFlags, open, unlinkat};
        self.check_cache()?;
        let (directory, expected, owner, payload) = &self.cache;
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
    let meta = private_file(path)?;
    if meta.mode() & 0o7777 != 0o500 || meta.len() == 0 || meta.len() > EXECUTABLE_MAX {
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
