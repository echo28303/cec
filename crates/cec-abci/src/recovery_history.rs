//! Bounded original public transcript DATA for the current protected archive.
//! Native replay, not this manifest or its delivery, establishes validity.
use crate::{
    joint_head::{Context, Error, Result},
    observer::BlockEvidence,
};
use cec_core::{Id, pndr_swaps_s08_extension::VerifiedOperationalExtension};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const TAG: &[u8] = b"CEC-PUBLIC-REPLAY-SOURCES-v1\0";
pub const MANIFEST_CAP: usize = 1024 * 1024;
pub const SOURCE_BYTES_CAP: u64 = 64 * 1024 * 1024;
// The greatest existing explicitly admitted local height; this is a refusal
// bound, not a change to any profile's independently checked height allowance.
pub const MAX_HEIGHT: u64 = cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT;
pub const MAX_OBJECTS: usize = 3 * MAX_HEIGHT as usize;
const NOFOLLOW: i32 = 0x20000;
const NONBLOCK: i32 = 0x800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Block = 1,
    Commit = 2,
    Validators = 3,
}
impl Kind {
    fn parse(n: u8) -> Result<Self> {
        match n {
            1 => Ok(Self::Block),
            2 => Ok(Self::Commit),
            3 => Ok(Self::Validators),
            _ => Err(Error::Codec),
        }
    }
    pub fn limit(self) -> u64 {
        match self {
            Self::Block => 48 * 1024 * 1024,
            Self::Commit => 4 * 1024 * 1024,
            Self::Validators => 1024 * 1024,
        }
    }
    pub fn file_name(self, height: u64) -> String {
        format!(
            "{}-{height}.json",
            match self {
                Self::Block => "block",
                Self::Commit => "commit",
                Self::Validators => "validators",
            }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub kind: Kind,
    pub height: u64,
    pub length: u64,
    pub sha256: Id,
}
impl Object {
    pub fn encode(&self) -> [u8; 49] {
        let mut raw = [0; 49];
        raw[0] = self.kind as u8;
        raw[1..9].copy_from_slice(&self.height.to_be_bytes());
        raw[9..17].copy_from_slice(&self.length.to_be_bytes());
        raw[17..].copy_from_slice(&self.sha256);
        raw
    }
    pub fn decode(raw: &[u8; 49]) -> Result<Self> {
        let value = Self {
            kind: Kind::parse(raw[0])?,
            height: u64::from_be_bytes(raw[1..9].try_into().map_err(|_| Error::Codec)?),
            length: u64::from_be_bytes(raw[9..17].try_into().map_err(|_| Error::Codec)?),
            sha256: raw[17..].try_into().map_err(|_| Error::Codec)?,
        };
        if value.height == 0
            || value.length == 0
            || value.length > value.kind.limit()
            || value.sha256 == [0; 32]
        {
            return Err(Error::Limit);
        }
        Ok(value)
    }
    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 != self.length || <Id>::from(Sha256::digest(bytes)) != self.sha256 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub context: Context,
    pub engine_genesis: Id,
    pub height: u64,
    pub evidence: Vec<u8>,
    pub objects: Vec<Object>,
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_extension(None)
    }
    pub fn validate_with_extension(
        &self,
        extension: Option<&VerifiedOperationalExtension>,
    ) -> Result<()> {
        let max_height = if let Some(extension) = extension {
            if !extension.matches_context(
                self.context.network,
                self.context.config,
                self.context.profile,
                self.context.genesis,
            ) || extension.engine_genesis_sha256() != self.engine_genesis
            {
                return Err(Error::Foreign);
            }
            extension.max_native_height()
        } else {
            MAX_HEIGHT
        };
        if self.height > max_height
            || self.evidence.len() > 4096
            || self.evidence.is_empty()
            || self.objects.len() as u64 > 3 * max_height
            || self.engine_genesis == [0; 32]
        {
            return Err(Error::Limit);
        }
        let root =
            cec_ledger::page_store::Root::decode(&self.evidence).map_err(|_| Error::Codec)?;
        if root.encode() != self.evidence || root.count() != self.height {
            return Err(Error::Corrupt);
        }
        let mut at = 0;
        let mut total = 0u64;
        let mut seen = BTreeSet::new();
        for height in 1..=self.height {
            for kind in [Kind::Block, Kind::Commit] {
                let item = self.objects.get(at).ok_or(Error::Corrupt)?;
                if item.kind != kind || item.height != height {
                    return Err(Error::Corrupt);
                }
                at += 1;
            }
            if self
                .objects
                .get(at)
                .is_some_and(|item| item.kind == Kind::Validators)
            {
                if self.objects[at].height != height + 1 {
                    return Err(Error::Corrupt);
                }
                at += 1;
            }
        }
        if at != self.objects.len() {
            return Err(Error::Corrupt);
        }
        for item in &self.objects {
            if Object::decode(&item.encode())? != *item || !seen.insert(item.sha256) {
                return Err(Error::Corrupt);
            }
            total = total.checked_add(item.length).ok_or(Error::Limit)?;
            if total > SOURCE_BYTES_CAP {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
    pub fn source_bytes(&self) -> Result<u64> {
        self.source_bytes_with_extension(None)
    }
    pub fn source_bytes_with_extension(
        &self,
        extension: Option<&VerifiedOperationalExtension>,
    ) -> Result<u64> {
        self.validate_with_extension(extension)?;
        self.objects.iter().try_fold(0u64, |sum, item| {
            sum.checked_add(item.length).ok_or(Error::Limit)
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_extension(None)
    }
    pub fn encode_with_extension(
        &self,
        extension: Option<&VerifiedOperationalExtension>,
    ) -> Result<Vec<u8>> {
        self.validate_with_extension(extension)?;
        let mut raw = TAG.to_vec();
        for id in [
            &self.context.network,
            &self.context.config,
            &self.context.profile,
            &self.context.genesis,
            &self.engine_genesis,
        ] {
            raw.extend(id);
        }
        raw.extend(self.height.to_be_bytes());
        raw.extend((self.evidence.len() as u32).to_be_bytes());
        raw.extend(&self.evidence);
        raw.extend((self.objects.len() as u32).to_be_bytes());
        for item in &self.objects {
            raw.extend(item.encode());
        }
        if raw.len() > MANIFEST_CAP {
            return Err(Error::Limit);
        }
        Ok(raw)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_extension(raw, None)
    }
    pub fn decode_with_extension(
        raw: &[u8],
        extension: Option<&VerifiedOperationalExtension>,
    ) -> Result<Self> {
        if raw.len() > MANIFEST_CAP {
            return Err(Error::Limit);
        }
        let mut r = Reader { raw, at: 0 };
        if r.take(TAG.len())? != TAG {
            return Err(Error::Codec);
        }
        let context = Context {
            network: r.array()?,
            config: r.array()?,
            profile: r.array()?,
            genesis: r.array()?,
        };
        let engine_genesis = r.array()?;
        let height = u64::from_be_bytes(r.array()?);
        let n = u32::from_be_bytes(r.array()?) as usize;
        if n > 4096 {
            return Err(Error::Limit);
        }
        let evidence = r.take(n)?.to_vec();
        let count = u32::from_be_bytes(r.array()?) as usize;
        if count as u64
            > 3 * extension.map_or(MAX_HEIGHT, |extension| extension.max_native_height())
        {
            return Err(Error::Limit);
        }
        // Check the complete fixed-width tail before allocating its vector.
        if r.raw.len().checked_sub(r.at) != count.checked_mul(49) {
            return Err(Error::Codec);
        }
        let mut objects = Vec::with_capacity(count);
        for _ in 0..count {
            objects.push(Object::decode(&r.array()?)?);
        }
        let value = Self {
            context,
            engine_genesis,
            height,
            evidence,
            objects,
        };
        value.validate_with_extension(extension)?;
        if value.encode_with_extension(extension)? != raw {
            return Err(Error::Codec);
        }
        Ok(value)
    }
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Limit)?;
        let out = self.raw.get(self.at..end).ok_or(Error::Codec)?;
        self.at = end;
        Ok(out)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Codec)
    }
}
fn controlled(cancel: &AtomicBool, deadline: Instant) -> Result<()> {
    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
        Err(Error::Stale)
    } else {
        Ok(())
    }
}
pub(crate) fn read_source(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)
        .map_err(|_| Error::Io)?;
    let before = file.metadata().map_err(|_| Error::Io)?;
    if !before.is_file() || before.len() == 0 || before.len() > cap {
        return Err(Error::Limit);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).map_err(|_| Error::Limit)?);
    (&mut file)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    let after = file.metadata().map_err(|_| Error::Io)?;
    if bytes.len() as u64 != before.len()
        || (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
        )
    {
        return Err(Error::Corrupt);
    }
    Ok(bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Io)
}
fn write_budgeted(
    path: &Path,
    bytes: &[u8],
    publication: &Option<cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    let permit = publication
        .as_ref()
        .map(|budget| {
            budget(
                path.parent().ok_or(())?,
                cec_ledger::page_store::PublicationGrowth {
                    bytes: bytes.len() as u64,
                    files: 1,
                    retained_bytes: i64::try_from(bytes.len()).map_err(|_| ())?,
                    retained_files: 1,
                    height: None,
                },
            )
        })
        .transpose()
        .map_err(|_| Error::Limit)?;
    write_new(path, bytes)?;
    if let Some(permit) = permit {
        permit
            .materialized(bytes.len() as i64, 1)
            .map_err(|_| Error::Limit)?;
        permit.published().map_err(|_| Error::Limit)?;
    }
    Ok(())
}

/// This owned snapshot is frozen BEFORE the native child sees it. Successful
/// native completion binds the exact objects; failed snapshots remain evidence.
pub(crate) struct Captured {
    pub(crate) directory: PathBuf,
    pub(crate) objects: Vec<(Object, PathBuf)>,
}
impl Captured {
    pub(crate) fn freeze(
        parent: &Path,
        source: &Path,
        first: u64,
        last: u64,
        cancel: &Arc<AtomicBool>,
        deadline: Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
    ) -> Result<Self> {
        Self::freeze_with_extension(
            parent,
            source,
            first,
            last,
            cancel,
            deadline,
            publication,
            None,
        )
    }
    pub(crate) fn freeze_with_extension(
        parent: &Path,
        source: &Path,
        first: u64,
        last: u64,
        cancel: &Arc<AtomicBool>,
        deadline: Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
        extension: Option<&VerifiedOperationalExtension>,
    ) -> Result<Self> {
        if last > extension.map_or(MAX_HEIGHT, |extension| extension.max_native_height())
            || first == 0
            || first > last.saturating_add(1)
            || !parent.is_absolute()
            || parent.canonicalize().map_err(|_| Error::Io)? != parent
            || source.canonicalize().map_err(|_| Error::Io)? != source
        {
            return Err(Error::Limit);
        }
        controlled(cancel, deadline)?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Io)?
            .as_nanos();
        let directory = parent.join(format!(
            ".original-public-source-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| Error::Io)?;
        let mut captured = Self {
            directory,
            objects: Vec::new(),
        };
        let mut total = 0u64;
        for height in first..=last {
            controlled(cancel, deadline)?;
            let block = read_source(
                &source.join(Kind::Block.file_name(height)),
                Kind::Block.limit(),
            )?;
            let value: serde_json::Value =
                serde_json::from_slice(&block).map_err(|_| Error::Codec)?;
            let result = value.get("result").unwrap_or(&value);
            let header = result.pointer("/block/header").ok_or(Error::Codec)?;
            let current = header
                .get("validators_hash")
                .and_then(|v| v.as_str())
                .ok_or(Error::Codec)?;
            let next = header
                .get("next_validators_hash")
                .and_then(|v| v.as_str())
                .ok_or(Error::Codec)?;
            let transition = current != next;
            let mut sources = vec![
                (Kind::Block, height, block),
                (
                    Kind::Commit,
                    height,
                    read_source(
                        &source.join(Kind::Commit.file_name(height)),
                        Kind::Commit.limit(),
                    )?,
                ),
            ];
            if transition {
                sources.push((
                    Kind::Validators,
                    height + 1,
                    read_source(
                        &source.join(Kind::Validators.file_name(height + 1)),
                        Kind::Validators.limit(),
                    )?,
                ));
            }
            for (kind, height, bytes) in sources {
                total = total.checked_add(bytes.len() as u64).ok_or(Error::Limit)?;
                if total > SOURCE_BYTES_CAP {
                    return Err(Error::Limit);
                }
                let item = Object {
                    kind,
                    height,
                    length: bytes.len() as u64,
                    sha256: Sha256::digest(&bytes).into(),
                };
                let path = captured.directory.join(kind.file_name(height));
                write_budgeted(&path, &bytes, &publication)?;
                captured.objects.push((item, path));
            }
        }
        File::open(&captured.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Io)?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Io)?;
        Ok(captured)
    }
    pub(crate) fn check_observed(&self, evidence: &[BlockEvidence]) -> Result<()> {
        let mut at = 0;
        for block in evidence {
            for (kind, expected) in [
                (Kind::Block, block.block_file_sha256),
                (Kind::Commit, block.commit_file_sha256),
            ] {
                let item = &self.objects.get(at).ok_or(Error::Corrupt)?.0;
                if item.kind != kind || item.height != block.height || item.sha256 != expected {
                    return Err(Error::Corrupt);
                }
                at += 1;
            }
            if self
                .objects
                .get(at)
                .is_some_and(|(item, _)| item.kind == Kind::Validators)
            {
                at += 1;
            }
        }
        if at != self.objects.len() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

/// Materialize only verified source DATA into an absent directory. A partial
/// directory remains unselected on error and cannot be mistaken for completion.
pub(crate) fn materialize(
    manifest: &Manifest,
    directory: &Path,
    cancel: &Arc<AtomicBool>,
    deadline: Instant,
    publication: Option<cec_ledger::page_store::PublicationBudget>,
    read: impl FnMut(&Object) -> Result<Vec<u8>>,
) -> Result<()> {
    materialize_with_extension(
        manifest,
        directory,
        cancel,
        deadline,
        publication,
        None,
        read,
    )
}
pub(crate) fn materialize_with_extension(
    manifest: &Manifest,
    directory: &Path,
    cancel: &Arc<AtomicBool>,
    deadline: Instant,
    publication: Option<cec_ledger::page_store::PublicationBudget>,
    extension: Option<&VerifiedOperationalExtension>,
    mut read: impl FnMut(&Object) -> Result<Vec<u8>>,
) -> Result<()> {
    manifest.validate_with_extension(extension)?;
    if !directory.is_absolute() {
        return Err(Error::Permissions);
    }
    controlled(cancel, deadline)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .map_err(|_| Error::Io)?;
    for item in &manifest.objects {
        controlled(cancel, deadline)?;
        let bytes = read(item)?;
        item.verify(&bytes)?;
        write_budgeted(
            &directory.join(item.kind.file_name(item.height)),
            &bytes,
            &publication,
        )?;
    }
    File::open(directory)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)?;
    File::open(directory.parent().ok_or(Error::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_ledger::page_store::{Budget, Change, Coverage, PageStore};
    use std::{collections::BTreeMap, time::Duration};
    fn directory() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "cec-r1-source-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        root.canonicalize().unwrap()
    }
    fn context() -> Context {
        Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        }
    }
    // Structural public DATA only. Genuine signature/power/evaluator validity
    // remains the existing native verifier's independent boundary.
    fn evidence(block: &[u8], commit: &[u8]) -> BlockEvidence {
        BlockEvidence {
            height: 1,
            consensus_time: None,
            block_hash: [5; 32],
            block_file_sha256: Sha256::digest(block).into(),
            commit_file_sha256: Sha256::digest(commit).into(),
            data_hash: [6; 32],
            validator_hash: [7; 32],
            result_hash: [8; 32],
            state_hash: [9; 32],
            resource_usage: [0; 7],
            fee_rates: vec![],
        }
    }
    fn evidence_root(path: &Path, item: &BlockEvidence) -> Vec<u8> {
        let c = context();
        let mut store = PageStore::open(
            path,
            [17; 32],
            cec_ledger::page_store::Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: c.genesis,
            },
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .unwrap();
        store
            .apply(
                &store.empty_root(),
                &[Change::Put(
                    1u64.to_be_bytes().to_vec(),
                    serde_json::to_vec(item).unwrap(),
                )],
                Budget::default(),
            )
            .unwrap()
            .encode()
    }
    fn source(root: &Path, transition: bool) -> (Vec<u8>, Vec<u8>) {
        let block = serde_json::to_vec(&serde_json::json!({"result":{"block":{"header":{"validators_hash":"AA","next_validators_hash":if transition {"BB"} else {"AA"}}}}})).unwrap();
        let commit =
            br#"{"result":{"canonical":false,"signed_header":{"signature":"structural-only"}}}"#
                .to_vec();
        write_new(&root.join("block-1.json"), &block).unwrap();
        write_new(&root.join("commit-1.json"), &commit).unwrap();
        (block, commit)
    }
    #[test]
    fn original_sources_round_trip_rebuilds_exact_root_despite_later_presentation() {
        let root = directory();
        let source_dir = root.join("rpc");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&source_dir)
            .unwrap();
        let (block, commit) = source(&source_dir, false);
        let observed = evidence(&block, &commit);
        let original = evidence_root(&root.join("original-tree"), &observed);
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(10);
        let frozen = Captured::freeze(&root, &source_dir, 1, 1, &cancel, deadline, None).unwrap();
        frozen.check_observed(&[observed]).unwrap();
        let manifest = Manifest {
            context: context(),
            engine_genesis: [11; 32],
            height: 1,
            evidence: original.clone(),
            objects: frozen
                .objects
                .iter()
                .map(|(item, _)| item.clone())
                .collect(),
        };
        let encoded = manifest.encode().unwrap();
        let decoded = Manifest::decode(&encoded).unwrap();
        assert_eq!(decoded, manifest);
        let objects: BTreeMap<_, _> = frozen
            .objects
            .iter()
            .map(|(item, path)| (item.sha256, read_source(path, item.kind.limit()).unwrap()))
            .collect();
        let later = String::from_utf8(commit.clone())
            .unwrap()
            .replace("false", "true")
            .into_bytes();
        assert!(manifest.objects[1].verify(&later).is_err());
        fs::remove_file(source_dir.join("commit-1.json")).unwrap();
        write_new(&source_dir.join("commit-1.json"), &later).unwrap();
        let restored = root.join("clean-recovery");
        materialize(&decoded, &restored, &cancel, deadline, None, |item| {
            objects.get(&item.sha256).cloned().ok_or(Error::Corrupt)
        })
        .unwrap();
        let rebuilt = evidence_root(
            &root.join("restored-tree"),
            &evidence(
                &fs::read(restored.join("block-1.json")).unwrap(),
                &fs::read(restored.join("commit-1.json")).unwrap(),
            ),
        );
        assert_eq!(rebuilt, original);
        assert_ne!(
            evidence_root(&root.join("later-tree"), &evidence(&block, &later)),
            original
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn operational_history_bound_requires_verified_original_context_and_preserves_legacy_bytes() {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_permit_bytes,
        };
        let extension =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let original = extension.original_context();
        let context = Context {
            network: original.network,
            config: original.config,
            profile: original.profile,
            genesis: original.genesis,
        };
        let root = directory();
        let pages = PageStore::open(
            &root.join("extended-evidence"),
            [29; 32],
            cec_ledger::page_store::Context {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: context.genesis,
            },
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .unwrap();
        // Manifest admission validates selection DATA, not page contents or
        // native signatures. Exercise its height envelope without rebuilding
        // thousands of unrelated COW pages; native replay owns authentication.
        let legacy = Manifest {
            context: context.clone(),
            engine_genesis: extension.engine_genesis_sha256(),
            height: 0,
            evidence: pages.empty_root().encode(),
            objects: vec![],
        };
        assert_eq!(
            legacy.encode().unwrap(),
            legacy.encode_with_extension(Some(&extension)).unwrap()
        );
        let height = extension.max_native_height();
        let mut root_data: serde_json::Value = serde_json::from_slice(&legacy.evidence).unwrap();
        root_data["generation"] = 1.into();
        root_data["index"] = serde_json::json!({
            "hash":hex::encode([37;32]), "min":hex::encode(1u64.to_be_bytes()),
            "max":hex::encode(height.to_be_bytes()), "count":height, "depth":2
        });
        let evidence = serde_json::to_vec(&root_data).unwrap();
        assert_eq!(
            cec_ledger::page_store::Root::decode(&evidence)
                .unwrap()
                .count(),
            height
        );
        let objects = (1..=height)
            .flat_map(|n| {
                [Kind::Block, Kind::Commit].map(move |kind| {
                    let raw = [vec![kind as u8], n.to_be_bytes().to_vec()].concat();
                    Object {
                        kind,
                        height: n,
                        length: raw.len() as u64,
                        sha256: Sha256::digest(&raw).into(),
                    }
                })
            })
            .collect::<Vec<_>>();
        let manifest = Manifest {
            context,
            engine_genesis: extension.engine_genesis_sha256(),
            height,
            evidence,
            objects,
        };
        assert_eq!(manifest.validate(), Err(Error::Limit));
        let encoded = manifest.encode_with_extension(Some(&extension)).unwrap();
        assert_eq!(Manifest::decode(&encoded), Err(Error::Limit));
        assert_eq!(
            Manifest::decode_with_extension(&encoded, Some(&extension)).unwrap(),
            manifest
        );
        assert_eq!(
            manifest
                .source_bytes_with_extension(Some(&extension))
                .unwrap(),
            2 * height * 9
        );
        let mut crossed = manifest.clone();
        crossed.context.config[0] ^= 1;
        assert_eq!(
            crossed.validate_with_extension(Some(&extension)),
            Err(Error::Foreign)
        );
        crossed = manifest.clone();
        crossed.engine_genesis[0] ^= 1;
        assert_eq!(
            crossed.validate_with_extension(Some(&extension)),
            Err(Error::Foreign)
        );
        crossed = manifest.clone();
        crossed.height += 1;
        assert_eq!(
            crossed.validate_with_extension(Some(&extension)),
            Err(Error::Limit)
        );
        let sources = root.join("sources");
        fs::DirBuilder::new().mode(0o700).create(&sources).unwrap();
        let block = serde_json::to_vec(&serde_json::json!({"result":{"block":{"header":{
            "validators_hash":"AA", "next_validators_hash":"AA"
        }}}}))
        .unwrap();
        write_new(&sources.join(Kind::Block.file_name(height)), &block).unwrap();
        write_new(
            &sources.join(Kind::Commit.file_name(height)),
            b"structural commit DATA",
        )
        .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(matches!(
            Captured::freeze(&root, &sources, height, height, &cancel, deadline, None),
            Err(Error::Limit)
        ));
        let frozen = Captured::freeze_with_extension(
            &root,
            &sources,
            height,
            height,
            &cancel,
            deadline,
            None,
            Some(&extension),
        )
        .unwrap();
        assert_eq!(frozen.objects.len(), 2);
        assert!(matches!(
            Captured::freeze_with_extension(
                &root,
                &sources,
                height + 1,
                height + 1,
                &cancel,
                deadline,
                None,
                Some(&extension)
            ),
            Err(Error::Limit)
        ));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn manifest_missing_truncated_tampered_reordered_and_over_limit_refuse() {
        let root = directory();
        let source_dir = root.join("rpc");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&source_dir)
            .unwrap();
        let (block, commit) = source(&source_dir, false);
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(10);
        let frozen = Captured::freeze(&root, &source_dir, 1, 1, &cancel, deadline, None).unwrap();
        let manifest = Manifest {
            context: context(),
            engine_genesis: [11; 32],
            height: 1,
            evidence: evidence_root(&root.join("tree"), &evidence(&block, &commit)),
            objects: frozen.objects.iter().map(|(i, _)| i.clone()).collect(),
        };
        let raw = manifest.encode().unwrap();
        for n in [0, 1, raw.len() - 1] {
            assert!(Manifest::decode(&raw[..n]).is_err());
        }
        let mut bad = raw.clone();
        bad[0] ^= 1;
        assert!(Manifest::decode(&bad).is_err());
        for change in 0..5 {
            let mut bad = manifest.clone();
            match change {
                0 => {
                    bad.objects.pop();
                }
                1 => bad.objects.swap(0, 1),
                2 => bad.objects[0].height = 2,
                3 => bad.objects[0].length = Kind::Block.limit() + 1,
                _ => bad.height = MAX_HEIGHT + 1,
            }
            assert!(bad.validate().is_err());
        }
        let mut bad = manifest.clone();
        bad.objects[0].sha256 = bad.objects[1].sha256;
        assert!(bad.validate().is_err());
        let c = context();
        let mut pages = PageStore::open(
            &root.join("aggregate-bound"),
            [19; 32],
            cec_ledger::page_store::Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: c.genesis,
            },
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .unwrap();
        let root2 = pages
            .apply(
                &pages.empty_root(),
                &[
                    Change::Put(1u64.to_be_bytes().to_vec(), vec![1]),
                    Change::Put(2u64.to_be_bytes().to_vec(), vec![2]),
                ],
                Budget::default(),
            )
            .unwrap();
        let mut aggregate = manifest.clone();
        aggregate.height = 2;
        aggregate.evidence = root2.encode();
        aggregate.objects = vec![
            Object {
                kind: Kind::Block,
                height: 1,
                length: Kind::Block.limit(),
                sha256: [1; 32],
            },
            Object {
                kind: Kind::Commit,
                height: 1,
                length: Kind::Commit.limit(),
                sha256: [2; 32],
            },
            Object {
                kind: Kind::Block,
                height: 2,
                length: Kind::Block.limit(),
                sha256: [3; 32],
            },
            Object {
                kind: Kind::Commit,
                height: 2,
                length: Kind::Commit.limit(),
                sha256: [4; 32],
            },
        ];
        assert_eq!(aggregate.validate(), Err(Error::Limit));
        let mut missing = objects(&frozen);
        missing.remove(&manifest.objects[1].sha256);
        assert!(
            materialize(
                &manifest,
                &root.join("partial-missing"),
                &cancel,
                deadline,
                None,
                |i| missing.get(&i.sha256).cloned().ok_or(Error::Corrupt)
            )
            .is_err()
        );
        let mut truncated = objects(&frozen);
        truncated
            .get_mut(&manifest.objects[1].sha256)
            .unwrap()
            .pop();
        assert!(
            materialize(
                &manifest,
                &root.join("partial-truncated"),
                &cancel,
                deadline,
                None,
                |i| truncated.get(&i.sha256).cloned().ok_or(Error::Corrupt)
            )
            .is_err()
        );
        assert!(root.join("partial-missing/block-1.json").exists());
        assert!(!root.join("partial-missing/commit-1.json").exists());
        let denied = root.join("budget-denied");
        let publication: cec_ledger::page_store::PublicationBudget = Arc::new(|_, growth| {
            assert!(growth.bytes > 0);
            Err(())
        });
        assert_eq!(
            materialize(
                &manifest,
                &denied,
                &cancel,
                deadline,
                Some(publication),
                |i| objects(&frozen)
                    .get(&i.sha256)
                    .cloned()
                    .ok_or(Error::Corrupt)
            ),
            Err(Error::Limit)
        );
        assert!(fs::read_dir(&denied).unwrap().next().is_none());
        fs::remove_dir_all(root).unwrap();
    }
    fn objects(captured: &Captured) -> BTreeMap<Id, Vec<u8>> {
        captured
            .objects
            .iter()
            .map(|(i, p)| (i.sha256, read_source(p, i.kind.limit()).unwrap()))
            .collect()
    }
    #[test]
    fn transition_dependency_and_cancel_refuse_before_completed_capture() {
        let root = directory();
        let source_dir = root.join("rpc");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&source_dir)
            .unwrap();
        source(&source_dir, true);
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(Captured::freeze(&root, &source_dir, 1, 1, &cancel, deadline, None).is_err());
        write_new(
            &source_dir.join("validators-2.json"),
            b"public-validator-DATA",
        )
        .unwrap();
        let captured = Captured::freeze(&root, &source_dir, 1, 1, &cancel, deadline, None).unwrap();
        assert_eq!(captured.objects.len(), 3);
        assert_eq!(captured.objects[2].0.kind, Kind::Validators);
        assert_eq!(captured.objects[2].0.height, 2);
        cancel.store(true, Ordering::Release);
        assert!(Captured::freeze(&root, &source_dir, 1, 1, &cancel, deadline, None).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
