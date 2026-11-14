//! Fresh DIAG6 protected-publication component.
//!
//! The standalone mailbox bridge owns real Store databases, funded object
//! admission/protection and five-record provider publication. Only transport is
//! substituted. This fixture's age envelope is deliberately not the coordinator
//! recovery codec; no portable recovery/current retained service claim is made.
//! Both archive children still run the normal complete native wallet audit.
use crate::{Result, WalletError, wallet_store::WalletStore, wallet_v2::WalletV2};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    pndr_publication::{
        self as publication, Authority, Floor, Observation, Publication, Transport,
    },
};
use cec_core::pndr_publication::{Capacity, Id, NativeBinding, Pair};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_BRIDGE: usize = 72 * 1024 * 1024;
fn publication_error(_: publication::Error) -> WalletError {
    WalletError::RecoveryGuarded
}
fn publication_stage<T>(stage: &'static str, result: publication::Result<T>) -> Result<T> {
    result.map_err(|error| {
        eprintln!("DIAG6_PUBLICATION_STAGE stage={stage} class={error:?}");
        publication_error(error)
    })
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> publication::Result<()> {
    out.extend(
        u32::try_from(bytes.len())
            .map_err(|_| publication::Error::Protocol)?
            .to_be_bytes(),
    );
    out.extend(bytes);
    Ok(())
}
struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> publication::Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(publication::Error::Protocol);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> publication::Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn bytes(&mut self) -> publication::Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n)
    }
    fn end(self) -> publication::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(publication::Error::Protocol)
        }
    }
}
fn read_frame(input: &mut impl Read) -> publication::Result<Vec<u8>> {
    let mut n = [0; 8];
    input
        .read_exact(&mut n)
        .map_err(|_| publication::Error::Unavailable)?;
    let n = u64::from_be_bytes(n);
    if n > MAX_BRIDGE as u64 {
        return Err(publication::Error::Protocol);
    }
    let mut raw = vec![0; n as usize];
    input
        .read_exact(&mut raw)
        .map_err(|_| publication::Error::Unavailable)?;
    Ok(raw)
}
struct Bridge {
    child: Child,
    input: ChildStdin,
    output: ChildStdout,
    stopped: bool,
}
impl Bridge {
    fn send_raw(&mut self, raw: &[u8]) -> publication::Result<Vec<u8>> {
        if self.stopped || raw.len() > MAX_BRIDGE {
            return Err(publication::Error::Unavailable);
        }
        self.input
            .write_all(&(raw.len() as u64).to_be_bytes())
            .and_then(|_| self.input.write_all(raw))
            .and_then(|_| self.input.flush())
            .map_err(|_| publication::Error::Unavailable)?;
        read_frame(&mut self.output)
    }
    fn command(&mut self, raw: &[u8]) -> publication::Result<Vec<u8>> {
        let mut result = self.send_raw(raw)?;
        if result.first() != Some(&0) {
            return Err(match result.get(1) {
                Some(2) => publication::Error::Protocol,
                Some(3) => publication::Error::Fork,
                Some(4 | 5 | 7) => publication::Error::Unavailable,
                Some(8) => publication::Error::UnknownDecision,
                Some(9) => publication::Error::Stale,
                _ => publication::Error::Guarded,
            });
        }
        result.remove(0);
        Ok(result)
    }
    fn shutdown(&mut self) -> publication::Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.command(&[255])?;
        self.stopped = true;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match self.child.try_wait().map_err(|_| publication::Error::Io)? {
                Some(status) => {
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(publication::Error::Guarded)
                    };
                }
                None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Err(publication::Error::Guarded);
                }
            }
        }
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
struct FixtureTransport {
    bridge: Mutex<Bridge>,
    identity: age::x25519::Identity,
    timing: Mutex<Vec<(&'static str, u128)>>,
}
impl FixtureTransport {
    fn seal(&self, plain: &[u8]) -> publication::Result<Vec<u8>> {
        let recipient = self.identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|_| publication::Error::Protocol)?;
        let mut cipher = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut cipher)
            .map_err(|_| publication::Error::Io)?;
        writer
            .write_all(plain)
            .map_err(|_| publication::Error::Io)?;
        writer.finish().map_err(|_| publication::Error::Io)?;
        let reopened = cec_swap_core::private_io::decrypt(&self.identity, &cipher, MAX_BRIDGE)
            .map_err(|_| publication::Error::Guarded)?;
        if reopened.as_slice() != plain {
            return Err(publication::Error::Guarded);
        }
        Ok(cipher)
    }
    fn parse_publication(raw: &[u8]) -> publication::Result<Publication> {
        let mut input = Input(raw);
        let statement = input.bytes()?.to_vec();
        let mut records = Vec::new();
        for _ in 0..5 {
            records.push(input.bytes()?.to_vec());
        }
        input.end()?;
        Ok(Publication {
            statement,
            records: records
                .try_into()
                .map_err(|_| publication::Error::Protocol)?,
        })
    }
    fn timed_command(&self, label: &'static str, raw: &[u8]) -> publication::Result<Vec<u8>> {
        let start = Instant::now();
        let result = self
            .bridge
            .lock()
            .map_err(|_| publication::Error::Guarded)?
            .command(raw);
        self.timing
            .lock()
            .map_err(|_| publication::Error::Guarded)?
            .push((label, start.elapsed().as_micros()));
        result
    }
}
impl Transport for FixtureTransport {
    fn check_archive_admission(&self, archive: u64, descriptor: usize) -> publication::Result<()> {
        if archive == 0
            || archive > cec_abci::pndr_transport::ArchiveCodec::S28LocalV1.raw_archive_limit()
            || descriptor == 0
            || descriptor > 24_576
        {
            Err(publication::Error::Protocol)
        } else {
            Ok(())
        }
    }
    fn observe(&self, challenge: Id, floors: [Floor; 2]) -> [publication::Result<Observation>; 2] {
        let mut request = vec![2];
        request.extend(challenge);
        for floor in floors {
            request.extend(floor.revision.to_be_bytes());
            request.extend(floor.cut);
        }
        let result = (|| {
            let raw = self.timed_command("provider_observe", &request)?;
            let mut input = Input(&raw);
            let mut rows = Vec::new();
            for _ in 0..2 {
                let snapshot = input.bytes()?.to_vec();
                let n = input.u32()?;
                if n > 512 {
                    return Err(publication::Error::Protocol);
                }
                let mut suffix = Vec::new();
                for _ in 0..n {
                    suffix.push(input.bytes()?.to_vec())
                }
                rows.push(Observation { snapshot, suffix });
            }
            input.end()?;
            Ok(rows)
        })();
        match result {
            Ok(rows) => {
                let mut i = rows.into_iter();
                [Ok(i.next().unwrap()), Ok(i.next().unwrap())]
            }
            Err(e) => [Err(e), Err(e)],
        }
    }
    fn current_publication(&self) -> publication::Result<Publication> {
        Self::parse_publication(&self.timed_command("provider_current", &[3])?)
    }
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> publication::Result<Publication> {
        self.check_archive_admission(archive.len() as u64, descriptor.len())?;
        let start = Instant::now();
        let mut plain = Zeroizing::new(Vec::new());
        blob(&mut plain, descriptor)?;
        plain.extend((archive.len() as u64).to_be_bytes());
        plain.extend(archive);
        let sealed = self.seal(&plain)?;
        let capsule = self.seal(&candidate.encode())?;
        let control = self.seal(
            &[
                b"CEC-DIAG6-TRANSPORT-INTENT-v1\n".as_slice(),
                &candidate.encode(),
            ]
            .concat(),
        )?;
        let mut chunks = vec![capsule];
        chunks.extend(sealed.chunks(1024 * 1024).map(<[u8]>::to_vec));
        chunks.push(control);
        if chunks.len() > 128 {
            return Err(publication::Error::Protocol);
        }
        self.timing
            .lock()
            .map_err(|_| publication::Error::Guarded)?
            .push(("fixture_age_seal_roundtrip", start.elapsed().as_micros()));
        let mut request = vec![4];
        request.extend(candidate.encode());
        request.extend((chunks.len() as u32).to_be_bytes());
        for chunk in chunks {
            blob(&mut request, &chunk)?;
        }
        Self::parse_publication(&self.timed_command("provider_publish", &request)?)
    }
}

pub(super) struct PublicationFixture {
    authority: Arc<Authority>,
    transport: Arc<FixtureTransport>,
    root: PathBuf,
    original: [u8; 160],
}
impl PublicationFixture {
    /// `root` must be a newly allocated private directory in the disposable
    /// component. Executables are immutable current component builds, never
    /// original service processes, writable artifacts or original signer state.
    pub(super) fn attach(
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        root: &Path,
        provider_executable: &Path,
        provider_sha256: Id,
        archive_verifier: &Path,
        archive_sha256: Id,
        supplemental_verifier: &Path,
        supplemental_sha256: Id,
    ) -> Result<Self> {
        let head = wallet.store.joint_head()?;
        let context = head.expected_context();
        let wallet_id = head.wallet_identity().map_err(|_| WalletError::History)?;
        let mut original = [0; 160];
        for (i, id) in [
            context.network,
            context.config,
            context.profile,
            context.genesis,
            wallet_id,
        ]
        .iter()
        .enumerate()
        {
            original[i * 32..(i + 1) * 32].copy_from_slice(id)
        }
        let metadata = fs::symlink_metadata(provider_executable).map_err(|_| WalletError::Io)?;
        if !metadata.is_file()
            || metadata.mode() & 0o777 != 0o500
            || metadata.uid() != unsafe { libc::geteuid() }
            || provider_executable
                .canonicalize()
                .map_err(|_| WalletError::Io)?
                != provider_executable
        {
            return Err(WalletError::Permissions);
        }
        if <[u8; 32]>::from(Sha256::digest(
            fs::read(provider_executable).map_err(|_| WalletError::Io)?,
        )) != provider_sha256
        {
            return Err(WalletError::Artifact);
        }
        private_dir(root)?;
        let provider_root = root.join("provider-pair");
        private_dir(&provider_root)?;
        let stderr = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(root.join("provider.stderr"))
            .map_err(|_| WalletError::Io)?;
        let mut child = Command::new(provider_executable)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .map_err(|_| WalletError::Io)?;
        let input = child.stdin.take().ok_or(WalletError::Io)?;
        let output = child.stdout.take().ok_or(WalletError::Io)?;
        let mut bridge = Bridge {
            child,
            input,
            output,
            stopped: false,
        };
        let mut init = vec![1];
        blob(&mut init, provider_root.as_os_str().as_encoded_bytes()).map_err(publication_error)?;
        init.extend(original);
        let pair = Pair::parse(&bridge.send_raw(&init).map_err(publication_error)?)
            .map_err(|_| WalletError::Artifact)?;
        if pair.original != original || pair.capacity != Capacity::S28LocalV1 {
            return Err(WalletError::Artifact);
        }
        let transport = Arc::new(FixtureTransport {
            bridge: Mutex::new(bridge),
            identity: age::x25519::Identity::generate(),
            timing: Mutex::new(Vec::new()),
        });
        let primary = root.join("archive-primary");
        let supplemental = root.join("archive-supplemental");
        private_dir(&primary)?;
        private_dir(&supplemental)?;
        let verifier = publication_stage(
            "PIN_PRIMARY",
            cec_abci::pndr_archive::Verifier::pin(archive_verifier, archive_sha256, &primary, 60),
        )?;
        let extra = publication_stage(
            "PIN_SUPPLEMENTAL",
            cec_abci::pndr_archive::Verifier::pin(
                supplemental_verifier,
                supplemental_sha256,
                &supplemental,
                60,
            ),
        )?;
        let verifier = Arc::new(publication_stage(
            "JOIN_VERIFIERS",
            verifier.with_supplemental(extra),
        )?);
        let floor = Floor::genesis(&pair).map_err(publication_error)?;
        // The authenticated store's fresh original writer session comes from
        // its initial challenged snapshots, not a fabricated capability.
        let challenge = {
            let mut x = [0; 32];
            rand_core::OsRng.fill_bytes(&mut x);
            x
        };
        let observations = transport.observe(challenge, [floor; 2]);
        let mut session = None;
        for (domain, row) in observations.into_iter().enumerate() {
            let row = publication_stage("INITIAL_PROVIDER_OBSERVE", row)?;
            let snapshot = cec_core::pndr_publication::Snapshot::verify(
                &row.snapshot,
                &pair,
                challenge,
                domain as u8,
            )
            .map_err(|_| WalletError::Artifact)?;
            let f = snapshot.fields();
            if f.challenge != challenge
                || f.domain != domain as u8
                || f.generation != 1
                || f.head != [0; 32]
                || f.pending != [0; 32]
                || f.ready
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if session.is_some_and(|old| old != f.session) {
                return Err(WalletError::RecoveryGuarded);
            }
            session = Some(f.session);
        }
        let authority = Arc::new(
            Authority::connect(
                pair,
                1,
                session.ok_or(WalletError::Artifact)?,
                [floor; 2],
                transport.clone(),
                verifier,
            )
            .map_err(publication_error)?,
        );
        wallet
            .store
            .install_local_capacity(&authority, Capacity::S28LocalV1)
            .inspect_err(|error| {
                eprintln!("DIAG6_PUBLICATION_STAGE stage=INSTALL_CAPACITY class={error}")
            })?;
        let archive = root.join("bootstrap.native");
        crate::wallet_store::pndr_recovery::export_joint(
            &mut wallet.store,
            &crate::wallet_store::pndr_recovery::Original(original),
            &archive,
        )?;
        wallet
            .store
            .bootstrap_pndr_publication(
                authority.clone(),
                fs::read(archive).map_err(|_| WalletError::Io)?,
            )
            .inspect_err(|error| {
                eprintln!("DIAG6_PUBLICATION_STAGE stage=BOOTSTRAP class={error}")
            })?;
        wallet.refresh_view(view)?;
        Ok(Self {
            authority,
            transport,
            root: root.to_path_buf(),
            original,
        })
    }
    pub(super) fn authority(&self) -> Arc<Authority> {
        self.authority.clone()
    }
    pub(super) fn stats(&self) -> Result<serde_json::Value> {
        let bytes = self
            .transport
            .timed_command("provider_stats", &[5])
            .map_err(publication_error)?;
        if bytes.len() < 24 || bytes.len() % 8 != 0 {
            return Err(WalletError::Artifact);
        }
        let values = bytes
            .chunks_exact(8)
            .map(|n| u64::from_be_bytes(n.try_into().unwrap()))
            .collect::<Vec<_>>();
        Ok(
            serde_json::json!({"publications":values[0],"materialized_provider_objects":values[1],"materialized_ciphertext_bytes":values[2],"provider_metric_snapshots":&values[3..],"transport_stage_microseconds":*self.transport.timing.lock().map_err(|_|WalletError::Artifact)?,"archive_verifiers":"two independent complete production reader child audits per publication","transport":"framed local bridge; fixture age envelope, not coordinator recovery codec"}),
        )
    }
    pub(super) fn reopen(
        &self,
        wallet_dir: &Path,
        keyring: &Path,
        genesis: &ApplicationGenesis,
        pages: &Path,
    ) -> Result<(WalletV2, VerifiedIncremental)> {
        let original = self.original;
        let context = Context {
            network: original[..32].try_into().unwrap(),
            config: original[32..64].try_into().unwrap(),
            profile: original[64..96].try_into().unwrap(),
            genesis: original[96..128].try_into().unwrap(),
        };
        let indexed = wallet_dir.join("indexed-objects-v2");
        let head = OpenedJointHead::open_publication(
            keyring,
            &indexed.join("objects"),
            context,
            original[128..].try_into().unwrap(),
            self.authority.clone(),
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let store = WalletStore::open_joint(&indexed, head)?;
        let view = VerifiedIncremental::restore(genesis, store.joint_head()?, pages)
            .map_err(|_| WalletError::History)?;
        Ok((WalletV2::from_store(store), view))
    }
    pub(super) fn close(&self) -> Result<()> {
        self.transport
            .bridge
            .lock()
            .map_err(|_| WalletError::Artifact)?
            .shutdown()
            .map_err(publication_error)
    }
    pub(super) fn root(&self) -> &Path {
        &self.root
    }
}
impl Drop for PublicationFixture {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Io)
}
