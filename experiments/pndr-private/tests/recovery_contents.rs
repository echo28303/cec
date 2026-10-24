//! Exactly 24 S12 P1 cases. S11 corrected child ownership is adapted from
//! tests/discovery.rs at core 76ebc6bacd56efc730dac8cedfa39ef100d932c2.
//! Source inclusion exposes only test-crate seams, never production root APIs.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod subject;
// Keep crate-qualified current dependencies in this private-seam test crate.
use c::test_support as seam;
use cec_crypto::{FullViewingKey, SpendingKey, pndr_contacts as contact};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
use subject::authority_vault::{self as v, recovery_contents as c, *};
use subject::{authority_vault, contacts, nd1};
use zeroize::Zeroizing;

// Table order, except the fresh restore is deliberately last.
const CASES: [&str; 24] = [
    "T01.enrollment_roundtrip",
    "T01.bootstrap_before_snapshot",
    "T01.registered_credential_validation",
    "T02.wrong_recovery_factor",
    "T02.foreign_network_vault",
    "T02.base_reseal_mac_refusal",
    "T03.issuer_owner_roundtrip",
    "T03.mismatched_contact_root",
    "T04.archive_splice",
    "T04.missing_owner_extension",
    "T04.exact_state_delivery_preservation",
    "T05.discovery_grant_isolated",
    "T05.writer_grant_cannot_open_issuer",
    "T05.delivery_grant_cannot_open_issuer",
    "T06.known_floor_refusal",
    "T06.unanchored_stays_guarded",
    "T06.no_stale_signing_api",
    "T07.legacy_s07_unchanged",
    "T07.truncated_unknown_outer",
    "T07.oversize_bounds",
    "T08.recovery_capsule_mac_tamper",
    "T08.capsule_purpose_route_confusion",
    "T08.public_export_owned_cleanup",
    "T03.fresh_restore_zero_regeneration",
];
const IPC_CAP: usize = 131072;
fn need(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Encoding) }
}
fn refused<T>(value: Result<T>, expected: Error) -> Result<()> {
    match value {
        Err(e) if e == expected => Ok(()),
        _ => Err(Error::Encoding),
    }
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Storage)
}
fn push_blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Bounds)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
fn frame(body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.len().checked_add(4).is_none_or(|n| n > IPC_CAP) {
        return Err(Error::Bounds);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() + 4));
    push_blob(&mut out, body)?;
    Ok(out)
}
fn read_frame() -> Result<Zeroizing<Vec<u8>>> {
    let mut input = std::io::stdin().lock();
    let mut n = [0; 4];
    io(input.read_exact(&mut n))?;
    let n = u32::from_be_bytes(n) as usize;
    if n == 0 || n > IPC_CAP - 4 {
        return Err(Error::Bounds);
    }
    let mut b = Zeroizing::new(vec![0; n]);
    io(input.read_exact(&mut b))?;
    let mut extra = [0; 1];
    need(io(input.read(&mut extra))? == 0)?;
    Ok(b)
}
fn write_frame(body: &[u8]) -> Result<()> {
    let b = frame(body)?;
    let mut out = std::io::stdout().lock();
    io(out.write_all(&b))?;
    io(out.flush())
}
fn start_identity(pid: u32) -> Result<u64> {
    let text = io(fs::read_to_string(format!("/proc/{pid}/stat")))?;
    let fields = text
        .rsplit_once(')')
        .ok_or(Error::Storage)?
        .1
        .split_whitespace();
    fields
        .skip(19)
        .next()
        .ok_or(Error::Storage)?
        .parse()
        .map_err(|_| Error::Storage)
}
fn private_directory(path: &Path) -> Result<()> {
    let m = io(fs::symlink_metadata(path))?;
    need(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o700,
    )?;
    for p in path.ancestors() {
        need(!io(fs::symlink_metadata(p))?.file_type().is_symlink())?;
    }
    Ok(())
}
fn append_private(root: &Path, line: &str) -> Result<()> {
    let mut f = io(OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("child-ownership.txt")))?;
    io(f.write_all(line.as_bytes()))?;
    io(f.sync_all())
}
struct OwnedChild {
    child: Child,
    reaped: Option<ExitStatus>,
    root: PathBuf,
    role: u8,
}
impl OwnedChild {
    fn record(&mut self, status: ExitStatus) -> Result<()> {
        // This assignment precedes every fallible recording/draining operation.
        self.reaped = Some(status);
        println!(
            "EXIT {} {:?} {:?}",
            self.role,
            status.code(),
            status.signal()
        );
        append_private(
            &self.root,
            &format!(
                "REAP {} {} {:?} {:?}\n",
                self.role,
                self.child.id(),
                status.code(),
                status.signal()
            ),
        )
    }
    fn finish(&mut self) -> Result<()> {
        if self.reaped.is_some() {
            return Ok(());
        }
        match io(self.child.try_wait())? {
            Some(s) => return self.record(s),
            None => (),
        }
        // Only this unreaped direct child can be signalled. No cached PID reuse.
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match io(self.child.try_wait())? {
                Some(s) => return self.record(s),
                None if Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
                None => {
                    io(self.child.kill())?;
                    let s = io(self.child.wait())?;
                    return self.record(s);
                }
            }
        }
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.reaped.is_none() && self.finish().is_err() {
            eprintln!("S12_CHILD_REAP_FAILED");
        }
    }
}
fn nonblocking(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Storage);
    }
    Ok(())
}
fn drain<T: Read>(reader: &mut T, out: &mut Zeroizing<Vec<u8>>, cap: usize) -> Result<bool> {
    let mut b = Zeroizing::new([0; 4096]);
    match reader.read(&mut *b) {
        Ok(0) => Ok(true),
        Ok(n) => {
            if out.len().checked_add(n).is_none_or(|s| s > cap) {
                return Err(Error::Bounds);
            }
            out.extend_from_slice(&b[..n]);
            Ok(false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
        Err(_) => Err(Error::Storage),
    }
}
fn invoke(
    exe: &Path,
    restore: bool,
    body: &[u8],
    root: &Path,
    role: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    let input = frame(body)?;
    let began = Instant::now();
    let mut command = Command::new(exe);
    if restore {
        command.arg("__restore");
    }
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let parent = unsafe { libc::getpid() };
    unsafe {
        command.pre_exec(move || {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setsid() < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
                || libc::getppid() != parent
                || libc::setrlimit(libc::RLIMIT_CORE, &zero) < 0
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut owned = OwnedChild {
        child: io(command.spawn())?,
        reaped: None,
        root: root.into(),
        role,
    };
    let start = start_identity(owned.child.id())?;
    append_private(
        root,
        &format!(
            "START {role} {} {start} {}\n",
            owned.child.id(),
            exe.display()
        ),
    )?;
    let mut stdin = Some(owned.child.stdin.take().ok_or(Error::Storage)?);
    let mut stdout = owned.child.stdout.take().ok_or(Error::Storage)?;
    let mut stderr = owned.child.stderr.take().ok_or(Error::Storage)?;
    nonblocking(stdin.as_ref().ok_or(Error::Storage)?.as_raw_fd())?;
    nonblocking(stdout.as_raw_fd())?;
    nonblocking(stderr.as_raw_fd())?;
    let mut offset = 0;
    let mut output = Zeroizing::new(Vec::new());
    let mut diagnostic = Zeroizing::new(Vec::new());
    let mut out_eof = false;
    let mut err_eof = false;
    loop {
        if let Some(pipe) = stdin.as_mut() {
            match pipe.write(&input[offset..]) {
                Ok(0) => return Err(Error::Storage),
                Ok(n) => offset += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(_) => return Err(Error::Storage),
            }
            if offset == input.len() {
                stdin.take();
            }
        }
        if !out_eof {
            out_eof = drain(&mut stdout, &mut output, IPC_CAP)?;
        }
        if !err_eof {
            err_eof = drain(&mut stderr, &mut diagnostic, 4096)?;
        }
        if owned.reaped.is_none() {
            if let Some(status) = io(owned.child.try_wait())? {
                owned.record(status)?;
            }
        }
        if out_eof && err_eof && owned.reaped.is_some() {
            break;
        }
        if began.elapsed() >= Duration::from_secs(30) {
            return Err(Error::Storage);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let status = owned.reaped.ok_or(Error::Storage)?;
    // Fixed helper diagnostics are retained privately even when setup fails.
    let mut f = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(format!("child-{role}.stderr"))))?;
    io(f.write_all(&diagnostic))?;
    append_private(
        root,
        &format!(
            "IPC {role} {} {} {}\n",
            input.len(),
            output.len(),
            began.elapsed().as_millis()
        ),
    )?;
    need(status.code() == Some(0) && status.signal().is_none())?;
    let mut r = Reader::new(&output);
    let body = r.blob(IPC_CAP - 4)?;
    r.end()?;
    Ok(Zeroizing::new(body.to_vec()))
}
fn vault_metrics() -> [u64; 13] {
    let m = v::metrics();
    [
        m.root_keygen,
        m.domain_keygen,
        m.delivery_keygen,
        m.native_keygen,
        m.credential_random,
        m.seals,
        m.opens,
        m.opened,
        m.hpke_refused,
        m.mac_tags,
        m.mac_checks,
        m.mac_refused,
        m.cleared_secrets,
    ]
}
fn contact_metrics() -> [u64; 7] {
    let m = contact::metrics();
    [
        m.keys,
        m.exports,
        m.import_attempts,
        m.imports,
        m.draws,
        m.signs,
        m.verifies,
    ]
}
fn emit_metrics() {
    let m = subject::metrics();
    println!("VAULT {:?}", vault_metrics());
    println!("ISSUER {:?}", contact_metrics());
    println!(
        "DELIVERY {} {} {} {}",
        m.seals, m.opens, m.authenticated_opens, m.authentication_rejections
    );
}

struct Helpers {
    exe: PathBuf,
    root: PathBuf,
    network: [u8; 32],
    calls: u8,
}
impl Helpers {
    fn call(&mut self, mode: u8, pair: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
        need(mode == self.calls + 1 && mode <= 3)?;
        self.calls += 1;
        let mut body = Zeroizing::new(vec![mode]);
        body.extend_from_slice(&self.network);
        for name in ["a", "b"] {
            let p = self.root.join(name);
            let s = p.to_str().ok_or(Error::Encoding)?;
            need(s.len() <= 88)?;
            push_blob(&mut body, s.as_bytes())?;
        }
        if let Some(p) = pair {
            push_blob(&mut body, p)?;
        }
        let role = if mode == 3 { 4 } else { mode };
        let out = invoke(&self.exe, false, &body, &self.root, role)?;
        let mut r = Reader::new(&out);
        need(r.byte()? == mode)?;
        let pair = if mode == 1 {
            Zeroizing::new(r.blob(c::BOOTSTRAP_CAP)?.to_vec())
        } else {
            Zeroizing::new(Vec::new())
        };
        let mut counts = [0u64; 52];
        for n in &mut counts {
            *n = r.u64()?;
        }
        r.end()?;
        let expected = match mode {
            1 => [2, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            2 => [0, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
            _ => [0, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0],
        };
        need(counts[..12] == expected)?;
        need(counts[50] == if mode == 1 { 4000 } else { 0 })?;
        need(counts[51] == if mode == 1 { 2 } else { 0 })?;
        println!("HELPER {mode} {:?}", counts);
        Ok(pair)
    }
}

// Nonempty typed declared component state, not native financial signed bytes.
struct DeclaredState {
    command: [u8; 32],
    pending: Zeroizing<Vec<u8>>,
    input_locks: [[u8; 32]; 2],
    change: [u8; 32],
    counters: [u64; 4],
    lineage: [u8; 32],
    delivery: [u64; 2],
}
impl DeclaredState {
    fn fixture() -> Self {
        Self {
            command: [0x21; 32],
            pending: Zeroizing::new(b"S12-NOT-SIGNED-CEC-MONEY".to_vec()),
            input_locks: [[0x31; 32], [0x32; 32]],
            change: [0x33; 32],
            counters: [11, 12, 13, 14],
            lineage: [0x41; 32],
            delivery: [1, 2],
        }
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new(b"S12-DECLARED-COMPONENT\x01".to_vec());
        b.extend_from_slice(&self.command);
        push_blob(&mut b, &self.pending)?;
        for lock in self.input_locks {
            b.extend_from_slice(&lock);
        }
        b.extend_from_slice(&self.change);
        for n in self.counters {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.lineage);
        for n in self.delivery {
            b.extend_from_slice(&n.to_be_bytes());
        }
        Ok(b)
    }
}
fn selection() -> Selection {
    Selection {
        generation: 7,
        identity: [0x50; 32],
        private_head: [0x51; 32],
        public_head: [0x52; 32],
        writer_generation: 17,
        writer_session: [0x53; 32],
        required_delivery: [1, 2],
    }
}
fn notice(issuer: &contact::ContactIssuer, e: &Enrollment) -> Result<()> {
    let root = issuer.public_key();
    let a = subject::contacts::NoticeAssociations::from_held(
        subject::contacts::TrustedContext {
            network: e.network,
            config: e.config,
            profile: e.profile,
            genesis: e.genesis,
        },
        root,
        [1; 32],
        b"S12 continuity fixture",
        b"private synthetic memo",
    );
    let bytes = a
        .sign_private_statement(issuer)
        .map_err(|_| Error::Crypto)?;
    let signature = <&[u8; 64]>::try_from(&bytes[265..]).map_err(|_| Error::Bounds)?;
    root.verify_notice(&bytes[..265], signature)
        .map_err(|_| Error::Crypto)
}
struct Fixture {
    e: Enrollment,
    local: SoftwareBackend,
    recovery: SoftwareBackend,
    issuer: contact::ContactIssuer,
    pair: Zeroizing<Vec<u8>>,
    bootstrap: c::OwnerBootstrap,
    local_boot: c::RootCapsule,
    recovery_boot: c::RootCapsule,
    owner: Option<Owner>,
    local_archive: Option<Archive>,
    archive: Option<Archive>,
    local_checkpoint: Option<c::PortableArchive>,
    checkpoint: Option<c::PortableArchive>,
    writer: Zeroizing<Vec<u8>>,
    held: [Vec<u8>; 2],
    expected_selection: Selection,
    higher: KnownFloor,
}
impl Fixture {
    fn before_snapshot(e: Enrollment, pair: Zeroizing<Vec<u8>>) -> Result<Self> {
        let local = SoftwareBackend::enroll(e.clone(), Route::Local)?;
        let recovery = SoftwareBackend::enroll(e.clone(), Route::Recovery)?;
        let issuer = contact::ContactIssuer::generate().map_err(|_| Error::Key)?;
        let bootstrap = c::OwnerBootstrap::from_retrieval(&e, issuer.public_key(), &pair)?;
        let local_boot = c::seal_bootstrap(&bootstrap, &local.sealing_grant()?)?;
        let recovery_boot = c::seal_bootstrap(&bootstrap, &recovery.sealing_grant()?)?;
        // Independent higher observation exists before any snapshot is constructed.
        let mut future = selection();
        future.generation = 8;
        future.identity = [0x71; 32];
        future.private_head = [0x72; 32];
        Ok(Self {
            e,
            local,
            recovery,
            issuer,
            pair,
            bootstrap,
            local_boot,
            recovery_boot,
            owner: None,
            local_archive: None,
            archive: None,
            local_checkpoint: None,
            checkpoint: None,
            writer: Zeroizing::new(Vec::new()),
            held: [Vec::new(), Vec::new()],
            expected_selection: selection(),
            higher: KnownFloor { selection: future },
        })
    }
    fn snapshot(&mut self) -> Result<()> {
        need(self.owner.is_none() && self.archive.is_none() && self.checkpoint.is_none())?;
        let seed = Secret::random()?;
        count(|m| m.native_keygen += 1);
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(*seed.0)).ok_or(Error::Key)?;
        let fvk = Zeroizing::new(FullViewingKey::from(&sk).to_bytes());
        let first = subject::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
        let second = subject::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
        count(|m| m.delivery_keygen += 2);
        self.held = [
            subject::seal(
                first.public_key(),
                &[0x81; 717],
                &self.e.delivery_context(1)?,
            )
            .map_err(|_| Error::Crypto)?,
            subject::seal(
                second.public_key(),
                &[0x82; 717],
                &self.e.delivery_context(2)?,
            )
            .map_err(|_| Error::Crypto)?,
        ];
        let delivery = delivery_payload(&self.e, &[(1, first), (2, second)])?;
        let read = Secret::random()?;
        let writer = Secret::random()?;
        count(|m| m.credential_random += 2);
        let mut legacy = Zeroizing::new(vec![0x91; 64]);
        getrandom::fill(&mut legacy).map_err(|_| Error::Random)?;
        legacy.extend_from_slice(read.0.as_ref());
        self.writer = encode_writer(
            &writer.0,
            &self.expected_selection,
            &DeclaredState::fixture().encode()?,
        )?;
        let owner = Owner::enroll(
            self.e.clone(),
            self.expected_selection.clone(),
            [
                Zeroizing::new(sk.to_bytes().to_vec()),
                Zeroizing::new(fvk.to_vec()),
                delivery,
                legacy,
                Zeroizing::new(self.writer.to_vec()),
            ],
            &self.recovery.sealing_grant()?,
        )?;
        let local = owner.archive(&self.local.sealing_grant()?)?;
        let archive = owner.archive(&self.recovery.sealing_grant()?)?;
        let lp = c::seal_checkpoint(
            &owner,
            &self.issuer,
            &self.bootstrap,
            &local,
            &self.local.sealing_grant()?,
        )?;
        let rp = c::seal_checkpoint(
            &owner,
            &self.issuer,
            &self.bootstrap,
            &archive,
            &self.recovery.sealing_grant()?,
        )?;
        need(lp.encode()?.len() < 32768 && rp.encode()?.len() < 32768)?;
        let sizes = archive.sizes()?;
        println!(
            "SIZES {} {} {} {} {} {} {} {:?}",
            self.bootstrap.encode().len(),
            self.local_boot.encode()?.len(),
            self.recovery_boot.encode()?.len(),
            seam::extension_plain(&self.recovery, &rp)?.len(),
            archive.encode()?.len(),
            lp.encode()?.len(),
            rp.encode()?.len(),
            sizes.0
        );
        self.owner = Some(owner);
        self.local_archive = Some(local);
        self.archive = Some(archive);
        self.local_checkpoint = Some(lp);
        self.checkpoint = Some(rp);
        Ok(())
    }
    fn owner(&self) -> Result<&Owner> {
        self.owner.as_ref().ok_or(Error::Completeness)
    }
    fn archive(&self) -> Result<&Archive> {
        self.archive.as_ref().ok_or(Error::Completeness)
    }
    fn checkpoint(&self) -> Result<&c::PortableArchive> {
        self.checkpoint.as_ref().ok_or(Error::Completeness)
    }
    fn recovered(&self) -> Result<c::GuardedPortable> {
        c::open_recovery(
            &self.recovery,
            &self.e,
            &self.recovery_boot,
            self.checkpoint()?,
            None,
        )
    }
}

fn container_bytes(archive: &[u8], extension: &[u8]) -> Result<Vec<u8>> {
    let mut b = b"PNDRS12A\x01".to_vec();
    push_blob(&mut b, archive)?;
    push_blob(&mut b, extension)?;
    Ok(b)
}
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|b| b == needle)
}
fn ordinary_case(index: usize, f: &mut Fixture, h: &mut Helpers) -> Result<()> {
    match index {
        1 => {
            need(f.owner.is_none() && f.archive.is_none() && f.checkpoint.is_none())?;
            let local = c::open_bootstrap(&f.local, &f.e, &f.local_boot)?;
            let recovery = c::open_bootstrap(&f.recovery, &f.e, &f.recovery_boot)?;
            need(*local.export_retrieval() == *f.pair && *recovery.export_retrieval() == *f.pair)?;
            need(
                *seam::bootstrap_plain(&f.local, &f.local_boot)?
                    == *seam::bootstrap_plain(&f.recovery, &f.recovery_boot)?,
            )?;
            refused(recovery.request_root_administration(), Error::Permission)
        }
        2 => {
            h.call(2, Some(&f.pair))?;
            Ok(())
        }
        3 => {
            f.snapshot()?;
            let wrong = SoftwareBackend::enroll(f.e.clone(), Route::Recovery)?;
            refused(
                c::open_bootstrap(&wrong, &f.e, &f.recovery_boot),
                Error::CapsuleAuthentication,
            )?;
            refused(
                c::open_recovery(&wrong, &f.e, &f.recovery_boot, f.checkpoint()?, None),
                Error::CapsuleAuthentication,
            )
        }
        4 => {
            // Structured bootstrap under the original backend but foreign plaintext
            // network association. Signatures remain opaque here, not revalidated.
            let mut plain = f.bootstrap.encode();
            let mut cursor = 74;
            for _ in 0..2 {
                let n = u16::from_be_bytes(
                    plain[cursor..cursor + 2]
                        .try_into()
                        .map_err(|_| Error::Bounds)?,
                ) as usize;
                let base = cursor + 2 + n;
                for start in [base, base + 240 + 9, base + 240 + 243 + 9] {
                    plain[start..start + 32].copy_from_slice(&[0x68; 32]);
                }
                cursor = base + 709;
            }
            need(cursor == plain.len())?;
            let foreign = seam::replace_bootstrap(&f.recovery.sealing_grant()?, &plain)?;
            refused(
                c::open_bootstrap(&f.recovery, &f.e, &foreign),
                Error::Context,
            )?;
            let mut foreign_vault = f.bootstrap.encode();
            foreign_vault[9..41].copy_from_slice(&[0x69; 32]);
            let foreign = seam::replace_bootstrap(&f.recovery.sealing_grant()?, &foreign_vault)?;
            refused(
                c::open_bootstrap(&f.recovery, &f.e, &foreign),
                Error::Context,
            )?;
            let mut independently_expected = f.e.clone();
            independently_expected.network = [0x68; 32];
            refused(
                c::open_bootstrap(&f.recovery, &independently_expected, &f.recovery_boot),
                Error::Context,
            )
        }
        5 => {
            let plain = f.bootstrap.encode();
            let reseal = seam::public_reseal(
                &f.recovery_boot,
                &f.recovery.sealing_grant()?,
                &plain,
                &[0; 32],
            )?;
            let direct = decrypt(
                &f.recovery.seed,
                seam::capsule_frame(&reseal),
                &seam::capsule_info(&f.e, 1, Route::Recovery, &[0; 32]),
            )?;
            need(*direct == *plain)?;
            refused(
                c::open_bootstrap(&f.recovery, &f.e, &reseal),
                Error::CapsuleAuthentication,
            )
        }
        6 => {
            let before = contact::metrics();
            let restored = contact::ContactIssuer::import_owner_recovery(
                f.issuer.export_owner_recovery(),
                f.issuer.public_key(),
            )
            .map_err(|_| Error::Key)?;
            need(restored.public_key() == f.issuer.public_key())?;
            notice(&restored, &f.e)?;
            let after = contact::metrics();
            need(after.keys == before.keys && after.imports == before.imports + 1)
        }
        7 => {
            let wrong = contact::ContactIssuer::generate().map_err(|_| Error::Key)?;
            let forged = seam::forge_extension(
                f.owner()?,
                &wrong,
                &f.bootstrap,
                f.archive()?,
                &f.recovery.sealing_grant()?,
                &f.expected_selection,
            )?;
            refused(
                c::open_recovery(&f.recovery, &f.e, &f.recovery_boot, &forged, None),
                Error::Key,
            )?;
            for raw in [[0; 32], [0xff; 32]] {
                need(matches!(
                    contact::ContactIssuer::import_owner_recovery(
                        contact::OwnerRecoveryMaterial::from_owner_recovery_bytes(raw),
                        f.issuer.public_key()
                    ),
                    Err(contact::Error::Key)
                ))?;
            }
            need(matches!(
                contact::ContactIssuer::import_owner_recovery(
                    wrong.export_owner_recovery(),
                    f.issuer.public_key()
                ),
                Err(contact::Error::Key)
            ))
        }
        8 => {
            let control = f.recovered()?;
            need(control.selection() == &f.expected_selection)?;
            let alternate = f.owner()?.archive(&f.recovery.sealing_grant()?)?;
            let portable = c::seal_checkpoint(
                f.owner()?,
                &f.issuer,
                &f.bootstrap,
                &alternate,
                &f.recovery.sealing_grant()?,
            )?;
            let alternate_ok =
                c::open_recovery(&f.recovery, &f.e, &f.recovery_boot, &portable, None)?;
            need(alternate_ok.selection() == &f.expected_selection)?;
            let splice = c::PortableArchive::decode(&container_bytes(
                &alternate.encode()?,
                &seam::extension(f.checkpoint()?).encode()?,
            )?)?;
            refused(
                c::open_recovery(&f.recovery, &f.e, &f.recovery_boot, &splice, None),
                Error::CapsuleAuthentication,
            )?;
            let inverse = c::PortableArchive::decode(&container_bytes(
                f.checkpoint()?.archive_bytes(),
                &seam::extension(&portable).encode()?,
            )?)?;
            refused(
                c::open_recovery(&f.recovery, &f.e, &f.recovery_boot, &inverse, None),
                Error::CapsuleAuthentication,
            )?;
            let mut wrong = f.expected_selection.clone();
            wrong.writer_generation += 1;
            let mismatched = seam::forge_extension(
                f.owner()?,
                &f.issuer,
                &f.bootstrap,
                f.archive()?,
                &f.recovery.sealing_grant()?,
                &wrong,
            )?;
            refused(
                c::open_recovery(&f.recovery, &f.e, &f.recovery_boot, &mismatched, None),
                Error::Context,
            )?;
            // A different authenticated original bootstrap cannot substitute.
            let mut different = f.bootstrap.encode();
            let len = u16::from_be_bytes(different[74..76].try_into().map_err(|_| Error::Bounds)?)
                as usize;
            different[76 + len - 1] ^= 1;
            let different = seam::replace_bootstrap(&f.recovery.sealing_grant()?, &different)?;
            refused(
                c::open_recovery(&f.recovery, &f.e, &different, f.checkpoint()?, None),
                Error::Context,
            )
        }
        9 => {
            let missing = container_bytes(f.checkpoint()?.archive_bytes(), &[])?;
            refused(c::PortableArchive::decode(&missing), Error::Completeness)?;
            let incomplete = seam::replace_bootstrap(&f.recovery.sealing_grant()?, &[])?;
            refused(
                c::open_recovery(&f.recovery, &f.e, &incomplete, f.checkpoint()?, None),
                Error::Bounds,
            )?;
            refused(c::RootCapsule::decode(&[]), Error::Bounds)
        }
        10 => {
            need(f.checkpoint()?.archive_bytes() == f.archive()?.encode()?)?;
            let g = f.recovered()?;
            need(g.selection() == &f.expected_selection)?;
            let writer = g.grant(Domain::Writer)?.writer_record()?;
            need(*writer == *f.writer)?;
            let (s, state) = writer_parts(&writer)?;
            need(s == f.expected_selection && state == &*DeclaredState::fixture().encode()?)?;
            let delivery = g.grant(Domain::Delivery)?;
            for (i, held) in f.held.iter().enumerate() {
                need(*delivery.open_delivery(i as u64 + 1, held)? == vec![0x81 + i as u8; 717])?;
            }
            Ok(())
        }
        11 => {
            let grant = c::open_bootstrap(&f.recovery, &f.e, &f.recovery_boot)?;
            let bytes = grant.export_retrieval();
            need(*bytes == *f.pair)?;
            need(
                !contains(&bytes, f.recovery.seed.0.as_ref())
                    && !contains(&bytes, f.local.seed.0.as_ref())
                    && !contains(
                        &bytes,
                        f.issuer.export_owner_recovery().owner_recovery_bytes(),
                    )
                    && !contains(&bytes, &f.writer),
            )?;
            refused(grant.request_root_administration(), Error::Permission)?;
            refused(grant.request_live_writer(), Error::Guarded)
        }
        12 => {
            let writer = f.owner()?.grant(Domain::Writer);
            need(*writer.writer_record()? == *f.writer)?;
            refused(
                seam::domain_decrypt(
                    &writer,
                    seam::extension(f.checkpoint()?),
                    2,
                    Route::Recovery,
                    &digest(f.checkpoint()?.archive_bytes()),
                ),
                Error::HpkeAuthentication,
            )?;
            refused(writer.request_root_administration(), Error::Permission)
        }
        13 => {
            let delivery = f.owner()?.grant(Domain::Delivery);
            need(*delivery.open_delivery(1, &f.held[0])? == vec![0x81; 717])?;
            refused(
                seam::domain_decrypt(
                    &delivery,
                    seam::extension(f.checkpoint()?),
                    2,
                    Route::Recovery,
                    &digest(f.checkpoint()?.archive_bytes()),
                ),
                Error::HpkeAuthentication,
            )?;
            refused(delivery.request_root_administration(), Error::Permission)
        }
        14 => refused(
            c::open_recovery(
                &f.recovery,
                &f.e,
                &f.recovery_boot,
                f.checkpoint()?,
                Some(&f.higher),
            ),
            Error::Rollback,
        ),
        15 => {
            let guarded = f.recovered()?;
            need(
                !guarded.latest_history_verified() && guarded.selection() == &f.expected_selection,
            )?;
            need(*guarded.grant(Domain::Writer)?.writer_record()? == *f.writer)?;
            refused(guarded.request_live_spending(), Error::Guarded)
        }
        16 => {
            let guarded = f.recovered()?;
            refused(guarded.request_live_spending(), Error::Guarded)?;
            refused(guarded.request_live_writer(), Error::Guarded)?;
            refused(guarded.request_contact_refresh(), Error::Guarded)?;
            refused(guarded.grant(Domain::Spending), Error::Guarded)?;
            let local = c::open_local(
                &f.local,
                &f.e,
                &f.local_boot,
                f.local_checkpoint.as_ref().ok_or(Error::Completeness)?,
            )?;
            need(local.issuer().public_key() == f.issuer.public_key())?;
            notice(local.issuer(), &f.e)
        }
        17 => {
            let guarded = recover(&f.recovery, &f.e, f.archive()?, None)?;
            need(
                guarded.selection() == &f.expected_selection && !guarded.latest_history_verified(),
            )?;
            refused(
                c::PortableArchive::decode(&f.archive()?.encode()?),
                Error::Encoding,
            )
        }
        18 => {
            let good = f.checkpoint()?.encode()?;
            let mut trailing = good.clone();
            trailing.push(0);
            let mut version = good.clone();
            version[8] = 2;
            refused(
                c::PortableArchive::decode(&good[..good.len() - 1]),
                Error::Bounds,
            )?;
            refused(c::PortableArchive::decode(&trailing), Error::Encoding)?;
            refused(c::PortableArchive::decode(&version), Error::Encoding)
        }
        19 => {
            // Exactly three over-limit declarations; no fuzz loop or large allocation.
            let before = v::metrics();
            let mut boot = f.recovery_boot.encode()?;
            // Existing HPKE header ciphertext length, inside root capsule blob.
            boot[15 + 18..15 + 22].copy_from_slice(&((c::BOOTSTRAP_CAP + 17) as u32).to_be_bytes());
            refused(c::RootCapsule::decode(&boot), Error::Bounds)?;
            let mut capsule = f.recovery_boot.encode()?;
            capsule[11..15].copy_from_slice(&((v::FRAME_CAP + 1) as u32).to_be_bytes());
            refused(c::RootCapsule::decode(&capsule), Error::Bounds)?;
            let mut wrapper = b"PNDRS12A\x01".to_vec();
            wrapper.extend_from_slice(&((c::CONTAINER_CAP + 1) as u32).to_be_bytes());
            refused(c::PortableArchive::decode(&wrapper), Error::Bounds)?;
            let after = v::metrics();
            need(before.opens == after.opens && before.mac_checks == after.mac_checks)
        }
        20 => {
            need(
                *c::open_bootstrap(&f.recovery, &f.e, &f.recovery_boot)?.export_retrieval()
                    == *f.pair,
            )?;
            let mut mac = f.recovery_boot.encode()?;
            let last = mac.len() - 1;
            mac[last] ^= 1;
            let mac = c::RootCapsule::decode(&mac)?;
            refused(
                c::open_bootstrap(&f.recovery, &f.e, &mac),
                Error::CapsuleAuthentication,
            )?;
            let mut ciphertext = f.recovery_boot.encode()?;
            ciphertext[15 + 1142] ^= 1;
            let ciphertext = c::RootCapsule::decode(&ciphertext)?;
            refused(
                c::open_bootstrap(&f.recovery, &f.e, &ciphertext),
                Error::CapsuleAuthentication,
            )
        }
        21 => {
            refused(
                c::open_bootstrap(&f.recovery, &f.e, seam::extension(f.checkpoint()?)),
                Error::Context,
            )?;
            let wrong = seam::replace_capsule(
                f.checkpoint()?,
                c::RootCapsule::decode(&f.recovery_boot.encode()?)?,
            );
            refused(
                c::open_recovery(&f.recovery, &f.e, &f.recovery_boot, &wrong, None),
                Error::Context,
            )?;
            refused(
                c::open_bootstrap(&f.recovery, &f.e, &f.local_boot),
                Error::Context,
            )?;
            refused(
                c::open_bootstrap(&f.local, &f.e, &f.recovery_boot),
                Error::Context,
            )
        }
        22 => {
            let before = v::metrics().cleared_secrets;
            {
                let g = f.recovered()?;
                let _w = g.grant(Domain::Writer)?;
            }
            need(v::metrics().cleared_secrets > before)?;
            let before = v::metrics().cleared_secrets;
            refused(
                c::open_recovery(
                    &f.recovery,
                    &f.e,
                    &f.recovery_boot,
                    f.checkpoint()?,
                    Some(&f.higher),
                ),
                Error::Rollback,
            )?;
            need(v::metrics().cleared_secrets > before)?;
            let projection = f.checkpoint()?.encode()?;
            let mut selected = Zeroizing::new(Vec::new());
            f.expected_selection.encode(&mut selected);
            for private in [
                &*f.pair,
                &*f.writer,
                &*selected,
                f.recovery.seed.0.as_ref(),
                f.recovery.mac.0.as_ref(),
                f.local.seed.0.as_ref(),
                f.local.mac.0.as_ref(),
                f.issuer
                    .export_owner_recovery()
                    .owner_recovery_bytes()
                    .as_slice(),
            ] {
                need(!contains(&projection, private))?;
            }
            need(!contains(&projection, b"S12-NOT-SIGNED-CEC-MONEY"))?;
            // Public output is exclusively these fixed labels and numeric counters;
            // no payload/debug/credential/Selection formatter is used.
            need(CASES.len() == 24)
        }
        _ => Err(Error::Encoding),
    }
}

fn restore_probe() -> Result<()> {
    need(std::env::vars_os().next().is_none() && std::env::args_os().count() == 2)?;
    for entry in io(fs::read_dir("/proc/self/fd"))? {
        let e = io(entry)?;
        let n = e
            .file_name()
            .to_str()
            .ok_or(Error::Encoding)?
            .parse::<u32>()
            .map_err(|_| Error::Encoding)?;
        need(n <= 3)?;
    }
    let mut core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    need(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut core) } == 0 && core.rlim_cur == 0)?;
    let input = read_frame()?;
    let mut r = Reader::new(&input);
    let e = Enrollment::decode(&mut r)?;
    let backend = seam::import_backend(r.blob(225)?)?;
    need(backend.enrollment == e && backend.route == Route::Recovery)?;
    let capsule = c::RootCapsule::decode(r.blob(c::CAPSULE_CAP)?)?;
    // Bootstrap is authenticated and opened before checkpoint bytes are processed.
    let discovery = c::open_bootstrap(&backend, &e, &capsule)?;
    let checkpoint = c::PortableArchive::decode(r.blob(c::CONTAINER_CAP)?)?;
    r.end()?;
    let recovered = c::open_recovery(&backend, &e, &capsule, &checkpoint, None)?;
    need(*discovery.export_retrieval() == *recovered.discovery().export_retrieval())?;
    seam::verify_recovered_notice(&recovered)?;
    refused(recovered.request_live_spending(), Error::Guarded)?;
    refused(recovered.request_live_writer(), Error::Guarded)?;
    refused(recovered.request_contact_refresh(), Error::Guarded)?;
    let writer = recovered.grant(Domain::Writer)?.writer_record()?;
    let comparison = Zeroizing::new(digest(&writer));
    let vm = vault_metrics();
    let cm = contact_metrics();
    need(
        vm[..5] == [0; 5]
            && cm[0] == 0
            && cm[4] == 0
            && cm[2] == 1
            && cm[3] == 1
            && cm[5] == 1
            && cm[6] == 1,
    )?;
    let mut response = Zeroizing::new(vec![1]);
    push_blob(&mut response, &discovery.export_retrieval())?;
    response.extend_from_slice(&*comparison);
    for n in vm.into_iter().chain(cm) {
        response.extend_from_slice(&n.to_be_bytes());
    }
    write_frame(&response)
}
fn last_restore(f: Fixture, h: &mut Helpers) -> Result<()> {
    let expected_pair = Zeroizing::new(f.pair.to_vec());
    let expected_writer = Zeroizing::new(digest(&f.writer));
    let mut input = Zeroizing::new(Vec::new());
    f.e.encode(&mut input);
    push_blob(&mut input, &seam::export_backend(&f.recovery))?;
    push_blob(&mut input, &f.recovery_boot.encode()?)?;
    push_blob(&mut input, &f.checkpoint()?.encode()?)?;
    // No original owner, issuer, local backend, bootstrap plaintext or grants
    // survive this point. Only two explicit private comparison oracles remain.
    drop(f);
    let out = invoke(&io(std::env::current_exe())?, true, &input, &h.root, 3)?;
    drop(input);
    let mut r = Reader::new(&out);
    need(r.byte()? == 1)?;
    let pair = Zeroizing::new(r.blob(c::BOOTSTRAP_CAP)?.to_vec());
    let comparison = Zeroizing::new(r.array::<32>()?);
    let mut vm = [0; 13];
    let mut cm = [0; 7];
    for n in vm.iter_mut().chain(cm.iter_mut()) {
        *n = r.u64()?;
    }
    r.end()?;
    need(*pair == *expected_pair && *comparison == *expected_writer)?;
    need(
        vm[..5] == [0; 5]
            && cm[0] == 0
            && cm[4] == 0
            && cm[2] == 1
            && cm[3] == 1
            && cm[5] == 1
            && cm[6] == 1,
    )?;
    println!("PROBE {:?} {:?}", vm, cm);
    h.call(3, Some(&pair))?;
    need(h.calls == 3)
}
fn run_suite() -> Result<()> {
    let root = PathBuf::from(std::env::var_os("PNDR_S12_PRIVATE_DIR").ok_or(Error::Storage)?);
    private_directory(&root)?;
    let helper =
        PathBuf::from(std::env::var_os("PNDR_S12_ENROLLMENT_HELPER").ok_or(Error::Storage)?);
    let m = io(fs::symlink_metadata(&helper))?;
    need(m.is_file() && !m.file_type().is_symlink())?;
    let mut network = [0; 32];
    let mut vault = [0; 32];
    getrandom::fill(&mut network).map_err(|_| Error::Random)?;
    getrandom::fill(&mut vault).map_err(|_| Error::Random)?;
    let e = Enrollment {
        network,
        config: [0x62; 32],
        profile: [0x63; 32],
        genesis: [0x64; 32],
        vault,
    };
    let mut helpers = Helpers {
        exe: helper,
        root,
        network,
        calls: 0,
    };
    let mut fixture = None;
    for (i, name) in CASES.iter().enumerate() {
        println!("START {name}");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            if i == 0 {
                let pair = helpers.call(1, None)?;
                let f = Fixture::before_snapshot(e.clone(), pair)?;
                need(
                    *c::open_bootstrap(&f.recovery, &f.e, &f.recovery_boot)?.export_retrieval()
                        == *f.pair,
                )?;
                let roundtrip = c::OwnerBootstrap::parse(&f.bootstrap.encode(), &f.e)?;
                need(*roundtrip.encode() == *f.bootstrap.encode())?;
                fixture = Some(f);
                Ok(())
            } else if i == 23 {
                last_restore(fixture.take().ok_or(Error::Completeness)?, &mut helpers)
            } else {
                ordinary_case(
                    i,
                    fixture.as_mut().ok_or(Error::Completeness)?,
                    &mut helpers,
                )
            }
        }));
        match result {
            Ok(Ok(())) => println!("PASS {name}"),
            failure => {
                println!("FAIL {name}");
                match failure {
                    Ok(Err(e)) => eprintln!("S12_CASE_{e:?}"),
                    _ => eprintln!("S12_CASE_PANIC"),
                }
                for next in &CASES[i + 1..] {
                    println!("NOT_RUN {next}");
                }
                drop(fixture);
                emit_metrics();
                return Err(Error::Crypto);
            }
        }
    }
    drop(fixture);
    emit_metrics();
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::umask(0o077);
    }
    let child = std::env::args().nth(1).as_deref() == Some("__restore");
    let start = Instant::now();
    let result = if child { restore_probe() } else { run_suite() };
    if !child {
        println!("ELAPSED_MS {}", start.elapsed().as_millis());
    }
    if result.is_err() {
        eprintln!("S12_EXECUTION_FAILED");
        std::process::exit(10);
    }
}
