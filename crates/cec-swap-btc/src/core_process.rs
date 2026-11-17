//! Live kernel proc-file capability for one independently selected original Core.
//! No directory, copied proc snapshot, serialized verdict or signer is accepted.
use crate::nam::SelectedLocalPolicy;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{FileExt, MetadataExt},
        },
    },
    path::PathBuf,
};
type Result<T> = cec_swap_core::Result<T>;
const MAX_PROC_BYTES: usize = 64 * 1024;
fn refused() -> cec_swap_core::Error {
    cec_swap_core::Error::Observation
}

/// Owns only three exact proc FILE descriptors. Every use rereads the live
/// original process; PID reuse, exit, changed executable or startup args refuse.
/// The independently authenticated policy remains a separate required boundary.
pub struct CurrentCoreProcess {
    files: ProcFiles,
    selected: SelectedLocalPolicy,
}
impl CurrentCoreProcess {
    pub fn from_inherited_proc_files(
        cmdline: RawFd,
        stat: RawFd,
        exe: RawFd,
        selected: &SelectedLocalPolicy,
    ) -> Result<Self> {
        let files = ProcFiles::from_inherited(cmdline, stat, exe)?;
        let capability = Self {
            files,
            selected: selected.clone(),
        };
        capability.check(selected)?;
        Ok(capability)
    }
    pub(crate) fn check(&self, selected: &SelectedLocalPolicy) -> Result<()> {
        if selected != &self.selected {
            return Err(refused());
        }
        let (args, executable) = self.files.current()?;
        let selected_arg = format!("-datadir={}", selected.datadir.display());
        let port = format!("-rpcport={}", selected.port);
        let args = args.split(|b| *b == 0).collect::<Vec<_>>();
        if !args.contains(&selected_arg.as_bytes())
            || !args.contains(&port.as_bytes())
            || !args.contains(&b"-regtest".as_slice())
            || !args.contains(&b"-rpcbind=127.0.0.1".as_slice())
            || args
                .iter()
                .any(|a| a.starts_with(b"-dustrelayfee=") || a.starts_with(b"-includeconf="))
            || executable != selected.bitcoind
        {
            return Err(refused());
        }
        // Preserve the normal checker: authenticate the current kernel exe link
        // and the independently pinned executable bytes at that exact path.
        let bytes = std::fs::read(&executable).map_err(|_| refused())?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != selected.bitcoind_sha256 {
            return Err(refused());
        }
        self.files.check_lifetime()
    }
}
/// Early bootstrap hygiene only. This validates three live kernel proc FILES
/// and seals inherited slots against unrelated helper execs; it grants no
/// selected policy, process authorization or reusable verification verdict.
pub fn seal_inherited_core_process_descriptors(
    cmdline: RawFd,
    stat: RawFd,
    exe: RawFd,
) -> Result<()> {
    ProcFiles::from_inherited(cmdline, stat, exe).map(drop)
}
struct ProcFiles {
    cmdline: File,
    stat: File,
    exe: File,
    pid: u32,
    start: u64,
}
impl ProcFiles {
    fn from_inherited(cmdline: RawFd, stat: RawFd, exe: RawFd) -> Result<Self> {
        if cmdline < 3 || stat < 3 || exe < 3 || cmdline == stat || cmdline == exe || stat == exe {
            return Err(refused());
        }
        let cmdline = proc_file(cmdline, "cmdline", false)?;
        let stat = proc_file(stat, "stat", false)?;
        let exe = proc_file(exe, "exe", true)?;
        let pid = proc_pid(&cmdline, "cmdline")?;
        // Numeric PIDs can repeat across PID namespaces. All files must belong
        // to the same procfs superblock, as well as the same canonical PID path.
        let device = cmdline.metadata().map_err(|_| refused())?.dev();
        if stat.metadata().map_err(|_| refused())?.dev() != device
            || exe.metadata().map_err(|_| refused())?.dev() != device
            || proc_pid(&stat, "stat")? != pid
            || proc_pid(&exe, "exe")? != pid
        {
            return Err(refused());
        }
        let (_, start) = process_stat(&read_proc(&stat)?, pid)?;
        let files = Self {
            cmdline,
            stat,
            exe,
            pid,
            start,
        };
        files.current()?;
        Ok(files)
    }
    fn check_lifetime(&self) -> Result<()> {
        let (_, start) = process_stat(&read_proc(&self.stat)?, self.pid)?;
        if start != self.start {
            return Err(refused());
        }
        Ok(())
    }
    fn current(&self) -> Result<(Vec<u8>, PathBuf)> {
        self.check_lifetime()?;
        let args = read_proc(&self.cmdline)?;
        if args.is_empty() || args.last() != Some(&0) {
            return Err(refused());
        }
        let mut target = vec![0u8; 4097];
        // This is the actual inherited proc magic-link inode. The empty-path
        // readlink performs the kernel's current-process/ptrace access check.
        let n = unsafe {
            libc::readlinkat(
                self.exe.as_raw_fd(),
                c"".as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if n <= 0 || n as usize >= target.len() {
            return Err(refused());
        }
        target.truncate(n as usize);
        let executable = PathBuf::from(OsString::from_vec(target));
        if !executable.is_absolute() {
            return Err(refused());
        }
        self.check_lifetime()?;
        Ok((args, executable))
    }
}
fn proc_file(fd: RawFd, name: &str, link: bool) -> Result<File> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let descriptor = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0
        || descriptor < 0
        || if link {
            flags & (libc::O_PATH | libc::O_NOFOLLOW) != (libc::O_PATH | libc::O_NOFOLLOW)
        } else {
            flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        }
    {
        return Err(refused());
    }
    // Original bootstrap descriptors must not escape to bitcoin-cli or workers.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, descriptor | libc::FD_CLOEXEC) } < 0 {
        return Err(refused());
    }
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(refused());
    }
    // SAFETY: fcntl returned one new owned descriptor.
    let file = unsafe { File::from_raw_fd(duplicate) };
    let metadata = file.metadata().map_err(|_| refused())?;
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(refused());
    }
    let filesystem = unsafe { filesystem.assume_init() };
    if filesystem.f_type as u64 != 0x9fa0
        || metadata.uid() != unsafe { libc::geteuid() }
        || (if link {
            !metadata.file_type().is_symlink()
        } else {
            !metadata.is_file()
        })
    {
        return Err(refused());
    }
    proc_pid(&file, name)?;
    Ok(file)
}
fn proc_pid(file: &File, name: &str) -> Result<u32> {
    let path =
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|_| refused())?;
    let raw = path.as_os_str().as_bytes();
    let parts = raw.split(|b| *b == b'/').collect::<Vec<_>>();
    if parts.len() != 4
        || !parts[0].is_empty()
        || parts[1] != b"proc"
        || parts[3] != name.as_bytes()
    {
        return Err(refused());
    }
    let value = std::str::from_utf8(parts[2]).map_err(|_| refused())?;
    let pid = value.parse::<u32>().map_err(|_| refused())?;
    if pid == 0 || pid.to_string() != value {
        return Err(refused());
    }
    Ok(pid)
}
fn read_proc(file: &File) -> Result<Vec<u8>> {
    let mut raw = vec![0u8; MAX_PROC_BYTES + 1];
    let n = file.read_at(&mut raw, 0).map_err(|_| refused())?;
    if n == 0 || n > MAX_PROC_BYTES {
        return Err(refused());
    }
    raw.truncate(n);
    Ok(raw)
}
fn process_stat(raw: &[u8], expected: u32) -> Result<(u8, u64)> {
    let raw = std::str::from_utf8(raw).map_err(|_| refused())?;
    let begin = raw.find(" (").ok_or_else(refused)?;
    let end = raw
        .rfind(") ")
        .filter(|end| *end > begin)
        .ok_or_else(refused)?;
    if raw[..begin].parse::<u32>().map_err(|_| refused())? != expected {
        return Err(refused());
    }
    let fields = raw[end + 2..].split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() < 20
        || fields[0].len() != 1
        || matches!(fields[0].as_bytes()[0], b'Z' | b'X' | b'x')
    {
        return Err(refused());
    }
    let start = fields[19].parse::<u64>().map_err(|_| refused())?;
    if start == 0 {
        return Err(refused());
    }
    Ok((fields[0].as_bytes()[0], start))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        io::Write,
        os::unix::fs::OpenOptionsExt,
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn file(pid: u32, name: &str, link: bool) -> File {
        OpenOptions::new()
            .read(true)
            .custom_flags(if link {
                libc::O_PATH | libc::O_NOFOLLOW
            } else {
                libc::O_NOFOLLOW
            })
            .open(format!("/proc/{pid}/{name}"))
            .unwrap()
    }
    fn selected(binary: PathBuf) -> SelectedLocalPolicy {
        let key = |seed: u8| {
            crate::SoftwareSigner::new(
                crate::bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
            )
            .public_key()
        };
        let digest: [u8; 32] = Sha256::digest(std::fs::read(&binary).unwrap()).into();
        SelectedLocalPolicy {
            escrow: crate::Escrow {
                hash: [1; 32],
                claim_key: key(1),
                refund_key: key(2),
                expiry: 500_000_001,
            },
            bitcoind: binary.clone(),
            bitcoind_sha256: digest,
            bitcoin_cli: binary,
            bitcoin_cli_sha256: digest,
            core_version: 280000,
            datadir: PathBuf::from("/tmp/cec-core-proc-component"),
            port: 18443,
            wallet: "component".into(),
            wallet_descriptor_sha256: [2; 32],
            anchor: crate::Cursor {
                height: 1,
                hash: "01".repeat(32).parse().unwrap(),
            },
            claim_fee_reserve: crate::bitcoin::OutPoint {
                txid: "02".repeat(32).parse().unwrap(),
                vout: 0,
            },
            refund_fee_reserve: crate::bitcoin::OutPoint {
                txid: "03".repeat(32).parse().unwrap(),
                vout: 0,
            },
            confirmations: 1,
            maximum_tip_age: 60,
            maximum_scan_blocks: 16,
            minimum_sat_vbyte: 1,
            dust_relay_sat_kvb: 3000,
            incremental_relay_sat_kvb: 1000,
        }
    }
    #[test]
    fn inherited_proc_files_are_live_across_exec_and_refuse_exit_or_crossed_inputs() {
        // Inert kernel/process component only: no Core, RPC, signer or wallet.
        let mut child = Process(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    "read -r marker; exec /bin/sleep 30",
                    "component",
                    "-regtest",
                    "-rpcbind=127.0.0.1",
                    "-rpcport=18443",
                    "-datadir=/tmp/cec-core-proc-component",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        let expected = std::fs::canonicalize("/bin/sh").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while std::fs::read_link(format!("/proc/{pid}/exe")).ok().as_ref() != Some(&expected) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        let cmd = file(pid, "cmdline", false);
        let stat = file(pid, "stat", false);
        let exe = file(pid, "exe", true);
        assert!(
            ProcFiles::from_inherited(stat.as_raw_fd(), cmd.as_raw_fd(), exe.as_raw_fd()).is_err()
        );
        let foreign = file(std::process::id(), "stat", false);
        assert!(
            ProcFiles::from_inherited(cmd.as_raw_fd(), foreign.as_raw_fd(), exe.as_raw_fd())
                .is_err()
        );
        let ordinary = File::open("/dev/null").unwrap();
        assert!(
            ProcFiles::from_inherited(cmd.as_raw_fd(), stat.as_raw_fd(), ordinary.as_raw_fd())
                .is_err()
        );
        let flags = unsafe { libc::fcntl(cmd.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(
            unsafe { libc::fcntl(cmd.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
            0
        );
        let mut files =
            ProcFiles::from_inherited(cmd.as_raw_fd(), stat.as_raw_fd(), exe.as_raw_fd()).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(cmd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert_eq!(files.current().unwrap().1, expected);
        let policy = selected(expected.clone());
        let capability = CurrentCoreProcess::from_inherited_proc_files(
            cmd.as_raw_fd(),
            stat.as_raw_fd(),
            exe.as_raw_fd(),
            &policy,
        )
        .unwrap();
        assert!(capability.check(&policy).is_ok());
        let mut crossed = policy.clone();
        crossed.wallet.push_str("-other");
        assert!(
            capability.check(&crossed).is_err(),
            "live files cannot authorize a different independent policy"
        );
        let original = files.start;
        files.start = original + 1;
        assert!(files.current().is_err());
        files.start = original;
        child.0.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if files
                .current()
                .is_ok_and(|(args, exe)| exe == sleep && args.windows(5).any(|v| v == b"sleep"))
            {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(files.start, original, "exec does not create a new lifetime");
        assert!(
            capability.check(&policy).is_err(),
            "the actual current exe is rechecked, never cached"
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(
            files.current().is_err(),
            "a retained proc-file handle cannot revive a dead original"
        );
    }
}
