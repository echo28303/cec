//! Fresh one-owner S01B services run entirely in the enclosing private tmpfs.
//! This adapter supplies namespace admission and translates the archive worker's
//! complete file graph into its own network-denied tmpfs/PID namespace.
use super::*;
use std::{
    ffi::CString,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, PermissionsExt},
            process::CommandExt,
        },
    },
};

const S07R1_WORKSPACE: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w7r1/protected-worker";
const S05B_WORKSPACE: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w5b1/protected-worker";
const S10_WORKSPACE: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w10r1/protected-worker";
const S09_WORKSPACE: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w09r3/protected-worker";
const WORKSPACE: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native/protected-worker";

pub(super) fn tmpfs(path: &Path) -> Result<()> {
    let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Denied)?;
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    l::need(
        unsafe { libc::statfs(name.as_ptr(), &mut info) } == 0 && info.f_type == libc::TMPFS_MAGIC,
    )
}

/// A normal checkout can never select this route by adding its pathname.
/// The fixture launcher exposes only encrypted account directories from host.
pub(super) fn admission(root: &Path) -> Result<()> {
    l::need(
        l::is_wallet_s01b_root(root)
            || l::is_dpos_s02_root(root)
            || l::is_wallet_s08_root(root)
            || l::is_dpos_b04_root(root)
            || l::is_dpos_b06_root(root)
            || l::is_wallet_s09_root(root)
            || l::is_wallet_s05b_root(root)
            || l::is_wallet_gui_s11_root(root)
            || l::is_wallet_s07r1_root(root)
            || l::is_wallet_w06_s06_root(root)
            || l::is_wallet_w06_s09_root(root)
            || l::is_wallet_w06_s10_root(root)
            || l::is_wallet_s10_root(root),
    )?;
    l::require_protected_local_namespace(root)
}

pub(super) struct WorkerCall {
    directory: PathBuf,
    outputs: Vec<(PathBuf, PathBuf, usize)>,
    pub command: Command,
}
impl Drop for WorkerCall {
    fn drop(&mut self) {
        // Every file here is confined to tmpfs, including failed crypto output.
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
impl WorkerCall {
    pub(super) fn finish(&self) -> Result<()> {
        for (temporary, destination, bound) in &self.outputs {
            let bytes = l::read(temporary, *bound)?;
            // Preserve original exclusive publication and exact retry semantics.
            l::write(destination, &bytes)?;
        }
        Ok(())
    }
}

pub(super) fn worker(driver: &Driver, role: u8, paths: &[&Path]) -> Result<WorkerCall> {
    let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    admission(&root)?;
    let owner = driver.sender.work.parent().ok_or(Error::Denied)?;
    let s02 = l::is_dpos_s02_root(&root);
    let selected_workspace = if l::is_dpos_b04_root(&root) {
        l::need(owner == root.join("p") || owner == root.join("q"))?;
        root.join(if owner == root.join("q") {
            "recipient-protected-worker"
        } else {
            "protected-worker"
        })
    } else {
        l::need(!s02 || owner == root.join("p"))?;
        root.join("protected-worker")
    };
    let workspace = if (l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root))
        || s02
        || l::is_wallet_w06_s06_root(&root)
        || l::is_wallet_w06_s09_root(&root)
        || l::is_wallet_w06_s10_root(&root)
        || l::is_wallet_gui_s11_root(&root)
    {
        selected_workspace.to_str().ok_or(Error::Denied)?
    } else if l::is_wallet_s07r1_root(&root) {
        S07R1_WORKSPACE
    } else if l::is_wallet_s05b_root(&root) {
        S05B_WORKSPACE
    } else if l::is_wallet_s10_root(&root) {
        S10_WORKSPACE
    } else if l::is_wallet_s09_root(&root) {
        S09_WORKSPACE
    } else {
        WORKSPACE
    };
    l::need(driver.sender.pair.capacity == w::Capacity::DposI5LocalV1)?;
    let input_count = match role {
        2 | 3 => {
            l::need(paths.len() == 4)?;
            2
        }
        4 | 5 => {
            l::need(paths.len() == 2)?;
            1
        }
        _ => return Err(Error::Denied),
    };
    let endpoint = driver.sender.work.parent().ok_or(Error::Denied)?;
    let initial = [
        driver.sender.original.clone(),
        driver.owner_backend.clone(),
        endpoint.join("enrollment"),
        if driver.restored_s02 {
            endpoint.join("restore-inputs/service-recovery")
        } else {
            endpoint.join("original-recovery-kit")
        },
        endpoint.join("sa/config"),
        endpoint.join("sb/config"),
    ];
    let bounds = [160, 234, 16384, 16384, 16384, 16384];
    // S02's enclosing mount hides the historical fixture roots that select
    // /dev/shm channels. The exact payer endpoint is already on checked tmpfs.
    let scratch = if s02 { owner } else { Path::new("/dev/shm") };
    let directory = scratch.join(format!("cec-s01b-worker-{}", hex_id(&l::random()?)));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|_| Error::StorageUnavailable)?;
    tmpfs(&directory)?;
    let mut call = WorkerCall {
        directory,
        outputs: Vec::new(),
        command: Command::new("/usr/bin/bwrap"),
    };
    let mut request = b"PNDRS17A\x07".to_vec();
    request.push(role);
    for (index, (source, bound)) in initial.iter().zip(bounds).enumerate() {
        let name = format!("input-{index}");
        l::write(&call.directory.join(&name), &l::read(source, bound)?)?;
        path_blob(&mut request, &Path::new(workspace).join(name))?;
    }
    let operation_root = if l::is_dpos_b04_root(&root) {
        owner.to_path_buf()
    } else {
        root.join("p")
    };
    for (index, source) in paths.iter().enumerate() {
        // Only original provider/coordinator DATA can be translated. An account
        // or arbitrary host path cannot become an extra mount/input.
        l::need(source.starts_with(&operation_root))?;
        let name = format!("operation-{index}");
        let bound = match (role, index) {
            (2, 0) | (3, 3) => 4096,
            (2, 1) | (3, 2) => current_local::raw_limit(driver.sender.pair.capacity),
            (2, 2) | (3, 0) => 5623,
            (2, 3) | (3, 1) => current_local::sealed_limit(driver.sender.pair.capacity),
            (4, 0) | (5, 1) => control_plain_bytes(driver.sender.pair.capacity),
            (4, 1) | (5, 0) => control_bytes(driver.sender.pair.capacity) as usize,
            _ => return Err(Error::Denied),
        };
        if index < input_count {
            l::write(&call.directory.join(&name), &l::read(source, bound)?)?;
        } else {
            call.outputs
                .push((call.directory.join(&name), source.to_path_buf(), bound));
        }
        path_blob(&mut request, &Path::new(workspace).join(name))?;
    }
    l::write(&call.directory.join("request"), &request)?;
    let fd = driver.owner_worker.as_raw_fd();
    call.command.args([
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]);
    // These directories contain only the exact runtime libraries admitted by
    // the enclosing empty-filesystem launcher, never a host source checkout.
    for path in ["/usr/lib", "/lib", "/lib64"] {
        if Path::new(path).exists() {
            call.command.args(["--ro-bind", path, path]);
        }
    }
    let mut parents = Path::new(workspace)
        .ancestors()
        .filter(|path| *path != Path::new("/"))
        .collect::<Vec<_>>();
    parents.reverse();
    for path in parents {
        call.command.args(["--perms", "0700", "--dir"]).arg(path);
    }
    call.command
        .args(["--ro-bind-fd", &fd.to_string(), "/archive-worker", "--bind"])
        .arg(&call.directory)
        .arg(workspace)
        .args([
            "--remount-ro",
            "/proc",
            "--chdir",
            workspace,
            "--setenv",
            "HOME",
            workspace,
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--",
            "/archive-worker",
        ])
        .arg(Path::new(workspace).join("request"));
    unsafe {
        call.command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fd > 3 && libc::close_range(3, fd as u32 - 1, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::close_range(fd as u32 + 1, u32::MAX, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(call)
}

/// Import three explicitly supplied original inputs from the restore worker's
/// private tmpfs channel. Matching paths alone confer no authority: rebind still
/// checks original pair equality, signed kit and a fresh real control decrypt.
pub(super) fn rebind_inputs(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    admission(&root)?;
    let s02 = l::is_dpos_s02_root(&root);
    if l::is_dpos_b04_root(&root) || s02 {
        l::need(driver.sender.work == root.join("p/send"))?;
    }
    let mut r = l::Cursor::new(body);
    if ((l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root))
        || s02
        || l::is_wallet_s09_root(&root)
        || l::is_wallet_s05b_root(&root)
        || l::is_wallet_gui_s11_root(&root)
        || (l::is_wallet_w06_s06_root(&root) || l::is_wallet_w06_s09_root(&root)))
        || l::is_wallet_s10_root(&root)
    {
        // The source-denied destination has its own tmpfs namespace. Carry only
        // its explicitly recovered original factors over the existing private
        // Unix transport, never a source/provider filesystem alias.
        r.tag(b"PNDRW09REBIND\x01")?;
        let original = r.blob(160)?.to_vec();
        let backend = r.blob(234)?.to_vec();
        let recovery = r.blob(16384)?.to_vec();
        r.end()?;
        l::need(original.as_slice() == driver.sender.pair.original && backend.len() == 234)?;
        let destination = root.join("p/restore-inputs");
        s26::directory(&destination)?;
        tmpfs(&destination)?;
        let mut normalized = Vec::new();
        for (name, bytes) in ["original", "software-backend", "service-recovery"]
            .into_iter()
            .zip([original, backend, recovery])
        {
            let path = destination.join(name);
            s26::stable(&path, &bytes)?;
            path_blob(&mut normalized, &path)?;
        }
        return Ok(normalized);
    }
    let mut paths = Vec::new();
    for expected in ["original", "software-backend", "service-recovery"] {
        let value = std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?;
        let path = PathBuf::from(value);
        l::need(
            path.is_absolute()
                && path.file_name().and_then(|s| s.to_str()) == Some(expected)
                && path.components().all(|c| {
                    matches!(
                        c,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    )
                }),
        )?;
        paths.push(path);
    }
    r.end()?;
    let parent = paths[0].parent().ok_or(Error::Denied)?;
    l::need(
        parent.parent() == Some(Path::new("/dev/shm"))
            && parent
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("cec-protected-"))
            && paths.iter().all(|path| path.parent() == Some(parent)),
    )?;
    pndr_mailbox::private_root(parent)?;
    tmpfs(parent)?;
    let bytes = paths
        .iter()
        .zip([160, 234, 16384])
        .map(|(path, bound)| l::read(path, bound))
        .collect::<Result<Vec<_>>>()?;
    l::need(bytes[0].as_slice() == driver.sender.pair.original && bytes[1].len() == 234)?;
    let destination = root.join("p/restore-inputs");
    s26::directory(&destination)?;
    tmpfs(&destination)?;
    let mut normalized = Vec::new();
    for (name, bytes) in ["original", "software-backend", "service-recovery"]
        .into_iter()
        .zip(bytes)
    {
        let path = destination.join(name);
        s26::stable(&path, &bytes)?;
        path_blob(&mut normalized, &path)?;
    }
    Ok(normalized)
}
