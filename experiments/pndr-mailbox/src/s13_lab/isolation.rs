//! S21 fresh-process view, using the maintained S19 bubblewrap mechanism.
//! This masks retained task state, not a hostile-root or whole-host boundary.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::{
        fd::AsRawFd,
        unix::{fs::FileTypeExt, process::CommandExt},
    },
    process::Command,
};

#[derive(Clone)]
pub struct Spec {
    hidden: Vec<PathBuf>,
    readonly: Vec<PathBuf>,
    writable: Vec<PathBuf>,
    sockets: Vec<PathBuf>,
    // View-only parents retain unavailable enrolled endpoints as transport
    // absence. No old provider directory contents are mounted through them.
    empty_directories: Vec<PathBuf>,
}
struct Pinned {
    path: PathBuf,
    file: File,
    directory: bool,
}
fn canonical(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.components().all(|part| {
                matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }),
    )?;
    for ancestor in path.ancestors() {
        let meta = std::fs::symlink_metadata(ancestor).map_err(|_| Error::StorageUnavailable)?;
        need(!meta.file_type().is_symlink())?;
        if ancestor != path {
            need(meta.is_dir())?;
        }
    }
    Ok(())
}
fn pin(path: &Path, directory: bool, socket: bool) -> Result<Pinned> {
    canonical(path)?;
    let observed = std::fs::symlink_metadata(path).map_err(|_| Error::StorageUnavailable)?;
    need(
        observed.uid() == unsafe { libc::geteuid() }
            && if directory {
                observed.is_dir() && observed.mode() & 0o7777 == 0o700
            } else if socket {
                observed.file_type().is_socket() && observed.mode() & 0o7777 == 0o600
            } else {
                observed.is_file()
                    && matches!(
                        observed.mode() & 0o7777,
                        0o600 | 0o400 | 0o444 | 0o500 | 0o555
                    )
            },
    )?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let actual = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        observed.dev() == actual.dev()
            && observed.ino() == actual.ino()
            && observed.mode() == actual.mode(),
    )?;
    Ok(Pinned {
        path: path.to_owned(),
        file,
        directory,
    })
}
fn fresh_directory(path: &Path) -> Result<()> {
    inside(path)?;
    need(!path.exists())?;
    std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)
}
impl Spec {
    /// Pins all source inodes before masking parents. Only these descriptors
    /// lose CLOEXEC in the forked child; the parent keeps its private FD flags.
    pub fn command(&self, program: &Path, arguments: &[std::ffi::OsString]) -> Result<Command> {
        need(!self.hidden.is_empty() && !self.writable.is_empty())?;
        let mut seen = BTreeSet::new();
        let mut hidden = self.hidden.clone();
        hidden.sort();
        let mut masks = Vec::<PathBuf>::new();
        for path in hidden {
            need(path.starts_with(l::PRIVATE_S21))?;
            let _pin = pin(&path, true, false)?;
            if !masks.iter().any(|root| path.starts_with(root)) {
                masks.push(path);
            }
        }
        let mut readonly = Vec::new();
        for path in &self.readonly {
            if seen.insert(path.clone()) {
                let metadata =
                    std::fs::symlink_metadata(path).map_err(|_| Error::StorageUnavailable)?;
                readonly.push(pin(path, metadata.is_dir(), false)?);
            }
        }
        let mut writable = Vec::new();
        for path in &self.writable {
            need(
                path.starts_with(l::PRIVATE_S21)
                    && seen.insert(path.clone())
                    && !masks
                        .iter()
                        .any(|root| path == root || root.starts_with(path)),
            )?;
            need(
                !readonly
                    .iter()
                    .any(|r| path.starts_with(&r.path) || r.path.starts_with(path)),
            )?;
            writable.push(pin(path, true, false)?);
        }
        let mut sockets = Vec::new();
        for path in &self.sockets {
            need(seen.insert(path.clone()) && masks.iter().any(|root| path.starts_with(root)))?;
            sockets.push(pin(path, false, true)?);
        }
        let mut empty_directories = self.empty_directories.clone();
        empty_directories.sort_by_key(|path| (path.components().count(), path.clone()));
        empty_directories.dedup();
        for path in &empty_directories {
            // Host checks establish the original path and ownership only. The
            // child receives a new empty directory after the enclosing mask.
            need(
                masks
                    .iter()
                    .any(|root| path != root && path.starts_with(root)),
            )?;
            let _original_parent = pin(path, true, false)?;
            need(!readonly.iter().any(|entry| {
                entry.path.starts_with(path) || (entry.directory && path.starts_with(&entry.path))
            }))?;
            need(
                !writable
                    .iter()
                    .any(|entry| entry.path.starts_with(path) || path.starts_with(&entry.path)),
            )?;
        }
        let mut command = Command::new("/usr/bin/bwrap");
        command.args([
            "--die-with-parent",
            "--unshare-pid",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]);
        for path in &masks {
            command.args(["--perms", "0700", "--tmpfs"]).arg(path);
        }
        for path in &empty_directories {
            command.args(["--perms", "0700", "--dir"]).arg(path);
        }
        // Read-only directory first; exact files and socket inodes may narrow
        // paths within it afterward. No old containing directory is exposed.
        readonly.sort_by_key(|p| (!p.directory, p.path.components().count()));
        let mut descriptors = Vec::new();
        for (entries, option) in [
            (&readonly, "--ro-bind-fd"),
            (&writable, "--bind-fd"),
            (&sockets, "--ro-bind-fd"),
        ] {
            for entry in entries {
                command
                    .args(["--perms", "0700", "--dir"])
                    .arg(entry.path.parent().ok_or(Error::Invalid)?);
                command
                    .arg(option)
                    .arg(entry.file.as_raw_fd().to_string())
                    .arg(&entry.path);
                descriptors.push(entry.file.as_raw_fd());
            }
        }
        command
            .arg("--chdir")
            .arg(&self.writable[0])
            .arg("--")
            .arg(program)
            .args(arguments);
        // Keep owned files alive in the closure until exec has inherited them.
        unsafe {
            command.pre_exec(move || {
                let _pins = (&readonly, &writable, &sockets);
                for descriptor in &descriptors {
                    let flags = libc::fcntl(*descriptor, libc::F_GETFD);
                    if flags < 0
                        || libc::fcntl(*descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Ok(command)
    }
}
// Only the original fresh workspace and one explicit corrected cold-process
// workspace are permitted. A continuation cannot widen the mounted task view.
fn validate_cold_paths(work: &Path, actor: &Path, native: &Path) -> Result<()> {
    need(l::is_s21_path(work) && work != Path::new(l::PRIVATE_S21))?;
    need(
        (actor == work.join("u") && native == work.join("cold-native"))
            || (actor == work.join("u2") && native == work.join("cold-native2")),
    )
}
fn validate_cold_context(context: &ColdContext) -> Result<()> {
    validate_cold_paths(&context.work, &context.actor_work, &context.native_work)?;
    need(context.config.work == context.work)?;
    for (index, root) in context.roots.iter().enumerate() {
        need(
            root == &context
                .work
                .join(format!("{}", (b'a' + index as u8) as char)),
        )?;
    }
    Ok(())
}
/// The native publication transport passes file paths. Its two cold processes
/// share only newly recovered outputs and a fresh native output directory.
pub fn cold_actor_spec(rt: &Runtime, work: &Path, sockets: Vec<PathBuf>) -> Result<Spec> {
    cold_actor_context(&ColdContext::from_runtime(rt), work, sockets)
}
pub fn cold_actor_context(
    context: &ColdContext,
    work: &Path,
    sockets: Vec<PathBuf>,
) -> Result<Spec> {
    validate_cold_context(context)?;
    need(work == context.actor_work)?;
    let expected: BTreeSet<_> = [
        context.roots[1].join("m.sock"),
        context.roots[2].join("m.sock"),
    ]
    .into_iter()
    .collect();
    need(sockets.len() == 2 && sockets.iter().cloned().collect::<BTreeSet<_>>() == expected)?;
    fresh_directory(&context.native_work)?;
    fresh_directory(work)?;
    cold_context_spec(
        context,
        vec![work.to_owned(), context.native_work.clone()],
        sockets,
        Vec::new(),
    )
}
// Public recovery input selection is an exact finite layout. The directory
// itself is never mounted: an extra entry, symlink or hard-linked private alias
// cannot become readable through this route.
fn validate_recovery_layout(
    root: &Path,
    request: &Path,
    history: &Path,
    forbidden: &[PathBuf],
) -> Result<()> {
    need(
        l::is_s21_path(root)
            && root != Path::new(l::PRIVATE_S21)
            && root
                .file_name()
                .is_some_and(|name| name == "recovery_inputs")
            && request == root.join("trust_request.json")
            && history == root.join("blocks"),
    )?;
    for path in forbidden {
        need(!root.starts_with(path) && !path.starts_with(root))?;
    }
    Ok(())
}
fn exact_entries(directory: &Path, names: &[&str]) -> Result<()> {
    let _directory = pin(directory, true, false)?;
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(directory).map_err(|_| Error::StorageUnavailable)? {
        let name = entry.map_err(|_| Error::StorageUnavailable)?.file_name();
        let name = name.to_str().ok_or(Error::Invalid)?;
        need(names.contains(&name) && found.insert(name.to_owned()))?;
    }
    need(found.len() == names.len())
}
fn checked_public_file(path: &Path) -> Result<()> {
    let selected = pin(path, false, false)?;
    let metadata = selected
        .file
        .metadata()
        .map_err(|_| Error::StorageUnavailable)?;
    need(
        metadata.is_file()
            && metadata.nlink() == 1
            && matches!(metadata.mode() & 0o7777, 0o600 | 0o400),
    )
}
// This fixture schema has six ASCII string fields. Refuse alternate JSON forms
// rather than adding a permissive parser or a dependency to the locked graph.
fn trust_fields(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    fn space(raw: &[u8], at: &mut usize) {
        while raw.get(*at).is_some_and(|v| v.is_ascii_whitespace()) {
            *at += 1;
        }
    }
    fn token(raw: &[u8], at: &mut usize, wanted: u8) -> Result<()> {
        space(raw, at);
        need(raw.get(*at) == Some(&wanted))?;
        *at += 1;
        Ok(())
    }
    fn string(raw: &[u8], at: &mut usize) -> Result<String> {
        token(raw, at, b'"')?;
        let begin = *at;
        while let Some(value) = raw.get(*at) {
            if *value == b'"' {
                let value = std::str::from_utf8(&raw[begin..*at])
                    .map_err(|_| Error::Invalid)?
                    .to_owned();
                *at += 1;
                return Ok(value);
            }
            need((0x20..=0x7e).contains(value) && *value != b'\\' && *at - begin < 4096)?;
            *at += 1;
        }
        Err(Error::Invalid)
    }
    need(raw.len() <= 262144)?;
    let mut at = 0;
    token(raw, &mut at, b'{')?;
    let mut result = BTreeMap::new();
    loop {
        let key = string(raw, &mut at)?;
        token(raw, &mut at, b':')?;
        let value = string(raw, &mut at)?;
        need(result.len() < 6 && result.insert(key, value).is_none())?;
        space(raw, &mut at);
        match raw.get(at) {
            Some(b',') => at += 1,
            Some(b'}') => {
                at += 1;
                break;
            }
            _ => return Err(Error::Invalid),
        }
    }
    space(raw, &mut at);
    need(at == raw.len() && result.len() == 6)?;
    Ok(result)
}
fn validate_trust_request(raw: &[u8], root: &Path, helper: &Executable) -> Result<()> {
    let mut fields = trust_fields(raw)?;
    for (name, path) in [
        ("profile_directory", root.join("profile")),
        ("engine_genesis", root.join("engine-genesis.json")),
        ("native_helper", helper.path.clone()),
    ] {
        need(fields.remove(name).as_deref() == path.to_str())?;
    }
    let expected = helper
        .sha256
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect::<String>();
    need(fields.remove("native_helper_sha256").as_deref() == Some(expected.as_str()))?;
    for name in ["engine_genesis_sha256", "config_hash"] {
        let value = fields.remove(name).ok_or(Error::Invalid)?;
        need(
            value.len() == 64
                && value
                    .bytes()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v)),
        )?;
    }
    need(fields.is_empty())
}
fn public_recovery_files(root: &Path, helper: &Executable) -> Result<Vec<PathBuf>> {
    exact_entries(
        root,
        &[
            "trust_request.json",
            "engine-genesis.json",
            "profile",
            "blocks",
        ],
    )?;
    let profile = [
        "crypto-profile.json",
        "crypto-lock.json",
        "verification-key.bin",
        "Cargo.lock",
    ];
    let blocks = [
        "block-1.json",
        "commit-1.json",
        "block-2.json",
        "commit-2.json",
        "block-3.json",
        "commit-3.json",
    ];
    exact_entries(&root.join("profile"), &profile)?;
    exact_entries(&root.join("blocks"), &blocks)?;
    let mut selected = vec![
        root.join("trust_request.json"),
        root.join("engine-genesis.json"),
    ];
    selected.extend(profile.map(|name| root.join("profile").join(name)));
    selected.extend(blocks.map(|name| root.join("blocks").join(name)));
    for path in &selected {
        checked_public_file(path)?;
    }
    validate_trust_request(
        &read(&root.join("trust_request.json"), 262144)?,
        root,
        helper,
    )?;
    Ok(selected)
}
fn cold_context_spec(
    context: &ColdContext,
    writable: Vec<PathBuf>,
    sockets: Vec<PathBuf>,
    extra: Vec<PathBuf>,
) -> Result<Spec> {
    validate_cold_context(context)?;
    let rotation = context
        .config
        .native
        .rotation
        .as_ref()
        .ok_or(Error::Invalid)?;
    let mut forbidden = vec![
        rotation.fixture_directory.clone(),
        rotation.case_directory.clone(),
        context.work.clone(),
        rotation.issuer_file.clone(),
    ];
    forbidden.extend(writable.iter().cloned());
    forbidden.extend(extra.iter().cloned());
    validate_recovery_layout(
        &rotation.recovery_inputs,
        &context.config.native.trust_request,
        &context.config.native.history,
        &forbidden,
    )?;
    let public_files = public_recovery_files(&rotation.recovery_inputs, &rotation.history_helper)?;
    let clock_directory = context.clock.parent().ok_or(Error::Invalid)?;
    need(
        clock_directory
            .file_name()
            .is_some_and(|name| name == "clock"),
    )?;
    for entry in std::fs::read_dir(clock_directory).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        need(matches!(entry.file_name().to_str(), Some("t" | "t.next")))?;
        let _clock = pin(&entry.path(), false, false)?;
    }
    let mut readonly = vec![
        context.config.bootstrap.original.clone(),
        context.config.bootstrap.backend.clone(),
        context.envelope.clone(),
        clock_directory.to_owned(),
        context.work.join("roster"),
        context.config.coordinator.path.clone(),
        context.config.bootstrap.helper.clone(),
        context.config.owner_transport.path.clone(),
        context.config.native.driver.path.clone(),
        context.config.native.verifier.path.clone(),
        rotation.contact_worker.path.clone(),
        rotation.history_helper.path.clone(),
    ];
    if let Some(worker) = &context.config.native.nd1_worker {
        readonly.push(worker.path.clone());
    }
    readonly.extend(public_files);
    readonly.extend(extra);
    Ok(Spec {
        hidden: vec![
            PathBuf::from(l::PRIVATE_S21),
            rotation.fixture_directory.clone(),
            rotation.case_directory.clone(),
        ],
        readonly,
        writable,
        sockets,
        // These four parents are the exact paths encoded by bootstrap into
        // the original enrollment's endpoints. A/D remain empty and unreachable;
        // only the caller-selected B/C socket inodes are bound separately.
        empty_directories: context.roots.to_vec(),
    })
}
pub fn cold_native_spec(rt: &Runtime, work: &Path, endpoint: &Path) -> Result<Spec> {
    cold_native_context(&ColdContext::from_runtime(rt), work, endpoint)
}
fn validate_native_selection(
    context_work: &Path,
    actor: &Path,
    native: &Path,
    work: &Path,
    endpoint: &Path,
) -> Result<()> {
    validate_cold_paths(context_work, actor, native)?;
    need(work != native && work.starts_with(native) && endpoint == actor.join("c.sock"))
}
pub fn cold_native_context(context: &ColdContext, work: &Path, endpoint: &Path) -> Result<Spec> {
    validate_cold_context(context)?;
    validate_native_selection(
        &context.work,
        &context.actor_work,
        &context.native_work,
        work,
        endpoint,
    )?;
    cold_context_spec(
        context,
        vec![work.to_owned()],
        vec![endpoint.to_owned()],
        // Only this attempt's newly recovered actor outputs may be shared;
        // previous u/o/n paths remain masked and are never rebound.
        vec![context.actor_work.clone()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::net::{UnixListener, UnixStream},
        process::{ExitStatus, Stdio},
        time::{Duration, Instant},
    };
    #[test]
    fn cold_context_refuses_cross_attempt_or_unbounded_workspaces() {
        let work = PathBuf::from(l::PRIVATE_S21).join("allocation");
        let original = (work.join("u"), work.join("cold-native"));
        let resumed = (work.join("u2"), work.join("cold-native2"));
        for (actor, native) in [&original, &resumed] {
            assert!(validate_cold_paths(&work, actor, native).is_ok());
            assert!(
                validate_native_selection(
                    &work,
                    actor,
                    native,
                    &native.join("n0"),
                    &actor.join("c.sock")
                )
                .is_ok()
            );
            assert!(
                validate_native_selection(&work, actor, native, native, &actor.join("c.sock"))
                    .is_err()
            );
        }
        assert!(validate_cold_paths(&work, &original.0, &resumed.1).is_err());
        assert!(validate_cold_paths(&work, &resumed.0, &original.1).is_err());
        assert!(validate_cold_paths(&work, &work.join("u3"), &work.join("cold-native3")).is_err());
        assert!(validate_cold_paths(Path::new(l::PRIVATE_S21), &original.0, &original.1).is_err());
        assert!(
            validate_native_selection(
                &work,
                &resumed.0,
                &resumed.1,
                &original.1.join("n0"),
                &resumed.0.join("c.sock")
            )
            .is_err()
        );
        assert!(
            validate_native_selection(
                &work,
                &resumed.0,
                &resumed.1,
                &resumed.1.join("n0"),
                &original.0.join("c.sock")
            )
            .is_err()
        );
        assert!(
            validate_native_selection(
                &work,
                &resumed.0,
                &resumed.1,
                &work.join("cold-native2-other/n0"),
                &resumed.0.join("c.sock")
            )
            .is_err()
        );
    }
    #[test]
    fn recovery_layout_rejects_broad_old_and_controller_roots() {
        let allocation = PathBuf::from(l::PRIVATE_S21).join("allocation");
        let root = allocation.join("recovery_inputs");
        let forbidden = vec![
            allocation.join("source"),
            allocation.join("cases"),
            PathBuf::from(l::PRIVATE_S21).join("controller"),
            allocation.join("cases/issuer"),
        ];
        let valid = |root: &Path, forbidden: &[PathBuf]| {
            validate_recovery_layout(
                root,
                &root.join("trust_request.json"),
                &root.join("blocks"),
                forbidden,
            )
        };
        assert!(valid(&root, &forbidden).is_ok());
        assert!(valid(Path::new(l::PRIVATE_S21), &forbidden).is_err());
        assert!(valid(&allocation, &forbidden).is_err());
        assert!(valid(&root, &[root.join("old-issuer")]).is_err());
        assert!(valid(&root, &[allocation]).is_err());
        assert!(valid(&root, &[root.clone()]).is_err());
        assert!(
            validate_recovery_layout(&root, &root.join("other.json"), &root.join("blocks"), &[])
                .is_err()
        );
        assert!(
            validate_recovery_layout(
                &root,
                &root.join("trust_request.json"),
                &root.join("../source"),
                &[]
            )
            .is_err()
        );
    }
    #[test]
    fn recovery_trust_request_refuses_hidden_or_unknown_dependencies() {
        let root = PathBuf::from(l::PRIVATE_S21).join("allocation/recovery_inputs");
        let helper = Executable {
            path: PathBuf::from("/approved/immutable-history-helper"),
            sha256: [7; 32],
        };
        let hash = "07".repeat(32);
        let raw = format!(
            "{{\"profile_directory\":\"{}/profile\",\"engine_genesis\":\"{}/engine-genesis.json\",\"native_helper\":\"/approved/immutable-history-helper\",\"native_helper_sha256\":\"{}\",\"engine_genesis_sha256\":\"{}\",\"config_hash\":\"{}\"}}",
            root.display(),
            root.display(),
            hash,
            hash,
            hash
        );
        assert!(validate_trust_request(raw.as_bytes(), &root, &helper).is_ok());
        let wrong = raw.replace("/profile", "/../source");
        assert!(validate_trust_request(wrong.as_bytes(), &root, &helper).is_err());
        let wrong = raw.replace("/approved/immutable-history-helper", "/retained/issuer");
        assert!(validate_trust_request(wrong.as_bytes(), &root, &helper).is_err());
        let wrong = raw.replace("\"config_hash\"", "\"unknown_field\"");
        assert!(validate_trust_request(wrong.as_bytes(), &root, &helper).is_err());
        let wrong = raw.replace("\"config_hash\"", "\"engine_genesis_sha256\"");
        assert!(validate_trust_request(wrong.as_bytes(), &root, &helper).is_err());
        let wrong = raw.replace("/profile", "\\u002fprofile");
        assert!(validate_trust_request(wrong.as_bytes(), &root, &helper).is_err());
        let wrong = raw.replace(&hash, &"x".repeat(64));
        assert!(validate_trust_request(wrong.as_bytes(), &root, &helper).is_err());
    }
    #[test]
    #[ignore = "child of explicit S21 filesystem-isolation component preflight"]
    fn isolation_probe_child() {
        let marker = PathBuf::from(std::env::var_os("CEC_PNDR_ISO_MARKER").expect("ISO_INPUT"));
        let output = PathBuf::from(std::env::var_os("CEC_PNDR_ISO_OUTPUT").expect("ISO_INPUT"));
        let endpoint = PathBuf::from(std::env::var_os("CEC_PNDR_ISO_SOCKET").expect("ISO_INPUT"));
        let missing = PathBuf::from(std::env::var_os("CEC_PNDR_ISO_ABSENT").expect("ISO_INPUT"));
        // The actual laboratory transport calls the same private_root gate as
        // migration Client::exchange; no capability or provider is constructed.
        assert!(matches!(l::exchange(&missing, b"", 4), Err(Error::Denied)));
        for name in ["CEC_PNDR_ISO_EMPTY_A", "CEC_PNDR_ISO_EMPTY_D"] {
            let unavailable = PathBuf::from(std::env::var_os(name).expect("ISO_INPUT"));
            let parent = unavailable.parent().expect("ISO_INPUT");
            let metadata = std::fs::metadata(parent).expect("ISO_EMPTY_PARENT");
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o7777, 0o700);
            assert_eq!(
                std::fs::read_dir(parent).expect("ISO_EMPTY_PARENT").count(),
                0
            );
            assert!(matches!(
                l::exchange(&unavailable, b"", 4),
                Err(Error::StorageUnavailable)
            ));
            assert!(matches!(std::fs::read(parent.join("old-state")), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound));
        }
        assert!(
            matches!(std::fs::read(&marker), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
        assert!(
            matches!(std::fs::read(endpoint.parent().expect("ISO_INPUT").join("old-state")), Err(error)
            if error.kind() == std::io::ErrorKind::NotFound)
        );
        let mut stream = UnixStream::connect(endpoint).expect("ISO_CONNECT");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("ISO_TIMEOUT");
        stream.write_all(b"S21!").expect("ISO_WRITE");
        let mut answer = [0; 4];
        stream.read_exact(&mut answer).expect("ISO_READ");
        assert_eq!(&answer, b"PASS");
        write(&output, b"S21_ISOLATION_CHILD_PASS\n").expect("ISO_OUTPUT");
    }
    #[test]
    #[ignore = "explicit bounded S21 bwrap component: no wallet, crypto or provider fixture"]
    fn s21_filesystem_isolation_component() {
        assert!(component().is_ok(), "S21_ISOLATION_COMPONENT_FAILED");
    }
    fn component() -> Result<()> {
        let parent = PathBuf::from(std::env::var_os("PNDR_S13_PRIVATE_DIR").ok_or(Error::Invalid)?);
        need(l::is_s21_path(&parent))?;
        let _parent = pin(&parent, true, false)?;
        let nonce = l::random()?[..4]
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>();
        let root = parent.join(format!("i-{nonce}"));
        fresh_directory(&root)?;
        let retained = root.join("r");
        let fresh = root.join("f");
        fresh_directory(&retained)?;
        fresh_directory(&fresh)?;
        let marker = retained.join("comparison");
        let output = fresh.join("result");
        write(&marker, b"S21_ISOLATION_COMPONENT_MARKER\n")?;
        // The actual inode gate refuses hidden-state aliases before bwrap.
        let symlink = retained.join("symlink");
        std::os::unix::fs::symlink(&marker, &symlink).map_err(|_| Error::StorageUnavailable)?;
        need(checked_public_file(&symlink).is_err())?;
        std::fs::remove_file(&symlink).map_err(|_| Error::StorageUnavailable)?;
        let alias = retained.join("hardlink");
        std::fs::hard_link(&marker, &alias).map_err(|_| Error::StorageUnavailable)?;
        need(checked_public_file(&alias).is_err())?;
        std::fs::remove_file(&alias).map_err(|_| Error::StorageUnavailable)?;
        let original_a = retained.join("a");
        let original_b = retained.join("b");
        let original_d = retained.join("d");
        let absent_parent = retained.join("absent-view");
        for path in [&original_a, &original_b, &original_d, &absent_parent] {
            fresh_directory(path)?;
            write(
                &path.join("old-state"),
                b"S21_ISOLATION_OLD_DIRECTORY_MARKER\n",
            )?;
        }
        let endpoint = original_b.join("s.sock");
        need(endpoint.as_os_str().len() <= 100)?;
        let listener = UnixListener::bind(&endpoint).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        let spec = Spec {
            hidden: vec![retained],
            readonly: Vec::new(),
            writable: vec![fresh.clone()],
            sockets: vec![endpoint.clone()],
            empty_directories: vec![original_a.clone(), original_b, original_d.clone()],
        };
        let args = [
            "--exact",
            "isolation::tests::isolation_probe_child",
            "--ignored",
            "--nocapture",
        ]
        .map(std::ffi::OsString::from);
        let executable = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
        let mut outside = spec.clone();
        outside.empty_directories = vec![fresh.clone()];
        need(outside.command(&executable, &args).is_err())?;
        let mut exposed = spec.clone();
        exposed.readonly.push(original_a.clone());
        need(exposed.command(&executable, &args).is_err())?;
        let mut command = spec.command(&executable, &args)?;
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RUST_BACKTRACE", "0")
            .env("CEC_PNDR_ISO_MARKER", &marker)
            .env("CEC_PNDR_ISO_OUTPUT", &output)
            .env("CEC_PNDR_ISO_SOCKET", &endpoint)
            .env("CEC_PNDR_ISO_ABSENT", absent_parent.join("m.sock"))
            .env("CEC_PNDR_ISO_EMPTY_A", original_a.join("m.sock"))
            .env("CEC_PNDR_ISO_EMPTY_D", original_d.join("m.sock"))
            .stdin(Stdio::null())
            .stdout(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(root.join("stdout"))
                    .map_err(|_| Error::StorageUnavailable)?,
            )
            .stderr(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(root.join("stderr"))
                    .map_err(|_| Error::StorageUnavailable)?,
            )
            .process_group(0);
        let mut child = command.spawn().map_err(|_| Error::StorageUnavailable)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let result = (|| -> Result<ExitStatus> {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(_) => return Err(Error::StorageUnavailable),
                }
                if child
                    .try_wait()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_some()
                    || Instant::now() >= deadline
                {
                    return Err(Error::Busy);
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut request = [0; 4];
            stream
                .read_exact(&mut request)
                .map_err(|_| Error::StorageUnavailable)?;
            need(&request == b"S21!")?;
            stream
                .write_all(b"PASS")
                .map_err(|_| Error::StorageUnavailable)?;
            loop {
                if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    return Err(Error::Busy);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })();
        if result.is_err() {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.wait();
        }
        drop(listener);
        std::fs::remove_file(&endpoint).map_err(|_| Error::StorageUnavailable)?;
        need(result?.success())?;
        for path in [&original_a, &original_d, &absent_parent] {
            need(read(&path.join("old-state"), 128)? == b"S21_ISOLATION_OLD_DIRECTORY_MARKER\n")?;
        }
        need(
            read(&marker, 128)? == b"S21_ISOLATION_COMPONENT_MARKER\n"
                && read(&output, 128)? == b"S21_ISOLATION_CHILD_PASS\n",
        )
    }
}
