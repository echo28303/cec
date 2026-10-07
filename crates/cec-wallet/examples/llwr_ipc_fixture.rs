//! Thin private-file Unix IPC client; no wallet, proof, or payment simulation.
#[path = "../src/runtime_ipc.rs"]
mod runtime_ipc;

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn run() -> std::result::Result<(), &'static str> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    run_arguments(&arguments)
}

const UNKNOWN: &str = "LLWR_IPC_OUTCOME_UNKNOWN_QUERY_ORIGINAL_COMMAND";

fn write_delivered_response(
    output_path: &Path,
    original: &fs::Metadata,
    response: &runtime_ipc::RuntimeResponse,
) -> std::result::Result<(), &'static str> {
    // Keep the durable unknown/original-ID receipt intact until a full bounded
    // final response has been written and synced to an independent new inode.
    let encoded = serde_json::to_vec(response).map_err(|_| UNKNOWN)?;
    if encoded.len() > runtime_ipc::MAX_RESPONSE {
        return Err(UNKNOWN);
    }
    let mut temporary = output_path.as_os_str().to_os_string();
    temporary.push(format!(".reply-{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|_| UNKNOWN)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| UNKNOWN)?;
    file.write_all(&encoded).map_err(|_| UNKNOWN)?;
    file.sync_all().map_err(|_| UNKNOWN)?;
    let current = fs::symlink_metadata(output_path).map_err(|_| UNKNOWN)?;
    if !current.is_file()
        || current.uid() != original.uid()
        || current.dev() != original.dev()
        || current.ino() != original.ino()
        || current.mode() & 0o777 != 0o600
    {
        return Err(UNKNOWN);
    }
    fs::rename(&temporary, output_path).map_err(|_| UNKNOWN)?;
    fs::File::open(output_path.parent().ok_or(UNKNOWN)?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| UNKNOWN)
}

fn run_arguments(arguments: &[String]) -> std::result::Result<(), &'static str> {
    if arguments.len() != 6
        || arguments[0] != "--request"
        || arguments[2] != "--socket"
        || arguments[4] != "--out"
    {
        return Err("LLWR_IPC_ARGUMENTS");
    }
    let request_path = Path::new(&arguments[1]);
    let socket_path = Path::new(&arguments[3]);
    let output_path = Path::new(&arguments[5]);
    for path in [request_path, socket_path, output_path] {
        if !path.is_absolute() {
            return Err("LLWR_IPC_ABSOLUTE_PATH");
        }
    }
    let mut request_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(request_path)
        .map_err(|_| "LLWR_IPC_REQUEST_OPEN")?;
    let metadata = request_file
        .metadata()
        .map_err(|_| "LLWR_IPC_REQUEST_METADATA")?;
    // SAFETY: geteuid has no pointer arguments or side effects.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > runtime_ipc::MAX_FRAME as u64
    {
        return Err("LLWR_IPC_REQUEST_OWNER_BOUND");
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut request_file)
        .take(runtime_ipc::MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "LLWR_IPC_REQUEST_READ")?;
    let request = runtime_ipc::decode_request(&bytes).map_err(|_| "LLWR_IPC_REQUEST_INVALID")?;
    let parent = output_path.parent().ok_or("LLWR_IPC_OUTPUT_PARENT")?;
    let canonical: PathBuf = fs::canonicalize(parent).map_err(|_| "LLWR_IPC_OUTPUT_PARENT")?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| "LLWR_IPC_OUTPUT_PARENT")?;
    if canonical.as_os_str() != parent.as_os_str()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err("LLWR_IPC_OUTPUT_OWNER");
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(output_path)
        .map_err(|_| "LLWR_IPC_OUTPUT_EXISTS_OR_IO")?;
    output
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| "LLWR_IPC_OUTPUT_IO")?;
    let original = output.metadata().map_err(|_| "LLWR_IPC_OUTPUT_IO")?;
    let mut receipt = runtime_ipc::RuntimeResponse::new(runtime_ipc::ResponseStatus::Unknown);
    receipt.error_code = Some(runtime_ipc::ResponseCode::QueryCommand);
    receipt.command_id = request.command.command_id().map(str::to_owned);
    let receipt = serde_json::to_vec(&receipt).map_err(|_| "LLWR_IPC_OUTPUT_IO")?;
    output
        .write_all(&receipt)
        .map_err(|_| "LLWR_IPC_OUTPUT_IO")?;
    output.sync_all().map_err(|_| "LLWR_IPC_OUTPUT_IO")?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "LLWR_IPC_OUTPUT_IO")?;
    // Every path/permission/exclusive-output prerequisite precedes delivery.
    let response =
        runtime_ipc::call(socket_path, request.command).map_err(|_| "LLWR_IPC_TRANSPORT")?;
    write_delivered_response(output_path, &original, &response)?;
    println!("LLWR_IPC_RESPONSE_WRITTEN");
    Ok(())
}

fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct PrivateDirectory(PathBuf);
    impl PrivateDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-ipc-client-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            assert!(fs::create_dir(&path).is_ok());
            assert!(fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).is_ok());
            Self(path)
        }
    }
    impl Drop for PrivateDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn arguments(directory: &Path) -> Vec<String> {
        vec![
            "--request".into(),
            directory
                .join("request.json")
                .to_str()
                .expect("fixture path")
                .into(),
            "--socket".into(),
            directory
                .join("runtime.sock")
                .to_str()
                .expect("fixture path")
                .into(),
            "--out".into(),
            directory
                .join("response.json")
                .to_str()
                .expect("fixture path")
                .into(),
        ]
    }
    fn request(directory: &Path) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join("request.json"))
            .expect("fixture file");
        assert!(file.write_all(br#"{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"send","command_id":"0123456789abcdef0123456789abcdef","address":"transport-only-test-data","amount":1}}"#).is_ok());
    }

    #[test]
    fn existing_output_prevents_any_socket_delivery() {
        let directory = PrivateDirectory::new();
        request(&directory.0);
        let listener =
            UnixListener::bind(directory.0.join("runtime.sock")).expect("fixture socket");
        assert!(listener.set_nonblocking(true).is_ok());
        assert!(fs::set_permissions(
            directory.0.join("runtime.sock"),
            fs::Permissions::from_mode(0o600)
        )
        .is_ok());
        assert!(fs::write(directory.0.join("response.json"), b"retained-output").is_ok());
        assert_eq!(
            run_arguments(&arguments(&directory.0)),
            Err("LLWR_IPC_OUTPUT_EXISTS_OR_IO")
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert_eq!(
            fs::read(directory.0.join("response.json")).expect("retained output"),
            b"retained-output"
        );
    }

    #[test]
    fn invalid_output_parent_prevents_any_socket_delivery() {
        let directory = PrivateDirectory::new();
        request(&directory.0);
        let listener =
            UnixListener::bind(directory.0.join("runtime.sock")).expect("fixture socket");
        assert!(listener.set_nonblocking(true).is_ok());
        let invalid = directory.0.join("unprotected");
        assert!(fs::create_dir(&invalid).is_ok());
        assert!(fs::set_permissions(&invalid, fs::Permissions::from_mode(0o755)).is_ok());
        let mut args = arguments(&directory.0);
        args[5] = invalid
            .join("response.json")
            .to_str()
            .expect("fixture path")
            .into();
        assert_eq!(run_arguments(&args), Err("LLWR_IPC_OUTPUT_OWNER"));
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn owner_fifo_is_rejected_without_blocking_open() {
        let directory = PrivateDirectory::new();
        let path = directory.0.join("request.json");
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fixture path");
        // SAFETY: the nul-terminated public fixture path lives throughout call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        assert_eq!(
            run_arguments(&arguments(&directory.0)),
            Err("LLWR_IPC_REQUEST_OWNER_BOUND")
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn failed_final_publication_preserves_unknown_original_id_receipt() {
        let directory = PrivateDirectory::new();
        let output = directory.0.join("response.json");
        let mut receipt = runtime_ipc::RuntimeResponse::new(runtime_ipc::ResponseStatus::Unknown);
        receipt.error_code = Some(runtime_ipc::ResponseCode::QueryCommand);
        receipt.command_id = Some("0123456789abcdef0123456789abcdef".into());
        let bytes = serde_json::to_vec(&receipt).expect("fixed receipt");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&output)
            .expect("receipt file");
        assert!(file.write_all(&bytes).is_ok());
        assert!(file.sync_all().is_ok());
        let original = file.metadata().expect("receipt identity");
        let blocked = output.with_file_name(format!("response.json.reply-{}", std::process::id()));
        assert!(fs::write(blocked, b"retained-failure-evidence").is_ok());
        let response = runtime_ipc::RuntimeResponse::new(runtime_ipc::ResponseStatus::Observed);
        assert_eq!(
            write_delivered_response(&output, &original, &response),
            Err(UNKNOWN)
        );
        let retained: runtime_ipc::RuntimeResponse =
            serde_json::from_slice(&fs::read(&output).expect("retained receipt"))
                .expect("receipt shape");
        assert!(matches!(
            retained.status,
            runtime_ipc::ResponseStatus::Unknown
        ));
        assert_eq!(retained.command_id, receipt.command_id);
    }
}
