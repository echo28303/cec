//! Thin private-file operator for an already admitted persistent Rust daemon.
//! Start/identity admission is the actual runtime_daemon's separate operation.
//! Status/send/history/recover/policy/pause/resume/stop and held Prepare/Release
//! use the real bounded transport; this executable owns no wallet authority.
#[path = "../src/runtime_client.rs"]
mod runtime_client;
#[path = "../src/runtime_ipc.rs"]
mod runtime_ipc;

use runtime_client::{ClientError, OperatorResult, PrivateOutput, RuntimeClient};
use std::path::Path;

fn run() -> std::result::Result<(), ClientError> {
    let arguments: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().map_err(|_| ClientError::Invalid))
        .collect::<std::result::Result<_, _>>()?;
    run_arguments(&arguments)
}

fn run_arguments(arguments: &[String]) -> std::result::Result<(), ClientError> {
    if arguments.len() != 8
        || arguments[0] != "--socket"
        || arguments[2] != "--state"
        || !matches!(arguments[4].as_str(), "--request" | "--query-retained")
        || arguments[6] != "--out"
    {
        return Err(ClientError::Invalid);
    }
    let socket = Path::new(&arguments[1]);
    let state = Path::new(&arguments[3]);
    let input = Path::new(&arguments[5]);
    let output_path = Path::new(&arguments[7]);
    let client = RuntimeClient::open(socket, state)?;
    let retained = if arguments[4] == "--request" {
        client.retain_private_request(input)?
    } else {
        client.load_retained_file(input)?
    };
    let mut result = OperatorResult::before_delivery(&client, &retained)?;
    let output = PrivateOutput::reserve(output_path, &result)?;
    result.response = if arguments[4] == "--query-retained" {
        client.query_original(&retained)?
    } else {
        client.deliver_once(&retained)?
    };
    output.finish(&result)?;
    println!("LLWR_RUNTIME_CLIENT_RESPONSE_WRITTEN");
    Ok(())
}

fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod operator_tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        path: PathBuf,
        dev: u64,
        ino: u64,
    }
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-runtime-operator-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            assert!(fs::create_dir(&path).is_ok());
            assert!(fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).is_ok());
            assert!(fs::create_dir(path.join("state")).is_ok());
            assert!(
                fs::set_permissions(path.join("state"), fs::Permissions::from_mode(0o700)).is_ok()
            );
            let mut request = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join("input.json"))
                .expect("private fixture input");
            assert!(request.write_all(br#"{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"send","command_id":"0123456789abcdef0123456789abcdef","address":"transport-only-test-data","amount":1}}"#).is_ok());
            let metadata = fs::symlink_metadata(&path).expect("fixture metadata");
            Self {
                path,
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        fn arguments(&self) -> Vec<String> {
            vec![
                "--socket".into(),
                self.path
                    .join("runtime.sock")
                    .to_str()
                    .expect("path")
                    .into(),
                "--state".into(),
                self.path.join("state").to_str().expect("path").into(),
                "--request".into(),
                self.path.join("input.json").to_str().expect("path").into(),
                "--out".into(),
                self.path.join("output.json").to_str().expect("path").into(),
            ]
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Ok(metadata) = fs::symlink_metadata(&self.path) {
                if metadata.is_dir()
                    && metadata.dev() == self.dev
                    && metadata.ino() == self.ino
                    && metadata.uid() == unsafe { libc::geteuid() }
                {
                    let _ = fs::remove_dir_all(&self.path);
                }
            }
        }
    }

    #[test]
    fn output_collision_is_checked_before_any_socket_delivery() {
        let fixture = Fixture::new();
        let listener =
            UnixListener::bind(fixture.path.join("runtime.sock")).expect("actual fixture socket");
        assert!(listener.set_nonblocking(true).is_ok());
        assert!(fs::set_permissions(
            fixture.path.join("runtime.sock"),
            fs::Permissions::from_mode(0o600)
        )
        .is_ok());
        assert!(fs::write(fixture.path.join("output.json"), b"retained-owner-output").is_ok());
        assert!(run_arguments(&fixture.arguments()).is_err());
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert_eq!(
            fs::read(fixture.path.join("output.json")).expect("retained output"),
            b"retained-owner-output"
        );
    }

    #[test]
    fn uncertainty_output_points_to_retained_original_and_query_never_replaces_it() {
        let fixture = Fixture::new();
        assert!(run_arguments(&fixture.arguments()).is_ok());
        let original: OperatorResult = serde_json::from_slice(
            &fs::read(fixture.path.join("output.json")).expect("private original result"),
        )
        .expect("typed result");
        assert!(matches!(
            original.response.status,
            runtime_ipc::ResponseStatus::Unknown
        ));
        assert_eq!(
            original.original_command_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        let mut query = fixture.arguments();
        query[4] = "--query-retained".into();
        query[5] = original.retained_request_file.clone();
        query[7] = fixture
            .path
            .join("query.json")
            .to_str()
            .expect("path")
            .into();
        assert!(matches!(
            run_arguments(&query),
            Err(ClientError::UnknownQueryOriginal)
        ));
        let queried: OperatorResult = serde_json::from_slice(
            &fs::read(fixture.path.join("query.json")).expect("preserved unknown query"),
        )
        .expect("typed result");
        assert_eq!(queried.original_command_id, original.original_command_id);
        assert_eq!(
            queried.retained_request_file,
            original.retained_request_file
        );
        assert_eq!(queried.local_request_id, original.local_request_id);
    }
}
