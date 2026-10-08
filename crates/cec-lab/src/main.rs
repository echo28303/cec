use cec_lab::{Plan, Result};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
};
fn internal(args: &[String]) -> Result<serde_json::Value> {
    match args.first().map(String::as_str) {
        Some("__profile_identity") if args.len() == 1 => cec_lab::profile_identity(),
        Some("__plan") if args.len() == 3 => {
            let plan = Plan::read(Path::new(&args[1]))?;
            cec_lab::write_new(Path::new(&args[2]), &serde_json::to_vec_pretty(&plan)?)?;
            Ok(serde_json::json!({"status":"VALIDATED_LOCAL_PLAN"}))
        }
        Some("__generate") if args.len() == 2 => {
            cec_lab::generate(cec_lab::read_json(Path::new(&args[1]))?)
        }
        Some("__validate") if args.len() == 2 => cec_lab::validate_run(Path::new(&args[1])),
        Some("__replay_identity") if args.len() == 4 => {
            cec_lab::replay_identity(Path::new(&args[1]), Path::new(&args[2]), args[3].parse()?)
        }
        Some("__replay") if args.len() == 4 => {
            cec_lab::replay(Path::new(&args[1]), Path::new(&args[2]), args[3].parse()?)
        }
        _ => Err("LAB_INTERNAL_COMMAND".into()),
    }
}

/// Preserve historical read/stop dispatch, but never let option placement or an
/// unknown spelling turn a signing command into an unchecked sibling launch.
fn requires_reference_driver(args: &[String]) -> bool {
    const VALUE_OPTIONS: &[&str] = &[
        "--run-dir",
        "--run",
        "--name",
        "--case",
        "--input",
        "--output",
        "--engine",
        "--engine-guard-candidate",
        "--helper",
        "--node",
        "--wallet",
        "--generator",
    ];
    let mut arguments = args.iter();
    let mut command = None;
    let mut help = false;
    let mut positional_only = false;
    while let Some(argument) = arguments.next() {
        if !positional_only {
            if argument == "--" {
                positional_only = true;
                continue;
            }
            if argument == "--help" || argument == "-h" {
                help = true;
                continue;
            }
            if argument == "--native-peer-proxies" {
                continue;
            }
            if VALUE_OPTIONS.contains(&argument.as_str()) {
                if arguments.next().is_none() {
                    return true;
                }
                continue;
            }
            if let Some((name, _)) = argument.split_once('=')
                && VALUE_OPTIONS.contains(&name)
            {
                continue;
            }
            if argument.starts_with('-') {
                return true;
            }
        }
        if command.replace(argument.as_str()).is_some() {
            return true;
        }
    }
    match command {
        Some("status" | "stop" | "verify" | "doctor" | "report") => false,
        None if help => false,
        _ => true,
    }
}

fn driver_script(repository: &Path, executable: &Path, reference_required: bool) -> PathBuf {
    let maintained = repository.join("scripts/cec-lab");
    if reference_required {
        // Initialization requires this source path even when a frozen sibling
        // has identical authenticated bytes. Do not fall back if it is missing.
        return maintained;
    }
    let pinned = executable
        .parent()
        .unwrap_or(Path::new("."))
        .join("cec-lab-driver.py");
    if pinned.is_file() { pinned } else { maintained }
}

// Read only the authenticated held descriptor, while giving Python the source
// pathname needed for canonical initialization and adjacent helper discovery.
const HELD_DRIVER_BOOTSTRAP: &str = r#"
import os, sys
held_source, script_name = sys.argv[1:3]
with open(held_source, "rb") as source:
    code = compile(source.read(), script_name, "exec")
sys.argv = sys.argv[2:]
sys.path[0] = os.path.dirname(script_name)
globals().update(__file__=script_name, __name__="__main__", __package__=None,
                 __spec__=None, __cached__=None, __loader__=None)
exec(code, globals())
"#;

fn driver_command(script: &Path, held_driver: Option<&File>, args: &[String]) -> Command {
    let mut command = Command::new("python3");
    if let Some(file) = held_driver {
        // The parent holds this descriptor while Python runs. Referring to the
        // parent's FD avoids CLOEXEC and pathname-replacement races.
        command
            .arg("-c")
            .arg(HELD_DRIVER_BOOTSTRAP)
            .arg(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                file.as_raw_fd()
            ))
            .arg(script);
    } else {
        command.arg(script);
    }
    command.args(args);
    command
}

fn matches_reference_driver(raw: &[u8]) -> bool {
    raw.len() == cec_lab::REFERENCE_DRIVER.len()
        && Sha256::digest(raw) == Sha256::digest(cec_lab::REFERENCE_DRIVER)
}

fn reference_driver(path: &Path) -> io::Result<File> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("LAB_DRIVER_IDENTITY_MISMATCH"));
    }
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != cec_lab::REFERENCE_DRIVER.len() as u64 {
        return Err(io::Error::other("LAB_DRIVER_IDENTITY_MISMATCH"));
    }
    let mut raw = Vec::new();
    file.by_ref().take(1024 * 1024 + 1).read_to_end(&mut raw)?;
    if raw.len() > 1024 * 1024 || !matches_reference_driver(&raw) {
        return Err(io::Error::other("LAB_DRIVER_IDENTITY_MISMATCH"));
    }
    Ok(file)
}

fn repository_root(explicit: Option<OsString>) -> io::Result<PathBuf> {
    let selected = match explicit {
        Some(path) if path.is_empty() => {
            return Err(io::Error::other("LAB_REPOSITORY_INVALID"));
        }
        Some(path) => {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(io::Error::other("LAB_REPOSITORY_INVALID"));
            }
            path
        }
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    };
    let repository = selected
        .canonicalize()
        .map_err(|_| io::Error::other("LAB_REPOSITORY_INVALID"))?;
    if !repository.is_dir() {
        return Err(io::Error::other("LAB_REPOSITORY_INVALID"));
    }
    Ok(repository)
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|a| a.starts_with("__")) {
        match internal(&args) {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("CEC_LAB_FAILURE: {error}");
                std::process::exit(1);
            }
        }
    } else {
        let result =
            repository_root(std::env::var_os("CEC_LAB_REPOSITORY")).and_then(|repository| {
                let executable = std::env::current_exe()?;
                let reference_required = requires_reference_driver(&args);
                let script = driver_script(&repository, &executable, reference_required);
                let held_driver = if reference_required {
                    cec_lab::profile_identity()
                        .map_err(|_| io::Error::other("LAB_ACTIVE_PROFILE_REQUIRED"))?;
                    Some(reference_driver(&script)?)
                } else {
                    None
                };
                let status = driver_command(&script, held_driver.as_ref(), &args)
                    .env("CEC_LAB_GENERATOR", executable)
                    .env("CEC_LAB_REPOSITORY", repository)
                    .status();
                drop(held_driver);
                status
            });
        match result {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(_) => {
                eprintln!("CEC_LAB_LAUNCH_FAILURE");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DriverFixture {
        root: PathBuf,
        repository: PathBuf,
        executable: PathBuf,
        maintained: PathBuf,
        pinned: PathBuf,
    }

    impl DriverFixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "cec-lab-driver-selection-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let repository = root.join("repository");
            let executable = root.join("frozen/bin/cec-lab");
            let maintained = repository.join("scripts/cec-lab");
            let pinned = executable.with_file_name("cec-lab-driver.py");
            std::fs::create_dir_all(maintained.parent().unwrap()).unwrap();
            std::fs::create_dir_all(pinned.parent().unwrap()).unwrap();
            // Even identical authenticated bytes cannot give a frozen sibling
            // the maintained driver's initialization path.
            std::fs::write(&maintained, cec_lab::REFERENCE_DRIVER).unwrap();
            std::fs::write(&pinned, cec_lab::REFERENCE_DRIVER).unwrap();
            Self {
                root,
                repository,
                executable,
                maintained,
                pinned,
            }
        }

        fn selected(&self, args: &[&str]) -> PathBuf {
            driver_script(&self.repository, &self.executable, checked(args))
        }
    }

    impl Drop for DriverFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    const PUBLIC_DRIVER_PROBE: &str = r#"
import json, sys
from pathlib import Path
import cec_artifacts
print(json.dumps({"marker": "held original", "file": __file__, "argv": sys.argv,
    "sibling": Path(__file__).with_name("cec_artifacts.py").read_text(),
    "helper": cec_artifacts.VALUE, "path0": sys.path[0], "name": __name__,
    "package": __package__, "spec": __spec__, "cached": __cached__,
    "filename": (lambda: None).__code__.co_filename}))
"#;

    fn public_probe_fixture() -> DriverFixture {
        let fixture = DriverFixture::new();
        std::fs::write(&fixture.maintained, PUBLIC_DRIVER_PROBE).unwrap();
        std::fs::write(
            fixture.maintained.with_file_name("cec_artifacts.py"),
            "VALUE = 'public sibling'\n",
        )
        .unwrap();
        fixture
    }

    fn run_probe(script: &Path, held: Option<&File>, args: &[&str]) -> serde_json::Value {
        let args = args
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>();
        let output = driver_command(script, held, &args).output().unwrap();
        assert!(output.status.success(), "{:?}", output);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    #[test]
    fn held_driver_preserves_canonical_python_context_and_exact_arguments() {
        let fixture = public_probe_fixture();
        let held = File::open(&fixture.maintained).unwrap();
        let result = run_probe(
            &fixture.maintained,
            Some(&held),
            &["init", "--", "two words", ""],
        );
        assert_eq!(result["file"], fixture.maintained.to_str().unwrap());
        assert_eq!(result["filename"], fixture.maintained.to_str().unwrap());
        assert_eq!(
            result["path0"],
            fixture.maintained.parent().unwrap().to_str().unwrap()
        );
        assert_eq!(
            result["argv"],
            serde_json::json!([fixture.maintained, "init", "--", "two words", ""])
        );
        assert_eq!(result["sibling"], "VALUE = 'public sibling'\n");
        assert_eq!(result["helper"], "public sibling");
        assert_eq!(result["name"], "__main__");
        for field in ["package", "spec", "cached"] {
            assert!(result[field].is_null());
        }
    }

    #[test]
    fn held_driver_executes_original_bytes_after_source_path_replacement() {
        let fixture = public_probe_fixture();
        let held = File::open(&fixture.maintained).unwrap();
        std::fs::rename(
            &fixture.maintained,
            fixture.maintained.with_file_name("held-original.py"),
        )
        .unwrap();
        std::fs::write(
            &fixture.maintained,
            "raise RuntimeError('replacement must not execute')\n",
        )
        .unwrap();
        let result = run_probe(&fixture.maintained, Some(&held), &["init"]);
        assert_eq!(result["marker"], "held original");
        assert_eq!(result["file"], fixture.maintained.to_str().unwrap());
    }

    #[test]
    fn historical_driver_keeps_direct_python_execution() {
        let fixture = public_probe_fixture();
        let command = driver_command(&fixture.maintained, None, &["status".into()]);
        assert_eq!(
            command.get_args().next().unwrap(),
            fixture.maintained.as_os_str()
        );
        let result = run_probe(&fixture.maintained, None, &["status"]);
        assert_eq!(result["marker"], "held original");
        assert_eq!(
            result["argv"],
            serde_json::json!([fixture.maintained, "status"])
        );
    }

    fn checked(args: &[&str]) -> bool {
        requires_reference_driver(
            &args
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn signing_dispatch_cannot_hide_behind_option_order() {
        for command in ["init", "start", "scenario"] {
            assert!(checked(&[command, "--run-dir", "/run"]));
            assert!(checked(&["--run-dir", "/run", command]));
            assert!(checked(&["--run=/run", command]));
            assert!(checked(&["--", command]));
        }
        assert!(checked(&["--unknown", "status"]));
        assert!(checked(&["status", "start"]));
        assert!(checked(&["--ru", "/run", "start"]));
    }

    #[test]
    fn historical_read_dispatch_and_option_values_are_preserved() {
        for command in ["status", "stop", "verify", "doctor", "report"] {
            assert!(!checked(&[command, "--run-dir", "/historical/run"]));
            assert!(!checked(&["--run-dir", "start", command]));
            assert!(!checked(&["--input=scenario", command]));
        }
        assert!(!checked(&["--help"]));
        assert!(!checked(&["-h"]));
        assert!(checked(&[]));
        assert!(checked(&["--run-dir"]));
    }

    #[test]
    fn signing_dispatch_selects_maintained_driver_despite_matching_frozen_sibling() {
        let fixture = DriverFixture::new();
        assert!(reference_driver(&fixture.pinned).is_ok());
        assert!(reference_driver(&fixture.maintained).is_ok());
        for command in ["init", "start", "scenario"] {
            assert_eq!(fixture.selected(&[command]), fixture.maintained);
            assert_eq!(
                fixture.selected(&["--run-dir", "/run", command]),
                fixture.maintained
            );
            assert_eq!(
                fixture.selected(&["--run=/run", command]),
                fixture.maintained
            );
            assert_eq!(fixture.selected(&["--", command]), fixture.maintained);
        }
        for args in [
            &["--unknown", "status"][..],
            &["status", "start"],
            &[],
            &["--run-dir"],
        ] {
            assert_eq!(fixture.selected(args), fixture.maintained);
        }
        std::fs::remove_file(&fixture.maintained).unwrap();
        let selected = fixture.selected(&["init"]);
        assert_eq!(selected, fixture.maintained);
        assert!(reference_driver(&selected).is_err());
    }

    #[test]
    fn historical_dispatch_keeps_frozen_sibling_and_maintained_fallback() {
        let fixture = DriverFixture::new();
        for command in ["status", "stop", "verify", "doctor", "report"] {
            assert_eq!(fixture.selected(&[command]), fixture.pinned);
            assert_eq!(
                fixture.selected(&["--run-dir", "start", command]),
                fixture.pinned
            );
        }
        assert_eq!(fixture.selected(&["--help"]), fixture.pinned);
        std::fs::remove_file(&fixture.pinned).unwrap();
        assert_eq!(fixture.selected(&["status"]), fixture.maintained);
    }

    #[test]
    fn same_length_edits_and_stale_driver_bytes_are_refused() {
        assert!(matches_reference_driver(cec_lab::REFERENCE_DRIVER));
        let mut edited = cec_lab::REFERENCE_DRIVER.to_vec();
        edited[0] ^= 1;
        assert!(!matches_reference_driver(&edited));
        assert!(!matches_reference_driver(b"public synthetic old driver"));
        assert!(!matches_reference_driver(&[]));
    }

    #[test]
    fn repository_selection_preserves_explicit_absolute_root() {
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap();
        assert_ne!(expected, repository_root(None).unwrap());
        assert_eq!(
            repository_root(Some(expected.clone().into_os_string())).unwrap(),
            expected
        );
    }

    #[test]
    fn repository_selection_retains_compile_time_default() {
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        assert_eq!(repository_root(None).unwrap(), expected);
    }

    #[test]
    fn repository_selection_rejects_invalid_explicit_roots() {
        assert!(repository_root(Some(OsString::new())).is_err());
        assert!(repository_root(Some(OsString::from("relative/repository"))).is_err());
        assert!(
            repository_root(Some(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("Cargo.toml")
                    .into_os_string()
            ))
            .is_err()
        );
        assert!(
            repository_root(Some(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join(format!("missing-repository-{}", std::process::id()))
                    .into_os_string()
            ))
            .is_err()
        );
    }
}
