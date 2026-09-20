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
                let pinned = executable
                    .parent()
                    .unwrap_or(Path::new("."))
                    .join("cec-lab-driver.py");
                let script = if pinned.is_file() {
                    pinned
                } else {
                    repository.join("scripts/cec-lab")
                };
                let held_driver = if requires_reference_driver(&args) {
                    cec_lab::profile_identity()
                        .map_err(|_| io::Error::other("LAB_ACTIVE_PROFILE_REQUIRED"))?;
                    Some(reference_driver(&script)?)
                } else {
                    None
                };
                // The parent holds this descriptor while Python runs. Referring to
                // the parent's FD avoids CLOEXEC and pathname-replacement races.
                let script_argument = held_driver.as_ref().map_or_else(
                    || script.clone(),
                    |file| format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()).into(),
                );
                let status = Command::new("python3")
                    .arg(script_argument)
                    .args(args)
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
