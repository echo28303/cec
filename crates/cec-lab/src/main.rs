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
        Some("__plan") if args.len() == 2 => {
            let plan = Plan::read(Path::new(&args[1]))?;
            Ok(serde_json::json!({"status":"VALIDATED_LOCAL_PLAN", "plan":plan}))
        }
        Some("__p5_assemble") if args.len() == 6 => cec_lab::dpos_p5::assemble(
            Path::new(&args[1]),
            Path::new(&args[2]),
            args[3].parse()?,
            Path::new(&args[4]),
            Path::new(&args[5]),
        ),
        #[cfg(feature = "pndr-local-network-candidate")]
        Some("__s06_handover_assemble") if args.len() == 4 => cec_lab::dpos_p5::assemble_s06_pair(
            Path::new(&args[1]),
            args[2].parse()?,
            args[3].parse()?,
        ),
        Some("__generate") if args.len() == 2 => {
            cec_lab::generate(cec_lab::read_json(Path::new(&args[1]))?)
        }
        Some("__initialize_swaps_s08_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s08_writers(Path::new(&args[1]))
        }
        Some("__initialize_swaps_s18_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s18_writers(Path::new(&args[1]))
        }
        Some("__initialize_swaps_s09_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s09_writers(Path::new(&args[1]))
        }
        Some("__initialize_swaps_s07_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s07_writers(Path::new(&args[1]))
        }
        Some("__initialize_swaps_s06_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s06_writers(Path::new(&args[1]))
        }
        Some("__initialize_swaps_s05_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s05_writers(Path::new(&args[1]))
        }
        Some("__initialize_swaps_s04_writers") if args.len() == 2 => {
            cec_lab::initialize_swaps_s04_writers(Path::new(&args[1]))
        }
        Some("__validate") if args.len() == 2 => cec_lab::validate_run(Path::new(&args[1])),
        Some("__replay_identity") if args.len() == 4 => {
            cec_lab::replay_identity(Path::new(&args[1]), Path::new(&args[2]), args[3].parse()?)
        }
        Some("__s08_operational_extension_prepare") if args.len() == 3 => {
            cec_lab::prepare_s08_operational_extension(Path::new(&args[1]), Path::new(&args[2]))
        }
        Some("__s08_operational_extension_verify") if args.len() == 3 => {
            cec_lab::verify_s08_operational_extension(Path::new(&args[1]), Path::new(&args[2]))
        }
        Some("__replay") if args.len() == 4 => {
            cec_lab::replay(Path::new(&args[1]), Path::new(&args[2]), args[3].parse()?)
        }
        _ => Err("LAB_INTERNAL_COMMAND".into()),
    }
}

// Every public command uses the maintained authenticated driver. Retired
// executable siblings cannot become an alternate runtime through read dispatch.
fn driver_script(repository: &Path) -> PathBuf {
    repository.join("scripts/cec-lab")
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

fn driver_command(script: &Path, held_driver: &File, args: &[String]) -> Command {
    let mut command = Command::new("python3");
    // The parent holds this descriptor while Python runs. Referring to the
    // parent's FD avoids CLOEXEC and pathname-replacement races.
    command
        .arg("-c")
        .arg(HELD_DRIVER_BOOTSTRAP)
        .arg(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            held_driver.as_raw_fd()
        ))
        .arg(script)
        .args(args);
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
                let script = driver_script(&repository);
                cec_lab::profile_identity()
                    .map_err(|_| io::Error::other("LAB_ACTIVE_PROFILE_REQUIRED"))?;
                let held_driver = reference_driver(&script)?;
                let status = driver_command(&script, &held_driver, &args)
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
                maintained,
                pinned,
            }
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

    fn run_probe(script: &Path, held: &File, args: &[&str]) -> serde_json::Value {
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
        let result = run_probe(&fixture.maintained, &held, &["init", "--", "two words", ""]);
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
        let result = run_probe(&fixture.maintained, &held, &["init"]);
        assert_eq!(result["marker"], "held original");
        assert_eq!(result["file"], fixture.maintained.to_str().unwrap());
    }

    #[test]
    fn maintained_driver_is_required_even_with_matching_frozen_sibling() {
        let fixture = DriverFixture::new();
        assert!(reference_driver(&fixture.pinned).is_ok());
        assert_eq!(driver_script(&fixture.repository), fixture.maintained);
        std::fs::remove_file(&fixture.maintained).unwrap();
        assert!(reference_driver(&driver_script(&fixture.repository)).is_err());
        assert!(fixture.pinned.is_file());
    }

    #[test]
    fn plan_query_is_read_only_and_rejects_foreign_schema_and_retired_output_argument() {
        let fixture = DriverFixture::new();
        let input = fixture.root.join("input.json");
        let output = fixture.root.join("must-not-create.json");
        let mut plan: serde_json::Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        std::fs::write(&input, serde_json::to_vec(&plan).unwrap()).unwrap();
        let args = vec!["__plan".into(), input.to_string_lossy().into_owned()];
        let before = std::fs::read(&input).unwrap();
        let result = internal(&args).unwrap();
        assert_eq!(result["status"], "VALIDATED_LOCAL_PLAN");
        assert_eq!(result["plan"]["validator_count"], 4);
        assert_eq!(std::fs::read(&input).unwrap(), before);
        let mut retired = args.clone();
        retired.push(output.to_string_lossy().into_owned());
        assert!(internal(&retired).is_err());
        assert!(!output.exists());
        plan["schema"] = serde_json::json!("retired-or-foreign-plan");
        std::fs::write(&input, serde_json::to_vec(&plan).unwrap()).unwrap();
        let before = std::fs::read(&input).unwrap();
        assert!(internal(&args).is_err());
        assert_eq!(std::fs::read(&input).unwrap(), before);
        assert!(!output.exists());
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
