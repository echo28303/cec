use cec_lab::{Plan, Result};
use std::{path::Path, process::Command};
fn internal(args: &[String]) -> Result<serde_json::Value> {
    match args.first().map(String::as_str) {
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
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let result = std::env::current_exe().and_then(|executable| {
            let pinned = executable
                .parent()
                .unwrap_or(Path::new("."))
                .join("cec-lab-driver.py");
            let script = if pinned.is_file() {
                pinned
            } else {
                repository.join("scripts/cec-lab")
            };
            Command::new("python3")
                .arg(script)
                .args(args)
                .env("CEC_LAB_GENERATOR", executable)
                .env("CEC_LAB_REPOSITORY", repository.canonicalize()?)
                .status()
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
