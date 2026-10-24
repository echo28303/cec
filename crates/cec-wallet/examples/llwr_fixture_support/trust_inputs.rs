//! Fixture-only DATA pin checking; callers hash actual bounded canonical files.
//! The maintained lab manifest places the observer in binaries.helper, while
//! genesis/profile/lock inputs remain under immutable_files_sha256.
use serde_json::Value;
use std::path::{Component, Path};

fn sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path
            .components()
            .collect::<std::path::PathBuf>()
            .as_os_str()
            == path.as_os_str()
}

/// Bind an actual caller-computed file digest to its exact maintained role.
/// No file bytes, proof, wallet state or replay capability are constructed here.
pub(super) fn verify(
    manifest: &Value,
    run: &Path,
    field: &str,
    actual_path: &Path,
    actual_sha: &str,
) -> Result<(), &'static str> {
    if !absolute(run) || !absolute(actual_path) || !sha(actual_sha) {
        return Err("TRUST_INPUT_PATH_OR_HASH");
    }
    let relative = actual_path
        .strip_prefix(run)
        .map_err(|_| "TRUST_INPUT_SCOPE")?;
    let relative_text = relative.to_str().ok_or("TRUST_INPUT_PATH")?;
    if relative.as_os_str().is_empty() {
        return Err("TRUST_INPUT_PATH");
    }
    let expected = if field == "native_observer" {
        let helper = &manifest["binaries"]["helper"];
        let name = helper["file"].as_str().ok_or("OBSERVER_ROLE_PATH")?;
        let declared = Path::new(name);
        if declared.as_os_str().is_empty()
            || !declared
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
            || declared
                .components()
                .collect::<std::path::PathBuf>()
                .as_os_str()
                != declared.as_os_str()
            || run.join(declared).as_os_str() != actual_path.as_os_str()
        {
            return Err("OBSERVER_ROLE_PATH");
        }
        helper["sha256"].as_str().ok_or("OBSERVER_ROLE_HASH")?
    } else {
        if !matches!(
            field,
            "engine_genesis_file"
                | "crypto_profile"
                | "crypto_lock"
                | "verification_key"
                | "cargo_lock"
        ) {
            return Err("TRUST_INPUT_ROLE");
        }
        manifest["immutable_files_sha256"][relative_text]
            .as_str()
            .ok_or("IMMUTABLE_INPUT_PIN")?
    };
    if !sha(expected) || actual_sha != expected {
        return Err("TRUST_INPUT_CHANGED");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> Value {
        json!({"binaries":{"helper":{"file":"bin/cec-engine-observer","sha256":"ab".repeat(32)}},
            "immutable_files_sha256":{"genesis.json":"cd".repeat(32),"bin/other":"ab".repeat(32)}})
    }
    #[test]
    fn observer_uses_exact_binary_role_not_immutable_map() {
        let run = Path::new("/run/fixture");
        assert!(
            verify(
                &fixture(),
                run,
                "native_observer",
                &run.join("bin/cec-engine-observer"),
                &"ab".repeat(32)
            )
            .is_ok()
        );
        assert!(
            verify(
                &fixture(),
                run,
                "native_observer",
                &run.join("bin/other"),
                &"ab".repeat(32)
            )
            .is_err()
        );
        assert!(
            verify(
                &fixture(),
                run,
                "native_observer",
                &run.join("bin/cec-engine-observer"),
                &"cd".repeat(32)
            )
            .is_err()
        );
    }
    #[test]
    fn immutable_inputs_keep_actual_pins_and_unknown_roles_refuse() {
        let run = Path::new("/run/fixture");
        assert!(
            verify(
                &fixture(),
                run,
                "engine_genesis_file",
                &run.join("genesis.json"),
                &"cd".repeat(32)
            )
            .is_ok()
        );
        assert!(
            verify(
                &fixture(),
                run,
                "engine_genesis_file",
                &run.join("genesis.json"),
                &"ab".repeat(32)
            )
            .is_err()
        );
        assert!(
            verify(
                &fixture(),
                run,
                "crypto_profile",
                &run.join("missing"),
                &"cd".repeat(32)
            )
            .is_err()
        );
        assert!(
            verify(
                &fixture(),
                run,
                "source",
                &run.join("genesis.json"),
                &"cd".repeat(32)
            )
            .is_err()
        );
    }
    #[test]
    fn observer_cannot_fall_back_to_source_or_immutable_pin() {
        let run = Path::new("/run/fixture");
        let path = run.join("bin/cec-engine-observer");
        let mut manifest = fixture();
        manifest["immutable_files_sha256"]["bin/cec-engine-observer"] = json!("ab".repeat(32));
        manifest["binaries"]["helper"]["sha256"] = Value::Null;
        manifest["source_sha256"] = json!({"bin/cec-engine-observer":"ab".repeat(32)});
        assert!(verify(&manifest, run, "native_observer", &path, &"ab".repeat(32)).is_err());
    }
    #[test]
    fn traversal_absolute_alias_and_invalid_digest_refuse() {
        let run = Path::new("/run/fixture");
        let path = run.join("bin/cec-engine-observer");
        for name in [
            "../fixture/bin/cec-engine-observer",
            "/run/fixture/bin/cec-engine-observer",
            "bin/./cec-engine-observer",
            "bin//cec-engine-observer",
            "",
        ] {
            let mut manifest = fixture();
            manifest["binaries"]["helper"]["file"] = json!(name);
            assert!(verify(&manifest, run, "native_observer", &path, &"ab".repeat(32)).is_err());
        }
        assert!(verify(&fixture(), run, "native_observer", &path, &"AB".repeat(32)).is_err());
        assert!(
            verify(
                &fixture(),
                run,
                "native_observer",
                Path::new("/run/other/bin/cec-engine-observer"),
                &"ab".repeat(32)
            )
            .is_err()
        );
    }
}
