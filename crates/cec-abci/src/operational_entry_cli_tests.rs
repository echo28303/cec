//! DATA-only selection/preflight checks; no proof, helper, writer or service.
use super::*;

#[test]
fn operational_entry_resource_policy_is_exact_and_keeps_ordinary_default() {
    let limits = operational_entry_writer_limits();
    assert_eq!(limits.proof_workers, 2);
    assert_eq!(limits.queued_verifications, 64);
    assert_eq!(limits.max_pending_votes, 4096);
    assert_eq!(limits.max_journal_bytes, 68_719_476_736);
    assert_eq!(
        WriterResourceLimits::default().max_journal_bytes,
        17_179_869_184
    );
}

#[cfg(not(feature = "pndr-local-network-candidate"))]
#[test]
fn operational_entry_feature_refuses_before_paths_or_material() {
    let error = NodeOptions::parse(["--dpos-operational-entry".to_owned()].into_iter())
        .err()
        .unwrap()
        .to_string();
    assert_eq!(error, "operational entry is unavailable in this build");
    let mut direct = NodeOptions::parse(std::iter::empty()).unwrap();
    direct.dpos_operational_entry = true;
    direct
        .values
        .insert("--reopen-native-history".into(), "/missing-history".into());
    assert_eq!(direct.application().err().unwrap().to_string(), error);
    assert_eq!(direct.execute().err().unwrap().to_string(), error);
}

#[cfg(feature = "pndr-local-network-candidate")]
mod candidate {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Data {
        root: PathBuf,
    }
    impl Data {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "cec-operational-cli-data-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            fs::create_dir(root.join("config")).unwrap();
            fs::write(root.join("config/genesis.json"), b"DATA").unwrap();
            Self { root }
        }
        fn args(&self) -> Vec<String> {
            vec![
                "--dpos-operational-entry".into(),
                "--genesis".into(),
                self.root.join("config/genesis.json").display().to_string(),
                "--genesis-sha256".into(),
                "ab".repeat(32),
                "--config-hash".into(),
                "cd".repeat(32),
                "--native-helper".into(),
                self.root.join("missing-helper").display().to_string(),
                "--profile".into(),
                self.root.join("missing-profile").display().to_string(),
                "--store".into(),
                self.root.join("missing-writer/db").display().to_string(),
                "--identity".into(),
                self.root.join("missing-identity").display().to_string(),
                "--listen".into(),
                "127.0.0.1:26658".into(),
                "--engine-rpc".into(),
                "http://127.0.0.1:26657".into(),
            ]
        }
    }
    impl Drop for Data {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
    fn replace(args: &mut [String], key: &str, value: &str) {
        let i = args.iter().position(|v| v == key).unwrap();
        args[i + 1] = value.into();
    }
    fn with_history(data: &Data) -> Vec<String> {
        let mut args = data.args();
        args.extend([
            "--reopen-native-history".into(),
            data.root.display().to_string(),
        ]);
        args
    }

    #[test]
    fn operational_entry_history_is_optional_retained_only_with_every_original_key() {
        let data = Data::new();
        let base = with_history(&data);
        let open = NodeOptions::parse(base.clone().into_iter()).unwrap();
        assert!(!open.create);
        assert_eq!(open.values.len(), 10);
        // Eight original options plus history must never satisfy the contract.
        for i in (1..19).step_by(2) {
            let mut missing = base.clone();
            missing.drain(i..i + 2);
            assert!(
                NodeOptions::parse(missing.into_iter()).is_err(),
                "{}",
                base[i]
            );
        }
        for extra in [
            vec!["--create"],
            vec!["--reopen-native-history", "/another-history"],
            vec!["--audit-dpos-genesis"],
            vec!["--audit-dpos-native-genesis"],
            vec!["--inspect"],
            vec!["--replay"],
            vec!["--s07-client-observe"],
            vec!["--s07-development"],
            vec!["--create-client-guard"],
            vec!["--recover-client-guard"],
        ] {
            let mut bad = base.clone();
            bad.extend(extra.iter().map(|v| (*v).to_owned()));
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{extra:?}");
        }
        for mode in [None, Some("--create"), Some("--inspect"), Some("--replay")] {
            let mut generic = base[1..].to_vec();
            generic.extend(mode.map(str::to_owned));
            assert_eq!(
                NodeOptions::parse(generic.into_iter())
                    .err()
                    .unwrap()
                    .to_string(),
                "--reopen-native-history requires retained operational entry",
            );
        }
        let mut missing_value = data.args();
        missing_value.push("--reopen-native-history".into());
        assert!(NodeOptions::parse(missing_value.into_iter()).is_err());
    }

    #[test]
    fn operational_entry_history_syntax_precedes_access_and_handlers_revalidate() {
        let data = Data::new();
        let base = with_history(&data);
        for value in ["", "relative/history", "--create", "--not-an-option"] {
            let mut bad = base.clone();
            replace(&mut bad, "--reopen-native-history", value);
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{value}");
        }
        for path in [
            data.root.join("missing-history"),
            data.root.join("config/genesis.json"),
        ] {
            let mut bad = base.clone();
            replace(
                &mut bad,
                "--reopen-native-history",
                &path.display().to_string(),
            );
            assert_eq!(
                NodeOptions::parse(bad.into_iter())
                    .err()
                    .unwrap()
                    .to_string(),
                "operational entry history requires an existing directory",
            );
        }
        for mutation in 0..5 {
            let mut bad = NodeOptions::parse(base.clone().into_iter()).unwrap();
            match mutation {
                0 => bad.create = true,
                1 => bad.dpos_operational_entry = false,
                2 => {
                    bad.values.remove("--listen");
                }
                3 => {
                    bad.values
                        .insert("--reopen-native-history".into(), "--create".into());
                }
                _ => {
                    bad.values.insert(
                        "--reopen-native-history".into(),
                        data.root.join("missing-history").display().to_string(),
                    );
                }
            }
            let expected = bad.validate_modes().unwrap_err().to_string();
            assert_eq!(bad.application().err().unwrap().to_string(), expected);
            assert_eq!(bad.execute().err().unwrap().to_string(), expected);
        }
        // A missing genesis makes any accidental filesystem access observable:
        // public option/mode syntax must still be rejected first.
        fs::remove_file(data.root.join("config/genesis.json")).unwrap();
        for key in [
            "--listen",
            "--engine-rpc",
            "--genesis-sha256",
            "--profile",
            "--reopen-native-history",
        ] {
            let mut bad = base.clone();
            replace(&mut bad, key, "--invalid-value");
            assert_eq!(
                NodeOptions::parse(bad.into_iter())
                    .err()
                    .unwrap()
                    .to_string(),
                if key == "--reopen-native-history" {
                    "operational entry history requires a nonempty absolute directory"
                } else {
                    "operational entry requires nonempty option values"
                },
            );
        }
        let mut bad = base;
        bad.push("--create".into());
        assert_eq!(
            NodeOptions::parse(bad.into_iter())
                .err()
                .unwrap()
                .to_string(),
            "operational entry requires its nine options; history is only allowed for retained opening",
        );
        assert!(!data.root.join("missing-identity").exists());
        assert!(!data.root.join("missing-writer").exists());
        assert!(!data.root.join("missing-history").exists());
    }

    #[test]
    fn operational_entry_exact_options_orders_and_open_default() {
        let data = Data::new();
        let base = data.args();
        let open = NodeOptions::parse(base.clone().into_iter()).unwrap();
        assert!(open.dpos_operational_entry);
        assert!(!open.create);
        let mut reordered = base[1..]
            .chunks_exact(2)
            .rev()
            .flat_map(|pair| pair.iter().cloned())
            .collect::<Vec<_>>();
        reordered.extend(["--create".into(), "--dpos-operational-entry".into()]);
        let create = NodeOptions::parse(reordered.into_iter()).unwrap();
        assert!(create.create);
        assert_eq!(create.values, open.values);
        let mut ipv6 = base.clone();
        replace(&mut ipv6, "--listen", "[::1]:26658");
        replace(&mut ipv6, "--engine-rpc", "http://[::1]:26657/");
        assert!(NodeOptions::parse(ipv6.into_iter()).is_ok());
        // The same nine ordinary options still use generic startup if unselected.
        assert!(
            !NodeOptions::parse(base[1..].iter().cloned())
                .unwrap()
                .dpos_operational_entry
        );
        for i in (1..base.len()).step_by(2) {
            let mut missing = base.clone();
            missing.drain(i..i + 2);
            assert!(
                NodeOptions::parse(missing.into_iter()).is_err(),
                "{}",
                base[i]
            );
        }
        for extra in [
            vec!["--dpos-operational-entry"],
            vec!["--create", "--create"],
            vec!["--listen", "127.0.0.1:1"],
            vec!["positional"],
            vec!["--force"],
            vec!["--proof-workers", "2"],
            vec!["--audit-dpos-genesis"],
            vec!["--audit-dpos-native-genesis"],
            vec!["--inspect"],
            vec!["--replay"],
            vec!["--s07-client-observe"],
            vec!["--s07-development"],
            vec!["--create-client-guard"],
            vec!["--recover-client-guard"],
            vec!["--nam-genesis", "/data"],
            vec!["--dpos-local-authorization", "/permit"],
            vec!["--blocks", "/blocks"],
            vec!["--height", "1"],
            vec!["--trusted-header", "/pin"],
            vec!["--client-guard", "/guard"],
        ] {
            let mut bad = base.clone();
            bad.extend(extra.iter().map(|v| (*v).to_owned()));
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn operational_entry_public_syntax_refuses_before_material_or_writer() {
        let data = Data::new();
        let base = data.args();
        for key in [
            "--genesis",
            "--native-helper",
            "--profile",
            "--store",
            "--identity",
        ] {
            for value in ["", "relative/path", "--create"] {
                let mut bad = base.clone();
                replace(&mut bad, key, value);
                assert!(
                    NodeOptions::parse(bad.into_iter()).is_err(),
                    "{key} {value}"
                );
            }
        }
        for key in ["--genesis-sha256", "--config-hash"] {
            for value in [
                "",
                &"AB".repeat(32),
                &"aa".repeat(31),
                &"aa".repeat(33),
                &"gg".repeat(32),
            ] {
                let mut bad = base.clone();
                replace(&mut bad, key, value);
                assert!(
                    NodeOptions::parse(bad.into_iter()).is_err(),
                    "{key} {value}"
                );
            }
        }
        for value in [
            "localhost:1",
            "0.0.0.0:1",
            "127.0.0.1:0",
            "127.0.0.1",
            "192.0.2.1:1",
            "[::]:1",
        ] {
            let mut bad = base.clone();
            replace(&mut bad, "--listen", value);
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{value}");
        }
        for value in [
            "https://127.0.0.1:1",
            "http://localhost:1",
            "http://0.0.0.0:1",
            "http://127.0.0.1:0",
            "http://127.0.0.1",
            "http://192.0.2.1:1",
            "http://user@127.0.0.1:1",
            "http://127.0.0.1:1/path",
            "http://127.0.0.1:1//",
            "http://127.0.0.1:1?x",
            "http://127.0.0.1:1#x",
        ] {
            let mut bad = base.clone();
            replace(&mut bad, "--engine-rpc", value);
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{value}");
        }
        // Real dummy genesis bytes are not inspected, and none of the deliberately
        // missing material/private paths is created by successful DATA parsing.
        assert!(NodeOptions::parse(base.into_iter()).is_ok());
        assert_eq!(fs::read_dir(&data.root).unwrap().count(), 1);
    }

    #[test]
    fn operational_entry_canonical_projection_path_and_direct_handler_validation() {
        let data = Data::new();
        let base = data.args();
        fs::write(data.root.join("wrong.json"), b"DATA").unwrap();
        std::os::unix::fs::symlink(data.root.join("config"), data.root.join("alias")).unwrap();
        for path in [
            data.root.join("wrong.json"),
            data.root.join("alias/genesis.json"),
            data.root.join("config/../config/genesis.json"),
            data.root.join("config/./genesis.json"),
        ] {
            let mut bad = base.clone();
            replace(&mut bad, "--genesis", &path.display().to_string());
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{path:?}");
        }
        for mutation in 0..4 {
            let mut bad = NodeOptions::parse(base.clone().into_iter()).unwrap();
            match mutation {
                0 => bad.inspect = true,
                1 => {
                    bad.values
                        .insert("--engine-rpc".into(), "http://example.com:1".into());
                }
                2 => {
                    bad.values.remove("--config-hash");
                }
                _ => {
                    bad.values.insert("--force".into(), "true".into());
                }
            }
            let expected = bad.validate_modes().unwrap_err().to_string();
            assert_eq!(bad.application().err().unwrap().to_string(), expected);
            assert_eq!(bad.execute().err().unwrap().to_string(), expected);
        }
        assert!(!data.root.join("missing-identity").exists());
        assert!(!data.root.join("missing-writer").exists());
    }
    #[test]
    fn b03_mode_and_financial_admission_are_exact_and_closed() {
        let data = Data::new();
        let mut args = data.args();
        args[0] = "--dpos-authority-continuity".into();
        args.extend([
            "--financial-admission".into(),
            data.root.join("public-admission.bin").display().to_string(),
        ]);
        let mode = NodeOptions::parse(args.clone().into_iter()).unwrap();
        assert!(mode.dpos_authority_continuity && mode.operational_native());
        assert!(!mode.dpos_native_lifecycle && !mode.dpos_operational_entry);
        let mut create = args.clone();
        create.push("--create".into());
        assert!(NodeOptions::parse(create.into_iter()).is_ok());
        for other in ["--dpos-native-lifecycle", "--dpos-operational-entry"] {
            let mut crossed = args.clone();
            crossed.push(other.into());
            assert!(NodeOptions::parse(crossed.into_iter()).is_err());
            let mut old = args.clone();
            old[0] = other.into();
            assert!(NodeOptions::parse(old.into_iter()).is_err());
        }
        for unsupported in [
            "--replace-admin-root",
            "--recover-admin",
            "--reset-signing-history",
        ] {
            let mut invalid = args.clone();
            invalid.push(unsupported.into());
            assert!(NodeOptions::parse(invalid.into_iter()).is_err());
        }
        assert!(!data.root.join("missing-identity").exists());
        assert!(!data.root.join("missing-writer").exists());
    }
}
