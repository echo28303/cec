//! Offline initial NAM facts, projected only from authenticated genesis.
use super::{CliResult, NamProfileFiles, NodeOptions};
use cec_nam::{
    genesis::{Genesis, MAX_ARTIFACT_BYTES},
    genesis_partition::{Pool, Totals},
};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const MAX_POOLS: usize = 4096;
const MAX_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;

/// Initial NAM facts only. Fields and construction stay private: neither DATA
/// nor a caller-supplied JSON object can construct an authenticated report.
#[derive(Serialize)]
pub struct GenesisAudit {
    schema: &'static str,
    status: &'static str,
    artifact_id_hex: String,
    context: ContextReport,
    note_root_hex: String,
    partition_state_digest_hex: String,
    totals: TotalsReport,
    pools: Vec<PoolReport>,
}
#[derive(Serialize)]
struct ContextReport {
    bootstrap_hex: String,
    genesis_hex: String,
    proof_hex: String,
    policy_hex: String,
}
#[derive(Serialize)]
struct TotalsReport {
    liquid_atomic: String,
    bonded_atomic: String,
    locked_atomic: String,
    issued_atomic: String,
    future_unissued_atomic: String,
}
#[derive(Serialize)]
struct PoolReport {
    pool_id_hex: String,
    self_bond_atomic: String,
    delegation_atomic: String,
    initial_selected: bool,
    initial_power: String,
}

impl NodeOptions {
    pub fn audit_dpos_genesis(&self, profile: &NamProfileFiles) -> CliResult<GenesisAudit> {
        self.validate_modes()?;
        if !self.audit_dpos_genesis {
            return Err("genesis audit mode required".into());
        }
        let bytes = read_candidate(self.path("--nam-genesis")?)?;
        let genesis = Genesis::authenticate(&bytes, &profile.trust().genesis)?;
        GenesisAudit::from_genesis(&genesis)
    }
}

fn read_candidate(path: &Path) -> CliResult<Vec<u8>> {
    // O_NOFOLLOW protects the final component, not ancestor directories.
    // O_NONBLOCK lets us reject a FIFO without waiting for a writer. Check the
    // opened descriptor, then read it once; do not reopen or claim a snapshot
    // against concurrent writes to the same inode.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err("NAM genesis candidate must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take((MAX_ARTIFACT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err("NAM genesis candidate exceeds artifact bound".into());
    }
    Ok(bytes)
}

impl GenesisAudit {
    fn from_genesis(genesis: &Genesis) -> CliResult<Self> {
        let partition = genesis.partition();
        if !partition.is_dpos() {
            return Err("NAM genesis audit requires a DPoS partition".into());
        }
        let context = genesis.context();
        Ok(Self {
            schema: "cec-dpos-genesis-audit-v1",
            status: "AUTHENTICATED_NAM_DPOS_GENESIS",
            artifact_id_hex: hex::encode(genesis.artifact_identity()),
            context: ContextReport {
                bootstrap_hex: hex::encode(context.bootstrap),
                genesis_hex: hex::encode(context.genesis),
                proof_hex: hex::encode(context.proof),
                policy_hex: hex::encode(context.policy),
            },
            note_root_hex: hex::encode(genesis.root().bytes()),
            partition_state_digest_hex: hex::encode(partition.state_digest()),
            totals: TotalsReport::from_totals(partition.totals()),
            pools: project_pools(partition.pools())?,
        })
    }

    fn document(&self) -> CliResult<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err("NAM genesis audit exceeds document bound".into());
        }
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub(super) fn write_to(&self, output: &mut impl Write) -> CliResult<()> {
        // Nothing is emitted until the entire document is checked. A failed
        // write/flush remains an error even if the transport accepted a prefix.
        let bytes = self.document()?;
        output.write_all(&bytes)?;
        output.flush()?;
        Ok(())
    }
}

impl TotalsReport {
    fn from_totals(totals: &Totals) -> Self {
        Self {
            liquid_atomic: totals.liquid.to_string(),
            bonded_atomic: totals.bonded.to_string(),
            locked_atomic: totals.locked.to_string(),
            issued_atomic: totals.issued.to_string(),
            future_unissued_atomic: totals.future_unissued.to_string(),
        }
    }
}

fn project_pools(pools: &[Pool]) -> CliResult<Vec<PoolReport>> {
    if pools.len() > MAX_POOLS
        || pools
            .windows(2)
            .any(|pair| pair[0].registration.pool >= pair[1].registration.pool)
    {
        return Err("NAM genesis audit pool bound or order violation".into());
    }
    Ok(pools
        .iter()
        .map(|pool| PoolReport {
            pool_id_hex: hex::encode(pool.registration.pool),
            self_bond_atomic: pool.self_bond.to_string(),
            delegation_atomic: pool.delegation.to_string(),
            initial_selected: pool.selected,
            initial_power: pool.power.to_string(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nam_fixtures::{self as fixture, financial_handover};
    use cec_nam::{Reject, genesis, genesis_partition::Registration, note::FieldBytes};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs,
        os::unix::fs::{MetadataExt, symlink},
        sync::Arc,
    };

    fn args(candidate: &Path, profile: &Path) -> Vec<String> {
        vec![
            "--audit-dpos-genesis".into(),
            "--nam-genesis".into(),
            candidate.to_str().unwrap().into(),
            "--profile".into(),
            profile.to_str().unwrap().into(),
        ]
    }
    fn options(candidate: &Path, profile: &Path) -> NodeOptions {
        NodeOptions::parse(args(candidate, profile).into_iter()).unwrap()
    }
    fn error<T>(result: CliResult<T>) -> String {
        match result {
            Ok(_) => panic!("expected refusal"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn exact_mode_options_and_existing_modes() {
        let groups = [
            vec!["--audit-dpos-genesis"],
            vec!["--nam-genesis", "candidate"],
            vec!["--profile", "profile"],
        ];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let args = order
                .into_iter()
                .flat_map(|i| groups[i].iter().map(|s| s.to_string()));
            assert!(NodeOptions::parse(args).is_ok());
        }
        let base = args(Path::new("candidate"), Path::new("profile"));
        for extra in [
            vec!["--create"],
            vec!["--inspect"],
            vec!["--replay"],
            vec!["--s07-client-observe"],
            vec!["--s07-development"],
            vec!["--create-client-guard"],
            vec!["--recover-client-guard"],
            vec!["--genesis", "x"],
            vec!["--genesis-sha256", "x"],
            vec!["--config-hash", "x"],
            vec!["--native-helper", "x"],
            vec!["--blocks", "x"],
            vec!["--height", "1"],
            vec!["--store", "x"],
            vec!["--identity", "x"],
            vec!["--listen", "127.0.0.1:1"],
            vec!["--engine-rpc", "x"],
            vec!["--dpos-local-authorization", "x"],
            vec!["--trusted-header", "x"],
            vec!["--client-guard", "x"],
            vec!["--force"],
            vec!["--trusted", "true"],
            vec!["--self-pin"],
            vec!["--output", "x"],
            vec!["positional"],
            vec!["--unknown"],
            vec!["--audit-dpos-genesis"],
            vec!["--nam-genesis", "x"],
            vec!["--profile", "x"],
        ] {
            let mut bad = base.clone();
            bad.extend(extra.iter().map(|s| s.to_string()));
            assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{extra:?}");
        }
        for missing in 0..3 {
            let bad = groups
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .flat_map(|(_, v)| v.iter().map(|s| s.to_string()));
            assert!(NodeOptions::parse(bad).is_err());
        }
        for index in [2, 4] {
            for value in ["", "--inspect"] {
                let mut bad = base.clone();
                bad[index] = value.into();
                assert!(NodeOptions::parse(bad.into_iter()).is_err());
            }
        }
        let mut missing_value = base.clone();
        missing_value.pop();
        assert!(NodeOptions::parse(missing_value.into_iter()).is_err());
        for mode in ["--create", "--inspect", "--replay"] {
            assert!(NodeOptions::parse([mode.to_string()].into_iter()).is_ok());
        }
    }

    // Deliberately unauthenticated DATA. Only the presentation helpers see it.
    fn data_pool(index: u32) -> Pool {
        let mut id = [0; 32];
        id[28..].copy_from_slice(&index.to_be_bytes());
        Pool {
            registration: Registration {
                pool: id,
                operator: [1; 32],
                consensus: [2; 32],
                financial_owner: fixture::owner(1),
                initial_commission: 0,
                commission: 0,
                maximum_commission: 0,
                self_bond_minimum: 1,
                metadata: "must not be exported".into(),
                sequence: 0,
                paused: false,
                retired: false,
            },
            self_bond: u128::MAX,
            delegation: u64::MAX as u128 + 1,
            selected: index % 2 == 0,
            power: (1u128 << 53) + 1,
        }
    }
    fn data_report() -> GenesisAudit {
        GenesisAudit {
            schema: "cec-dpos-genesis-audit-v1",
            status: "AUTHENTICATED_NAM_DPOS_GENESIS",
            artifact_id_hex: hex::encode([0; 32]),
            context: ContextReport {
                bootstrap_hex: hex::encode([1; 32]),
                genesis_hex: hex::encode([2; 32]),
                proof_hex: hex::encode([3; 32]),
                policy_hex: hex::encode([4; 32]),
            },
            note_root_hex: hex::encode([5; 32]),
            partition_state_digest_hex: hex::encode([6; 32]),
            totals: TotalsReport::from_totals(&Totals {
                liquid: 0,
                bonded: (1u128 << 53) + 1,
                locked: u64::MAX as u128,
                issued: u64::MAX as u128 + 1,
                future_unissued: u128::MAX,
            }),
            pools: project_pools(&[data_pool(0), data_pool(1)]).unwrap(),
        }
    }

    #[test]
    fn data_exact_order_precision_projection_and_output_bounds() {
        let mut report = data_report();
        let bytes = report.document().unwrap();
        // Literal field order, widths and decimal values, independently of serde's map ordering.
        let row = |index: u32, selected: bool| {
            format!(
                "{{\"pool_id_hex\":\"{:064x}\",\"self_bond_atomic\":\"340282366920938463463374607431768211455\",\"delegation_atomic\":\"18446744073709551616\",\"initial_selected\":{},\"initial_power\":\"9007199254740993\"}}",
                index, selected
            )
        };
        let expected = format!(
            concat!(
                "{{\"schema\":\"cec-dpos-genesis-audit-v1\",\"status\":\"AUTHENTICATED_NAM_DPOS_GENESIS\",",
                "\"artifact_id_hex\":\"{}\",\"context\":{{\"bootstrap_hex\":\"{}\",\"genesis_hex\":\"{}\",\"proof_hex\":\"{}\",\"policy_hex\":\"{}\"}},",
                "\"note_root_hex\":\"{}\",\"partition_state_digest_hex\":\"{}\",",
                "\"totals\":{{\"liquid_atomic\":\"0\",\"bonded_atomic\":\"9007199254740993\",\"locked_atomic\":\"18446744073709551615\",\"issued_atomic\":\"18446744073709551616\",\"future_unissued_atomic\":\"340282366920938463463374607431768211455\"}},\"pools\":[{},{}]}}\n"
            ),
            "00".repeat(32),
            "01".repeat(32),
            "02".repeat(32),
            "03".repeat(32),
            "04".repeat(32),
            "05".repeat(32),
            "06".repeat(32),
            row(0, true),
            row(1, false)
        );
        assert_eq!(bytes, expected.as_bytes());
        let mut output = Vec::new();
        report.write_to(&mut output).unwrap();
        assert_eq!(output, bytes);
        let mut small = data_pool(0);
        small.self_bond = 0;
        small.delegation = 1;
        small.power = 0;
        let small = project_pools(&[small]).unwrap();
        assert_eq!(
            (
                &small[0].self_bond_atomic,
                &small[0].delegation_atomic,
                &small[0].initial_power
            ),
            (&"0".into(), &"1".into(), &"0".into())
        );
        let pools: Vec<_> = (0..MAX_POOLS as u32).map(data_pool).collect();
        report.pools = project_pools(&pools).unwrap();
        assert_eq!(report.pools.len(), MAX_POOLS);
        assert!(report.document().unwrap().len() <= MAX_DOCUMENT_BYTES);
        assert!(project_pools(&[data_pool(1), data_pool(1)]).is_err());
        assert!(project_pools(&[data_pool(2), data_pool(1)]).is_err());
        assert!(project_pools(&(0..=MAX_POOLS as u32).map(data_pool).collect::<Vec<_>>()).is_err());
        assert!(project_pools(&[]).unwrap().is_empty());
        // Force the otherwise unreachable serialization ceiling using private DATA.
        report.artifact_id_hex = "a".repeat(MAX_DOCUMENT_BYTES);
        let mut output = Vec::new();
        assert!(report.write_to(&mut output).is_err());
        assert!(output.is_empty());
        struct FailedOutput {
            bytes: usize,
            flush_fails: bool,
        }
        impl Write for FailedOutput {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if self.bytes > 0 && !self.flush_fails {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let n = if self.flush_fails {
                    b.len()
                } else {
                    b.len().min(17)
                };
                self.bytes += n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        for flush_fails in [false, true] {
            let mut output = FailedOutput {
                bytes: 0,
                flush_fails,
            };
            assert!(data_report().write_to(&mut output).is_err());
            assert!(output.bytes > 0);
        }
    }

    // Hash content and preserve names, file types/modes and owners. No timestamps:
    // read access may update atime. No symlink traversal or persistent-state opens.
    fn snapshot(root: &Path) -> BTreeMap<String, (u32, u32, u32, Vec<u8>)> {
        fn walk(root: &Path, path: &Path, out: &mut BTreeMap<String, (u32, u32, u32, Vec<u8>)>) {
            let m = fs::symlink_metadata(path).unwrap();
            let content = if m.is_file() {
                Sha256::digest(fs::read(path).unwrap()).to_vec()
            } else if m.file_type().is_symlink() {
                fs::read_link(path)
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec()
            } else {
                vec![]
            };
            out.insert(
                path.strip_prefix(root).unwrap().display().to_string(),
                (m.mode(), m.uid(), m.gid(), content),
            );
            if m.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    walk(root, &entry.unwrap().path(), out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn single_descriptor_bounded_regular_no_follow_read() {
        let dir = fixture::Directory::new();
        let file = dir.0.join("candidate");
        fs::write(&file, b"NAMI2 bytes read exactly").unwrap();
        let link = dir.0.join("link");
        symlink(&file, &link).unwrap();
        let fifo = dir.0.join("fifo");
        let cpath = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let before = snapshot(&dir.0);
        assert_eq!(read_candidate(&file).unwrap(), b"NAMI2 bytes read exactly");
        for path in [
            &link,
            &fifo,
            &dir.0,
            Path::new("/dev/null"),
            &dir.0.join("missing"),
        ] {
            assert!(read_candidate(path).is_err(), "{}", path.display());
        }
        assert_eq!(before, snapshot(&dir.0));
        let large = fs::File::create(&file).unwrap();
        large.set_len(MAX_ARTIFACT_BYTES as u64).unwrap();
        assert_eq!(read_candidate(&file).unwrap().len(), MAX_ARTIFACT_BYTES);
        large.set_len(MAX_ARTIFACT_BYTES as u64 + 1).unwrap();
        let before = snapshot(&dir.0);
        assert_eq!(
            error(read_candidate(&file)),
            "NAM genesis candidate exceeds artifact bound"
        );
        assert_eq!(before, snapshot(&dir.0));
    }

    fn random_id() -> [u8; 32] {
        let mut bytes = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        bytes
    }
    fn fresh_key() -> SigningKey {
        let mut bytes = random_id();
        let key = SigningKey::from_bytes(&bytes);
        bytes.fill(0);
        key
    }
    fn pins(trust: &cec_ledger::InitializationTrust) -> serde_json::Value {
        json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(trust.genesis.artifact),
            "proof":hex::encode(trust.genesis.proof),"policy":hex::encode(trust.genesis.policy),"descriptor":hex::encode(trust.descriptor)})
    }

    #[test]
    #[ignore = "one genuine offline S11 fixture; explicit bounded selection"]
    fn genuine_cli_profile_authentication_and_read_only_refusals() {
        let started = std::time::Instant::now();
        let native = std::array::from_fn::<_, 4, _>(|_| fresh_key());
        let cec = std::array::from_fn::<_, 4, _>(|_| fresh_key());
        let public = cec.each_ref().map(|key| key.verifying_key().to_bytes());
        let operators = std::array::from_fn::<_, 4, _>(|_| fresh_key());
        let finalizer = fresh_key();
        let mut secret = random_id();
        secret[30..].fill(0);
        secret[0] |= 1;
        let bond_secret = FieldBytes::new(secret).unwrap();
        secret.fill(0);
        let keys = financial_handover::OperationalEntryFixtureKeys {
            operators: &operators,
            finalizer: &finalizer,
            bond_secret,
            network: random_id(),
        };
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
        let (f, _) = financial_handover::fixture_with_operational_entry_keys(
            &public, artifacts, &native, &keys,
        );
        eprintln!("S11 genuine fixture constructed in {:?}", started.elapsed());
        let dir = fixture::Directory::new();
        let root = &dir.0;
        let candidate = root.join("candidate.bin");
        let profile_path = root.join("profile");
        fs::create_dir(&profile_path).unwrap();
        fs::write(&candidate, &f.genesis_bytes).unwrap();
        fs::write(
            profile_path.join("nam-parameters.bin"),
            f.artifacts.parameter_bytes(),
        )
        .unwrap();
        fs::write(
            profile_path.join("nam-verifier.bin"),
            f.artifacts.verifier_bytes(),
        )
        .unwrap();
        fs::write(
            profile_path.join("Cargo.lock"),
            include_bytes!("../../../Cargo.lock"),
        )
        .unwrap();
        let pins_path = profile_path.join("initialization-trust.json");
        let good_pins = pins(&f.trust);
        fs::write(&pins_path, serde_json::to_vec(&good_pins).unwrap()).unwrap();
        let before = snapshot(root);
        let profile = NamProfileFiles::load(&profile_path).unwrap();
        let opts = options(&candidate, &profile_path);
        let report = opts.audit_dpos_genesis(&profile).unwrap();
        let mut output = Vec::new();
        report.write_to(&mut output).unwrap();
        let g = &f.genesis;
        let c = g.context();
        let p = g.partition();
        let t = p.totals();
        let expected = json!({"schema":"cec-dpos-genesis-audit-v1","status":"AUTHENTICATED_NAM_DPOS_GENESIS",
            "artifact_id_hex":hex::encode(g.artifact_identity()),"context":{"bootstrap_hex":hex::encode(c.bootstrap),"genesis_hex":hex::encode(c.genesis),"proof_hex":hex::encode(c.proof),"policy_hex":hex::encode(c.policy)},
            "note_root_hex":hex::encode(g.root().bytes()),"partition_state_digest_hex":hex::encode(p.state_digest()),
            "totals":{"liquid_atomic":t.liquid.to_string(),"bonded_atomic":t.bonded.to_string(),"locked_atomic":t.locked.to_string(),"issued_atomic":t.issued.to_string(),"future_unissued_atomic":t.future_unissued.to_string()},
            "pools":p.pools().iter().map(|pool|json!({"pool_id_hex":hex::encode(pool.registration.pool),"self_bond_atomic":pool.self_bond.to_string(),"delegation_atomic":pool.delegation.to_string(),"initial_selected":pool.selected,"initial_power":pool.power.to_string()})).collect::<Vec<_>>()});
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output).unwrap(),
            expected
        );
        assert!(!p.pools().is_empty());
        assert_eq!(before, snapshot(root));
        eprintln!(
            "S11 actual parser/profile/handler and complete report passed in {:?}",
            started.elapsed()
        );
        // The handler checks mode even when a parsed option object is altered by a caller.
        for flag in 0..8 {
            let mut bad = options(&candidate, &profile_path);
            match flag {
                0 => bad.audit_dpos_genesis = false,
                1 => bad.create = true,
                2 => bad.inspect = true,
                3 => bad.replay = true,
                4 => bad.s07_client_observe = true,
                5 => bad.s07_development = true,
                6 => bad.create_client_guard = true,
                _ => bad.recover_client_guard = true,
            }
            assert!(bad.audit_dpos_genesis(&profile).is_err());
        }
        let mut bad = options(&candidate, &profile_path);
        bad.values.insert("--store".into(), "forbidden".into());
        assert!(bad.audit_dpos_genesis(&profile).is_err());
        bad = options(&candidate, &profile_path);
        bad.values.remove("--profile");
        assert!(bad.audit_dpos_genesis(&profile).is_err());
        assert_eq!(before, snapshot(root));

        // Exercise the unchanged loader's closed schema and distinct owning failures.
        let mut invalid_pins = Vec::new();
        for field in [
            "schema",
            "genesis_artifact",
            "proof",
            "policy",
            "descriptor",
        ] {
            let mut value = good_pins.clone();
            value.as_object_mut().unwrap().remove(field);
            invalid_pins.push(serde_json::to_vec(&value).unwrap());
        }
        for field in ["genesis_artifact", "proof", "policy", "descriptor"] {
            for invalid in ["a".repeat(63), "AA".repeat(32), "gg".repeat(32)] {
                let mut value = good_pins.clone();
                value[field] = json!(invalid);
                invalid_pins.push(serde_json::to_vec(&value).unwrap());
            }
        }
        let raw = serde_json::to_string(&good_pins).unwrap();
        invalid_pins
            .push(format!("{{\"policy\":\"{}\",{}", "00".repeat(32), &raw[1..]).into_bytes());
        let mut unknown = good_pins.clone();
        unknown["trusted"] = json!(true);
        invalid_pins.push(serde_json::to_vec(&unknown).unwrap());
        let mut schema = good_pins.clone();
        schema["schema"] = json!("old");
        invalid_pins.push(serde_json::to_vec(&schema).unwrap());
        invalid_pins.extend([vec![0xff], vec![b' '; 4097]]);
        for bytes in invalid_pins {
            fs::write(&pins_path, bytes).unwrap();
            let before = snapshot(root);
            assert!(NamProfileFiles::load(&profile_path).is_err());
            assert_eq!(before, snapshot(root));
        }
        let mut wrong = good_pins.clone();
        wrong["proof"] = json!("00".repeat(32));
        fs::write(&pins_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
        assert_eq!(
            error(NamProfileFiles::load(&profile_path)),
            "NAM compiled proof material differs from launch pin"
        );
        fs::write(&pins_path, serde_json::to_vec(&good_pins).unwrap()).unwrap();
        for (name, expected_error) in [
            (
                "nam-parameters.bin",
                "NAM retained public material differs from compiled derivation",
            ),
            (
                "nam-verifier.bin",
                "NAM retained public material differs from compiled derivation",
            ),
            (
                "Cargo.lock",
                "NAM dependency lock differs from compiled derivation",
            ),
        ] {
            let path = profile_path.join(name);
            let original = fs::read(&path).unwrap();
            fs::write(&path, b"wrong").unwrap();
            let before = snapshot(root);
            assert_eq!(error(NamProfileFiles::load(&profile_path)), expected_error);
            assert_eq!(before, snapshot(root));
            fs::write(path, original).unwrap();
        }
        for (field, expected_error) in [
            ("genesis_artifact", Reject::Authorization),
            ("policy", Reject::Context),
        ] {
            let mut wrong = good_pins.clone();
            wrong[field] = json!("00".repeat(32));
            fs::write(&pins_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
            let before = snapshot(root);
            let wrong_profile = NamProfileFiles::load(&profile_path).unwrap();
            let e = opts.audit_dpos_genesis(&wrong_profile).err().unwrap();
            assert_eq!(e.downcast_ref::<Reject>(), Some(&expected_error));
            assert_eq!(before, snapshot(root));
        }
        eprintln!("S11 profile refusals passed in {:?}", started.elapsed());
        // Negative fixture pins are explicitly chosen in test setup to reach
        // format/context gates. Production has no self-pin/report trust path.
        let mut trailing = f.genesis_bytes.clone();
        trailing.push(0);
        let mut wrong_context = f.genesis_bytes.clone();
        let mut offset = 5;
        for _ in 0..3 {
            let n =
                u32::from_le_bytes(wrong_context[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4 + n;
        }
        wrong_context[offset] ^= 1;
        for (bytes, expected_error) in [
            (vec![], Reject::Encoding),
            (b"NAMI2".to_vec(), Reject::Encoding),
            (b"NAMI1".to_vec(), Reject::Encoding),
            (b"{\"app_state\":{}}".to_vec(), Reject::Encoding),
            (trailing, Reject::Encoding),
            (wrong_context, Reject::Context),
        ] {
            fs::write(&candidate, &bytes).unwrap();
            let mut trust = f.trust.clone();
            trust.genesis.artifact = genesis::artifact_identity(&bytes);
            fs::write(&pins_path, serde_json::to_vec(&pins(&trust)).unwrap()).unwrap();
            let before = snapshot(root);
            let negative_profile = NamProfileFiles::load(&profile_path).unwrap();
            let e = opts.audit_dpos_genesis(&negative_profile).err().unwrap();
            assert_eq!(e.downcast_ref::<Reject>(), Some(&expected_error));
            assert_eq!(before, snapshot(root));
        }
        let a = g.allocations();
        let bootstrap = a.bootstrap().encode().unwrap();
        let registry = cec_nam::supply::encode_registry(a.native(), a.tokens()).unwrap();
        let allocations = cec_nam::supply::encode_allocations(a.allocations()).unwrap();
        let ordinary = genesis::build(
            &cec_nam::registry::GenesisConfig {
                bootstrap: &bootstrap,
                registry: &registry,
                allocations: &allocations,
            },
            c.proof,
            c.policy,
        )
        .unwrap();
        fs::write(&candidate, &ordinary).unwrap();
        let mut trust = f.trust.clone();
        trust.genesis.artifact = genesis::artifact_identity(&ordinary);
        fs::write(&pins_path, serde_json::to_vec(&pins(&trust)).unwrap()).unwrap();
        let before = snapshot(root);
        let negative_profile = NamProfileFiles::load(&profile_path).unwrap();
        assert_eq!(
            error(opts.audit_dpos_genesis(&negative_profile)),
            "NAM genesis audit requires a DPoS partition"
        );
        assert_eq!(before, snapshot(root));
        eprintln!(
            "S11 authenticated non-DPoS and input refusals passed in {:?}",
            started.elapsed()
        );
    }
}
