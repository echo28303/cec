//! Explicitly invoked service-free development witness. No native controller,
//! setup reconciliation, financial store or provider is opened here.
use super::*;
use age::secrecy::ExposeSecret;
use cec_wallet_catalog::Scope;
use cec_wallet_keys::{DerivationVersion, Purpose};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::{SocketAddr, TcpStream},
    os::unix::fs::DirBuilderExt,
    process::{Command as ProcessCommand, Stdio},
    str::FromStr,
    time::{Duration, Instant},
};

const CHECKOUT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec";
const SOURCE: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s05/r2";
const OUTPUT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s06";
const IDENTITY: &str = "/home/echo/.local/state/cec-w03-s06-20261107/keys/package-age-identity";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathRecord {
    version: u16,
    namespace: [u8; 32],
    index: u32,
    purpose: u16,
}
impl From<DerivationPath> for PathRecord {
    fn from(p: DerivationPath) -> Self {
        Self {
            version: p.version.as_u16(),
            namespace: p.network_namespace,
            index: p.account_index,
            purpose: p.purpose.as_u16(),
        }
    }
}
impl PathRecord {
    fn path(self) -> Result<DerivationPath> {
        require(self.purpose == 1)?;
        Ok(DerivationPath {
            version: DerivationVersion::try_from(self.version)
                .map_err(|_| WalletError::Artifact)?,
            network_namespace: self.namespace,
            account_index: self.index,
            purpose: Purpose::FinancialSeed,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntendedRecord {
    schema: u16,
    catalog: Expectation,
    accounts: Vec<AccountRecord>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRecord {
    allocation: Receipt,
    account: Account,
    owner: [u8; 32],
    network: [u8; 32],
    config: [u8; 32],
    profile: [u8; 32],
    genesis: [u8; 32],
    association: [u8; 32],
    original: String,
    receive_root: [u8; 32],
    change_root: [u8; 32],
    required_until: u64,
    transport: TransportMode,
    kit_digest: [u8; 32],
    card_digest: [u8; 32],
}
impl IntendedRecord {
    fn new(value: &IntendedCapture) -> Self {
        assert!(value.current.is_none() && value.personal.is_none());
        Self {
            schema: 1,
            catalog: value.catalog.clone(),
            accounts: value
                .accounts
                .iter()
                .map(|a| AccountRecord {
                    allocation: a.allocation.clone(),
                    account: a.account.clone(),
                    owner: a.expected.owner,
                    network: a.expected.network,
                    config: a.expected.config,
                    profile: a.expected.profile,
                    genesis: a.expected.genesis,
                    association: a.expected.association,
                    original: hex::encode(a.trust.original),
                    receive_root: a.trust.receive_root,
                    change_root: a.trust.change_root,
                    required_until: a.trust.required_until,
                    transport: a.trust.transport,
                    kit_digest: a.kit_digest,
                    card_digest: a.card_digest,
                })
                .collect(),
        }
    }
    fn intended(self) -> Result<IntendedCapture> {
        require(self.schema == 1 && self.accounts.len() == 2)?;
        Ok(IntendedCapture {
            personal: None,
            current: None,
            catalog: self.catalog,
            accounts: self
                .accounts
                .into_iter()
                .map(|a| {
                    Ok(AccountExpectation {
                        allocation: a.allocation,
                        account: a.account,
                        expected: ExpectedKitAccount {
                            owner: a.owner,
                            network: a.network,
                            config: a.config,
                            profile: a.profile,
                            genesis: a.genesis,
                            association: a.association,
                        },
                        trust: KitTrust {
                            original: hex_array(&a.original)?,
                            receive_root: a.receive_root,
                            change_root: a.change_root,
                            required_until: a.required_until,
                            transport: a.transport,
                        },
                        kit_digest: a.kit_digest,
                        card_digest: a.card_digest,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRecord {
    schema: u16,
    content_digest: [u8; 32],
    recipient_commitment: [u8; 32],
    catalog: Expectation,
    accounts: Vec<SummaryRecord>,
    known_uncovered: Vec<PathRecord>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SummaryRecord {
    path: PathRecord,
    owner: [u8; 32],
    association: [u8; 32],
    kit_digest: [u8; 32],
    card_digest: [u8; 32],
    native_context: [[u8; 32]; 4],
    original: String,
    receive_root: [u8; 32],
    change_root: [u8; 32],
    required_until: u64,
    transport: TransportMode,
    original_roles: Vec<u8>,
    included_material: Vec<Dependency>,
    excluded_audit_dependencies: Vec<Dependency>,
}
impl ApprovalRecord {
    fn new(p: &RecoveryPreview) -> Self {
        assert!(p.current.is_none() && p.personal.is_none());
        Self {
            schema: 1,
            content_digest: p.content_digest,
            recipient_commitment: p.recipient_commitment,
            catalog: p.catalog.clone(),
            accounts: p
                .accounts
                .iter()
                .map(|a| SummaryRecord {
                    path: a.path.into(),
                    owner: a.owner,
                    association: a.association,
                    kit_digest: a.kit_digest,
                    card_digest: a.card_digest,
                    native_context: a.native_context,
                    original: hex::encode(a.trust.original),
                    receive_root: a.trust.receive_root,
                    change_root: a.trust.change_root,
                    required_until: a.trust.required_until,
                    transport: a.trust.transport,
                    original_roles: a.original_roles.clone(),
                    included_material: a.included_material.clone(),
                    excluded_audit_dependencies: a.excluded_audit_dependencies.clone(),
                })
                .collect(),
            known_uncovered: p.known_uncovered.iter().map(|p| (*p).into()).collect(),
        }
    }
    fn approval(self) -> Result<RecoveryPreview> {
        require(self.schema == 1 && self.accounts.len() == 2)?;
        Ok(RecoveryPreview {
            personal: None,
            current: None,
            content_digest: self.content_digest,
            recipient_commitment: self.recipient_commitment,
            catalog: self.catalog,
            accounts: self
                .accounts
                .into_iter()
                .map(|a| {
                    Ok(FactorSummary {
                        path: a.path.path()?,
                        owner: a.owner,
                        association: a.association,
                        kit_digest: a.kit_digest,
                        card_digest: a.card_digest,
                        native_context: a.native_context,
                        trust: KitTrust {
                            original: hex_array(&a.original)?,
                            receive_root: a.receive_root,
                            change_root: a.change_root,
                            required_until: a.required_until,
                            transport: a.transport,
                        },
                        original_roles: a.original_roles,
                        included_material: a.included_material,
                        excluded_audit_dependencies: a.excluded_audit_dependencies,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            known_uncovered: self
                .known_uncovered
                .into_iter()
                .map(PathRecord::path)
                .collect::<Result<Vec<_>>>()?,
        })
    }
}
fn hex_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    require(s.len() == N * 2)?;
    hex::decode(s)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)
}
fn json_read<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<T> {
    serde_json::from_slice(&setup::read(path, 1024 * 1024)?).map_err(|_| WalletError::Artifact)
}
fn json_new(path: &Path, value: &impl Serialize) -> Result<()> {
    let raw = Zeroizing::new(serde_json::to_vec(value).map_err(|_| WalletError::Artifact)?);
    setup::write_new(path, &raw)
}
fn json_exact(path: &Path, value: &impl Serialize) -> Result<()> {
    let raw = Zeroizing::new(serde_json::to_vec(value).map_err(|_| WalletError::Artifact)?);
    if path.exists() {
        require(setup::read(path, 1024 * 1024)?.as_slice() == raw.as_slice())
    } else {
        setup::write_new(path, &raw)
    }
}
fn identity(path: &Path) -> Result<Identity> {
    let raw = setup::read(path, 256)?;
    Identity::from_str(
        std::str::from_utf8(&raw)
            .map_err(|_| WalletError::Artifact)?
            .trim_end(),
    )
    .map_err(|_| WalletError::Artifact)
}
fn checker(workspace: &Path) -> Result<OfflineChecker> {
    let path =
        PathBuf::from(std::env::var("CEC_W03_S06_WORKER").map_err(|_| WalletError::Request)?);
    let sha256 =
        hex_array(&std::env::var("CEC_W03_S06_WORKER_SHA256").map_err(|_| WalletError::Request)?)?;
    require(digest(&fs::read(&path).map_err(|_| WalletError::Io)?) == sha256)?;
    Ok(OfflineChecker {
        worker: ArchiveWorkerPin { path, sha256 },
        workspace: workspace.to_path_buf(),
    })
}

fn refused_capture(
    payload: &wire::Payload,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    identity: &Identity,
    checker: &OfflineChecker,
) -> Result<()> {
    // Re-encrypt and reapprove the exact changed content digest, so refusal
    // reaches independent semantic trust rather than a stale ciphertext hash.
    let raw = wire::encode(payload)?;
    let mut approval = approval.clone();
    approval.content_digest = digest(&raw);
    let mut encrypted = OUTER.to_vec();
    encrypted.extend(age::encrypt(&identity.to_public(), &raw).map_err(|_| WalletError::Crypto)?);
    require(import_ciphertext(&encrypted, identity, intended, &approval, checker).is_err())
}

fn genuine_negatives(
    captured: &RecoveryCapture,
    intended: &IntendedCapture,
    approved: &RecoveryPreview,
    identity: &Identity,
    checker: &OfflineChecker,
) -> Result<()> {
    let saved = setup::read(&Path::new(OUTPUT).join("recovery.cecrp"), MAX_CIPHERTEXT)?;
    require(
        import_ciphertext(&saved, &Identity::generate(), intended, approved, checker).is_err(),
    )?;
    let mut bad_approval = approved.clone();
    bad_approval.content_digest[0] ^= 1;
    require(import_ciphertext(&saved, identity, intended, &bad_approval, checker).is_err())?;
    bad_approval = approved.clone();
    bad_approval.recipient_commitment[0] ^= 1;
    require(import_ciphertext(&saved, identity, intended, &bad_approval, checker).is_err())?;
    let mut wrong = intended.clone();
    wrong.accounts[0].trust.original[0] ^= 1;
    require(validate(Zeroizing::new(captured.raw.to_vec()), &wrong, checker).is_err())?;
    let mut payload = wire::decode(&captured.raw)?;
    payload.root[0] ^= 1;
    refused_capture(&payload, intended, approved, identity, checker)?;
    payload = wire::decode(&captured.raw)?;
    for factor in &mut payload.factors {
        factor.path.network_namespace[0] ^= 1;
    }
    refused_capture(&payload, intended, approved, identity, checker)?;
    wrong = intended.clone();
    wrong.accounts[0].expected.owner[0] ^= 1;
    require(validate(Zeroizing::new(captured.raw.to_vec()), &wrong, checker).is_err())?;
    wrong = intended.clone();
    wrong.accounts[0].expected.network[0] ^= 1;
    require(validate(Zeroizing::new(captured.raw.to_vec()), &wrong, checker).is_err())?;
    // A self-consistent original Q kit/card pair is still foreign to intended P.
    payload = wire::decode(&captured.raw)?;
    payload.factors[0].kit = Zeroizing::new(payload.factors[1].kit.to_vec());
    payload.factors[0].card = Zeroizing::new(payload.factors[1].card.to_vec());
    refused_capture(&payload, intended, approved, identity, checker)?;
    payload = wire::decode(&captured.raw)?;
    payload.factors[0].kit = Zeroizing::new(payload.factors[1].kit.to_vec());
    refused_capture(&payload, intended, approved, identity, checker)?;
    payload = wire::decode(&captured.raw)?;
    payload.factors[0].card = Zeroizing::new(payload.factors[1].card.to_vec());
    refused_capture(&payload, intended, approved, identity, checker)?;
    // Carry the changed kit digest into intended input, reaching the existing
    // strict original-kit grammar rather than stopping at outer byte identity.
    for kind in 0..4 {
        payload = wire::decode(&captured.raw)?;
        let kit = &mut payload.factors[0].kit;
        require(kit.len() > 247 && kit.starts_with(b"CECS26KIT\x02"))?;
        let backend = u32::from_be_bytes(
            kit[243..247]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ) as usize;
        let count = 247usize.checked_add(backend).ok_or(WalletError::Limit)?;
        require(count + 1 < kit.len())?;
        match kind {
            0 => kit[count + 1] = 255, // unknown role
            1 => kit.push(0),          // trailing plaintext
            2 => kit[count] = 7,       // missing required role set
            _ => kit[9] = 1,           // unsupported original-kit version
        }
        wrong = intended.clone();
        wrong.accounts[0].kit_digest = digest(kit);
        refused_capture(&payload, &wrong, approved, identity, checker)?;
    }
    payload = wire::decode(&captured.raw)?;
    payload.factors[0].association[0] ^= 1;
    refused_capture(&payload, intended, approved, identity, checker)?;
    payload = wire::decode(&captured.raw)?;
    let mut card: serde_json::Value =
        serde_json::from_slice(&payload.factors[0].card).map_err(|_| WalletError::Artifact)?;
    card["transport"] = serde_json::Value::String("tor".into());
    payload.factors[0].card =
        Zeroizing::new(serde_json::to_vec(&card).map_err(|_| WalletError::Artifact)?);
    wrong = intended.clone();
    wrong.accounts[0].trust.transport = TransportMode::Tor;
    wrong.accounts[0].card_digest = digest(&payload.factors[0].card);
    refused_capture(&payload, &wrong, approved, identity, checker)?;
    Ok(())
}

fn factors_from_intended(intended: &IntendedCapture) -> Result<Vec<FactorFiles>> {
    intended
        .accounts
        .iter()
        .map(|a| {
            let name = match a.account.path.account_index {
                0 => "p",
                1 => "q",
                _ => return Err(WalletError::Request),
            };
            Ok(FactorFiles {
                path: a.account.path,
                directory: Path::new(SOURCE).join("w").join(name),
            })
        })
        .collect()
}

/// The only interrupted process in this witness. It enters the real API with
/// a genuine already checked package, stops after durable publication, and can
/// never return a checked result to its parent.
#[test]
#[ignore = "internal valid export interruption child"]
fn export_interrupt_child() -> Result<()> {
    require(std::env::var("CEC_W03_S06_INTERRUPT_CHILD").as_deref() == Ok("1"))?;
    let output = Path::new(OUTPUT);
    let intended = json_read::<IntendedRecord>(&output.join("intended.json"))?.intended()?;
    let approved = json_read::<ApprovalRecord>(&output.join("approval.json"))?.approval()?;
    let opening = identity(Path::new(IDENTITY))?;
    let checker = checker(&output.join("checks"))?;
    let package = import_file(
        &output.join("recovery.cecrp"),
        &opening,
        &intended,
        &approved,
        &checker,
    )?;
    let captured = RecoveryCapture {
        raw: package._raw,
        preview: package.preview,
    };
    let private = setup::read(&Path::new(SOURCE).join("fixture-input"), 160)?;
    require(private.len() == 160)?;
    let key = StorageKey::from_bytes(
        private[32..64]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    drop(private);
    let catalog = Catalog::open(
        &Path::new(SOURCE).join("account-catalog"),
        key,
        intended.catalog.scope,
        Some(&intended.catalog),
    )
    .map_err(catalog_error)?;
    let factors = factors_from_intended(&intended)?;
    let guard = CaptureGuard::acquire(&catalog, &factors)?;
    let _never_checked = export_saved(
        &captured,
        &approved,
        &opening.to_public(),
        &opening,
        &intended,
        &checker,
        &output.join("interrupted-recovery.cecrp"),
        &guard,
    )?;
    Err(WalletError::RecoveryGuarded)
}

fn interrupted_export() -> Result<()> {
    let output = Path::new(OUTPUT);
    let marker = output.join("interrupted-publication-marker");
    let destination = output.join("interrupted-recovery.cecrp");
    if output.join("interruption-result.json").exists() {
        let result: serde_json::Value = json_read(&output.join("interruption-result.json"))?;
        require(
            result["status"] == "PASS"
                && result["stopped_after_real_export"] == true
                && result["killed_and_reaped"] == true,
        )?;
        require(
            setup::read(&marker, 256)?.as_slice() == b"published; saved coverage not returned"
                && destination.is_file(),
        )?;
        return Ok(());
    }
    require(!marker.exists() && !destination.exists())?;
    let mut child = ProcessCommand::new(std::env::current_exe().map_err(|_| WalletError::Io)?)
        .args([
            "--exact",
            "wallet_recovery_package::witness::export_interrupt_child",
            "--ignored",
            "--test-threads=1",
        ])
        .env("CEC_W03_S06_INTERRUPT_CHILD", "1")
        .env("CEC_W03_S06_STOP_AFTER_PUBLICATION", &marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| WalletError::Io)?;
    let start = Instant::now();
    let observed = (|| -> Result<()> {
        loop {
            if marker.exists() {
                let mut status = 0;
                let result = unsafe {
                    libc::waitpid(
                        child.id() as libc::pid_t,
                        &mut status,
                        libc::WNOHANG | libc::WUNTRACED,
                    )
                };
                if result == child.id() as libc::pid_t {
                    require(libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGSTOP)?;
                    break;
                }
                require(result >= 0)?;
            }
            require(child.try_wait().map_err(|_| WalletError::Io)?.is_none())?;
            require(start.elapsed() < Duration::from_secs(60))?;
            std::thread::sleep(Duration::from_millis(20));
        }
        require(destination.is_file())?;
        Ok(())
    })();
    // A stopped child has completed and reaped all checking helpers. Reap the
    // test child on every path, including a bounded pre-publication failure.
    let _ = child.kill();
    let status = child.wait().map_err(|_| WalletError::Io)?;
    observed?;
    require(!status.success())?;
    require(setup::read(&marker, 256)?.as_slice() == b"published; saved coverage not returned")?;
    json_new(
        &output.join("interruption-result.json"),
        &serde_json::json!({"status":"PASS","stopped_after_real_export":true,"killed_and_reaped":true,"coverage_returned":false}),
    )?;
    Ok(())
}

fn disposable_guard_negatives(
    captured: &RecoveryCapture,
    intended: &IntendedCapture,
    approved: &RecoveryPreview,
    opening: &Identity,
    checker: &OfflineChecker,
    old: &CheckedSavedRecovery,
) -> Result<()> {
    use cec_wallet_catalog::{Action, Command};
    let scratch = files::Scratch::new(Path::new(OUTPUT))?;
    let private = setup::read(&Path::new(SOURCE).join("fixture-input"), 160)?;
    require(private.len() == 160)?;
    let key =
        Zeroizing::new(<[u8; 32]>::try_from(&private[32..64]).map_err(|_| WalletError::Artifact)?);
    drop(private);
    let mut factors = Vec::new();
    for source in factors_from_intended(intended)? {
        let directory = scratch
            .path
            .join(format!("account-{}", source.path.account_index));
        setup::new_directory(&directory)?;
        files::publish_new(&directory.join("setup.lock"), b"")?;
        for &(name, cap) in SOURCE_FILES {
            let raw = setup::read(&source.directory.join(name), cap)?;
            files::publish_new(&directory.join(name), &raw)?;
            require(digest(&setup::read(&directory.join(name), cap)?) == digest(&raw))?;
        }
        factors.push(FactorFiles {
            path: source.path,
            directory,
        });
    }
    let mut catalog_paths = Vec::new();
    for name in ["catalog", "changed-catalog"] {
        let directory = scratch.path.join(name);
        setup::new_directory(&directory)?;
        files::publish_new(&directory.join("writer.lock"), b"")?;
        files::publish_new(
            &directory.join("catalog.enc"),
            &setup::read(
                &Path::new(SOURCE).join("account-catalog/catalog.enc"),
                10 * 1024 * 1024,
            )?,
        )?;
        catalog_paths.push(directory);
    }
    let catalog = Catalog::open(
        &catalog_paths[0],
        StorageKey::from_bytes(*key),
        intended.catalog.scope,
        Some(&intended.catalog),
    )
    .map_err(catalog_error)?;
    let guard = CaptureGuard::acquire(&catalog, &factors)?;
    let saved = Path::new(OUTPUT).join("recovery.cecrp");
    let kit_path = factors[0].directory.join("original-kit");
    let original = setup::read(&kit_path, MAX_KIT)?;
    let mut changed = Zeroizing::new(original.to_vec());
    changed[0] ^= 1;
    fs::write(&kit_path, &*changed).map_err(|_| WalletError::Io)?;
    require(check_saved(&saved, opening, intended, approved, checker, &guard).is_err())?;
    require(old.package().summary() == approved)?;
    fs::write(&kit_path, &*original).map_err(|_| WalletError::Io)?;
    require(guard.recheck().is_ok())?;
    // Existing unrelated destination bytes must survive a refused export.
    let substituted = scratch.path.join("substituted.cecrp");
    let mut ciphertext = setup::read(&saved, MAX_CIPHERTEXT)?;
    let end = ciphertext.len() - 1;
    ciphertext[end] ^= 1;
    files::publish_new(&substituted, &ciphertext)?;
    require(
        export_saved(
            captured,
            approved,
            &opening.to_public(),
            opening,
            intended,
            checker,
            &substituted,
            &guard,
        )
        .is_err(),
    )?;
    require(digest(&setup::read(&substituted, MAX_CIPHERTEXT)?) == digest(&ciphertext))?;
    require(old.package().summary() == approved)?;
    let mut changed_catalog = Catalog::open(
        &catalog_paths[1],
        StorageKey::from_bytes(*key),
        intended.catalog.scope,
        Some(&intended.catalog),
    )
    .map_err(catalog_error)?;
    let mut backend = intended.accounts[0]
        .account
        .backend
        .clone()
        .ok_or(WalletError::Artifact)?;
    backend.opaque_id[0] ^= 1;
    require(
        changed_catalog
            .execute(&Command {
                scope: intended.catalog.scope,
                request_id: [0xd1; 32],
                expected_generation: intended.catalog.generation,
                action: Action::DeclareBackend {
                    path: intended.accounts[0].account.path,
                    backend: backend.clone(),
                },
            })
            .is_err(),
    )?;
    require(changed_catalog.identity().map_err(catalog_error)? == intended.catalog)?;
    let mut wrong = intended.clone();
    wrong.accounts[0].account.backend = Some(backend);
    require(import_file(&saved, opening, &wrong, approved, checker).is_err())?;
    let mut dependencies = intended.accounts[0].account.dependencies.clone();
    require(!dependencies.is_empty())?;
    dependencies[0].opaque_id[0] ^= 1;
    dependencies.sort_by_key(|d| (d.role, d.opaque_id, d.version));
    changed_catalog
        .execute(&Command {
            scope: intended.catalog.scope,
            request_id: [0xd2; 32],
            expected_generation: intended.catalog.generation,
            action: Action::DeclareDependencies {
                path: intended.accounts[0].account.path,
                dependencies,
            },
        })
        .map_err(catalog_error)?;
    require(changed_catalog.accounts().map_err(catalog_error)?.len() == intended.accounts.len())?;
    let selected = setup::read(&catalog_paths[1].join("catalog.enc"), 10 * 1024 * 1024)?;
    fs::write(catalog_paths[0].join("catalog.enc"), &*selected).map_err(|_| WalletError::Io)?;
    require(check_saved(&saved, opening, intended, approved, checker, &guard).is_err())?;
    require(
        old.package().summary() == approved
            && old.ciphertext_digest() == digest(&setup::read(&saved, MAX_CIPHERTEXT)?),
    )?;
    drop(guard);
    drop(catalog);
    drop(changed_catalog);
    scratch.finish()?;
    Ok(())
}

/// Capture from existing trusted fixture custody only. Opening the catalog is
/// metadata-only; the one deliberate checkpoint records its checked receipt.
#[test]
#[ignore = "explicit retained S05r2 service-free witness; needs pinned S06 helper"]
fn retained_capture() -> Result<()> {
    require(
        Path::new(env!("CARGO_MANIFEST_DIR")) == Path::new(CHECKOUT).join("crates/cec-wallet"),
    )?;
    let source = Path::new(SOURCE);
    let output = Path::new(OUTPUT);
    setup::private_directory(output)?;
    require(output.join("preservation-before.json").is_file())?;
    let private = setup::read(&source.join("fixture-input"), 160)?;
    require(private.len() == 160)?;
    let private_digest = digest(&private);
    let scope = Scope {
        wallet_id: private[64..96]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        root_ref: private[96..128]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    };
    let root = Zeroizing::new(
        private[..32]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    let key = Zeroizing::new(
        private[32..64]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    let namespace: [u8; 32] = private[128..]
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    drop(private);
    let mut catalog = Catalog::open(
        &source.join("account-catalog"),
        StorageKey::from_bytes(*key),
        scope,
        None,
    )
    .map_err(catalog_error)?;
    let before = catalog.identity().map_err(catalog_error)?;
    let owners: serde_json::Value = json_read(&source.join("owners.json"))?;
    let mut accounts = Vec::new();
    let mut factors = Vec::new();
    for (index, name, owner_name) in [(0, "p", "alice"), (1, "q", "bob")] {
        let directory = source.join("w").join(name);
        let allocation = catalog
            .lookup_request([0x61 + index; 32])
            .map_err(catalog_error)?
            .ok_or(WalletError::Artifact)?
            .clone();
        require(
            allocation.path
                == DerivationPath {
                    version: DerivationVersion::DevV1,
                    network_namespace: namespace,
                    account_index: u32::from(index),
                    purpose: Purpose::FinancialSeed,
                },
        )?;
        let account = catalog
            .accounts()
            .map_err(catalog_error)?
            .iter()
            .find(|a| a.path == allocation.path)
            .ok_or(WalletError::Artifact)?
            .clone();
        let expected_owner = hex_array(owners[owner_name].as_str().ok_or(WalletError::Artifact)?)?;
        let card = setup::read(&directory.join("recovery-card.json"), MAX_CARD)?;
        let trust = parse_card(&card)?;
        let original = setup::read(&directory.join("original"), 160)?;
        require(original.as_slice() == trust.original)?;
        require(
            setup::read(&directory.join("identity-ready"), 32)?.as_slice() == digest(&original),
        )?;
        let binding = setup::read(&directory.join("derived-account-binding"), 110)?;
        require(
            binding.len() == 110
                && binding.starts_with(b"CEC-W03-SETUP\x01")
                && binding[46..78] == expected_owner,
        )?;
        let association = binding[14..46]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        require(
            binding[78..110] == digest(&setup::read(&directory.join("setup-command"), 32768)?),
        )?;
        let expected = ExpectedKitAccount {
            owner: expected_owner,
            network: trust.original[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            config: trust.original[32..64]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            profile: trust.original[64..96]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            genesis: trust.original[96..128]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            association,
        };
        accounts.push(AccountExpectation {
            allocation,
            account,
            expected,
            trust,
            kit_digest: digest(&setup::read(&directory.join("original-kit"), MAX_KIT)?),
            card_digest: digest(&card),
        });
        factors.push(FactorFiles {
            path: accounts.last().ok_or(WalletError::Artifact)?.account.path,
            directory,
        });
    }
    let intended = IntendedCapture {
        personal: None,
        current: None,
        catalog: before.clone(),
        accounts,
    };
    // Preserve independently selected trust BEFORE examining protected bytes.
    json_exact(
        &output.join("intended.json"),
        &IntendedRecord::new(&intended),
    )?;
    let checkpoint = output.join("catalog-checkpoint");
    if !checkpoint.exists() {
        catalog.checkpoint(&checkpoint).map_err(catalog_error)?;
    }
    require(
        ImportedSnapshot::read(
            &checkpoint,
            &StorageKey::from_bytes(*key),
            scope,
            Some(&before),
        )
        .map_err(catalog_error)?
        .identity()
        .map_err(catalog_error)?
            == before,
    )?;
    require(catalog.identity().map_err(catalog_error)? == before)?;
    let identity_path = Path::new(IDENTITY);
    let keys = identity_path.parent().ok_or(WalletError::Permissions)?;
    let parent = keys.parent().ok_or(WalletError::Permissions)?;
    if !parent.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(parent)
            .map_err(|_| WalletError::Io)?;
    }
    setup::private_directory(parent)?;
    if !keys.exists() {
        setup::new_directory(keys)?;
    }
    setup::private_directory(keys)?;
    let opening = if identity_path.exists() {
        identity(identity_path)?
    } else {
        let opening = Identity::generate();
        setup::write_new(
            identity_path,
            opening.to_string().expose_secret().as_bytes(),
        )?;
        opening
    };
    let recipient = opening.to_public();
    let checks = output.join("checks");
    if !checks.exists() {
        setup::new_directory(&checks)?;
    }
    let checker = checker(&checks)?;
    let guard = CaptureGuard::acquire(&catalog, &factors)?;
    let captured = capture(
        root,
        key,
        setup::read(&checkpoint, 10 * 1024 * 1024)?,
        &intended,
        &recipient,
        &guard,
        &checker,
    )?;
    let approved = captured.preview().clone();
    require(approved.accounts.len() == 2 && approved.known_uncovered.is_empty())?;
    require(
        approved
            .accounts
            .iter()
            .all(|a| a.original_roles.len() >= 8),
    )?;
    json_exact(
        &output.join("approval.json"),
        &ApprovalRecord::new(&approved),
    )?;
    let destination = output.join("recovery.cecrp");
    let refused_destination = output.join("unapproved-never-published");
    let mut stale = approved.clone();
    stale.accounts[0].kit_digest[0] ^= 1;
    require(
        export_saved(
            &captured,
            &stale,
            &recipient,
            &opening,
            &intended,
            &checker,
            &refused_destination,
            &guard,
        )
        .is_err(),
    )?;
    require(
        export_saved(
            &captured,
            &approved,
            &Identity::generate().to_public(),
            &opening,
            &intended,
            &checker,
            &refused_destination,
            &guard,
        )
        .is_err(),
    )?;
    require(!refused_destination.exists())?;
    let saved = export_saved(
        &captured,
        &approved,
        &recipient,
        &opening,
        &intended,
        &checker,
        &destination,
        &guard,
    )?;
    require(
        saved.package().summary() == &approved && saved.package().later_account_count().is_none(),
    )?;
    let ciphertext_digest = saved.ciphertext_digest();
    // Retry and restart both consume the actual original saved ciphertext.
    require(
        export_saved(
            &captured,
            &approved,
            &recipient,
            &opening,
            &intended,
            &checker,
            &destination,
            &guard,
        )?
        .ciphertext_digest()
            == ciphertext_digest,
    )?;
    drop(saved);
    drop(guard);
    drop(catalog);
    interrupted_export()?;
    let private = setup::read(&source.join("fixture-input"), 160)?;
    let reopen_key = StorageKey::from_bytes(
        private[32..64]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    drop(private);
    let catalog = Catalog::open(
        &source.join("account-catalog"),
        reopen_key,
        scope,
        Some(&before),
    )
    .map_err(catalog_error)?;
    let guard = CaptureGuard::acquire(&catalog, &factors)?;
    let reopened = check_saved(
        &destination,
        &identity(identity_path)?,
        &intended,
        &approved,
        &checker,
        &guard,
    )?;
    require(reopened.ciphertext_digest() == ciphertext_digest)?;
    let reconciled = check_saved(
        &output.join("interrupted-recovery.cecrp"),
        &opening,
        &intended,
        &approved,
        &checker,
        &guard,
    )?;
    require(reconciled.package().summary() == &approved)?;
    require(
        reopened
            .package()
            .coverage_against(&catalog, &intended.accounts)?
            .uncovered
            .is_empty(),
    )?;
    require(digest(&setup::read(&source.join("fixture-input"), 160)?) == private_digest)?;
    genuine_negatives(&captured, &intended, &approved, &opening, &checker)?;
    disposable_guard_negatives(
        &captured, &intended, &approved, &opening, &checker, &reopened,
    )?;
    json_exact(
        &output.join("capture-result.json"),
        &serde_json::json!({"schema":"cec-w03-s06-retained-capture-v1","status":"PASS","accounts":2,"catalog_generation":before.generation,"catalog_digest":hex::encode(before.digest),"ciphertext_sha256":hex::encode(ciphertext_digest),"worker_sha256":hex::encode(checker.worker.sha256),"checked_saved":true,"exact_retry_preserved":true,"restart_readback":true,"genuine_negative_cases":17,"disposable_source_material_change":"REFUSED","same_count_catalog_substitution":"REFUSED","backend_replacement":"REFUSED","saved_file_substitution":"REFUSED","old_checked_handle_preserved":true,"real_export_interruption_reconciled":true,"interrupted_ciphertext_sha256":hex::encode(reconciled.ciphertext_digest()),"later_account_count":"Unknown","metadata_checkpoint_only":true,"restore":"NOT_RUN","services":"NOT_RUN"}),
    )?;
    Ok(())
}

/// Invoked by the strict bwrap adapter with only selected recovery/trust inputs,
/// checking software/runtime libraries, and the fresh exact S06 scratch root.
#[test]
#[ignore = "must run only through scripts/wallet-w03-s06.py isolated-import"]
fn isolated_import() -> Result<()> {
    require(std::env::var("CEC_W03_S06_ISOLATED").as_deref() == Ok("1"))?;
    for path in [
        "fixture-input",
        "account-catalog",
        "w/p/original-kit",
        "w/q/recovery-card.json",
        "w/p/wallet",
        "w/p/keyring",
        "w/p/setup-secrets",
        "w/p/recovery-backend",
        "w/q/wallet",
        "w/q/keyring",
        "w/q/setup-secrets",
        "w/q/recovery-backend",
        "native/wallets",
        "native/keyrings",
        "native/native-signing-guards",
        "p/sa",
        "requests",
        "results",
    ] {
        require(
            fs::read_dir(Path::new(SOURCE).join(path)).is_err()
                && File::open(Path::new(SOURCE).join(path)).is_err(),
        )?;
    }
    require(File::open(Path::new(CHECKOUT).join("crates/cec-wallet/src/lib.rs")).is_err())?;
    require(File::open(IDENTITY).is_err())?;
    let host_pid = std::env::var("CEC_W03_S06_HOST_PID").map_err(|_| WalletError::Request)?;
    require(host_pid.parse::<u32>().map_err(|_| WalletError::Request)? > 256)?;
    require(File::open(format!("/proc/{host_pid}/root{SOURCE}/fixture-input")).is_err())?;
    require(File::open(format!("/proc/1/root{SOURCE}/fixture-input")).is_err())?;
    require(
        TcpStream::connect_timeout(
            &"198.51.100.1:80"
                .parse::<SocketAddr>()
                .map_err(|_| WalletError::Request)?,
            Duration::from_millis(100),
        )
        .is_err(),
    )?;
    for fd in 3..256 {
        require(unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1)?;
    }
    let output = Path::new(OUTPUT);
    setup::private_directory(output)?;
    let before = fs::read_dir(output).map_err(|_| WalletError::Io)?.count();
    require(before == 0)?;
    let intended = json_read::<IntendedRecord>(Path::new("/inputs/intended"))?.intended()?;
    let approved = json_read::<ApprovalRecord>(Path::new("/inputs/approval"))?.approval()?;
    let opening = identity(Path::new("/inputs/identity"))?;
    let checker = checker(output)?;
    let package = import_file(
        Path::new("/inputs/package"),
        &opening,
        &intended,
        &approved,
        &checker,
    )?;
    require(
        package.summary() == &approved
            && package.catalog().accounts().len() == 2
            && package.later_account_count().is_none(),
    )?;
    require(fs::read_dir(output).map_err(|_| WalletError::Io)?.count() == 0)?;
    json_new(
        &output.join("import-result.json"),
        &serde_json::json!({"schema":"cec-w03-s06-isolated-import-v1","status":"PASS","accounts":2,"source_access_denied":true,"host_proc_denied":true,"network_denied":true,"activation_outputs":0,"later_account_count":"Unknown","restore":"NOT_RUN"}),
    )?;
    Ok(())
}
