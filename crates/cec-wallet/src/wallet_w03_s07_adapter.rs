//! Finite S07 package custody/selected restore harness. No financial answers.
use super::*;
use crate::wallet_recovery_package::{
    self as package,
    records::{ApprovalRecord, IntendedRecord},
    *,
};
use age::secrecy::ExposeSecret;
use cec_wallet_catalog::{Catalog, Scope, StorageKey};
use cec_wallet_keys::RootSecret;
use std::str::FromStr;
use zeroize::Zeroizing;

fn custody() -> Check<PathBuf> {
    let path =
        PathBuf::from(std::env::var_os("CEC_W03_S07_CUSTODY").ok_or("S07_CUSTODY_REQUIRED")?);
    need(path.is_absolute(), "S07_ABSOLUTE_CUSTODY")?;
    Ok(path)
}
fn record<T: for<'a> serde::Deserialize<'a>>(path: &Path) -> Check<T> {
    ck(
        serde_json::from_slice(&read(path, 1024 * 1024)?),
        "S07_TRUST_RECORD",
    )
}
fn json_new(path: &Path, value: &impl serde::Serialize) -> Check {
    save(path, value)
}
fn identity() -> Check<Identity> {
    let raw = read(&custody()?.join("keys/package-age-identity"), 256)?;
    ck(
        Identity::from_str(ck(std::str::from_utf8(&raw), "S07_IDENTITY_UTF8")?.trim()),
        "S07_IDENTITY",
    )
}
impl Run {
    fn s07_checker(&self, tag: &str) -> Check<OfflineChecker> {
        new_dir(&self.root.join("recovery-checks").join(tag))?;
        Ok(OfflineChecker {
            worker: self.archive_pin("archive")?,
            workspace: self.root.join("recovery-checks").join(tag),
        })
    }
    fn archive_pin(&self, role: &str) -> Check<ArchiveWorkerPin> {
        let p = self.role(role)?;
        Ok(ArchiveWorkerPin {
            path: p.path,
            sha256: hash(&p.sha256_hex)?,
        })
    }
    fn s07_load_package(
        &self,
        capture: &str,
        tag: &str,
    ) -> Check<(ValidatedRecoveryPackage, IntendedCapture)> {
        let base = custody()?.join(capture);
        let intended = ck(
            record::<IntendedRecord>(&base.join("intended.json"))?.intended(),
            "S07_INTENDED",
        )?;
        let approval = ck(
            record::<ApprovalRecord>(&base.join("approval.json"))?.approval(),
            "S07_APPROVAL",
        )?;
        let package = ck(
            package::import_file(
                &base.join("package"),
                &identity()?,
                &intended,
                &approval,
                &self.s07_checker(tag)?,
            ),
            "S07_PACKAGE_AUTHENTICATION",
        )?;
        Ok((package, intended))
    }
    fn s07_selected(&self, capture: &str, n: usize, tag: &str) -> Check<SelectedRecoveryAccount> {
        need(n < 2, "S07_SELECTED_ACCOUNT")?;
        let (package, intended) = self.s07_load_package(capture, tag)?;
        let account = intended
            .accounts
            .get(n)
            .ok_or("S07_CAPTURE_ACCOUNT_ABSENT")?;
        need(
            account.account.path.account_index == n as u32,
            "S07_CAPTURE_PATH",
        )?;
        ck(
            package.select_account(account.account.path, account),
            "S07_SELECT_CAPTURED_ACCOUNT",
        )
    }
    fn s07_capture(&self, name: &str, count: usize) -> Check {
        let base = custody()?.join(name);
        let identity_path = custody()?.join("keys/package-age-identity");
        if name == "old" && !identity_path.exists() {
            let generated = Identity::generate();
            ck(
                setup::write_new(
                    &identity_path,
                    generated.to_string().expose_secret().as_bytes(),
                ),
                "S07_IDENTITY_SAVE",
            )?;
        }
        let identity = identity()?;
        let input = ck(
            setup::read(&self.root.join("fixture-input"), 160),
            "S07_PRIVATE_FIXTURE",
        )?;
        need(input.len() == 160, "S07_FIXTURE_LENGTH")?;
        let root = RootSecret::from_bytes(input[..32].try_into().map_err(|_| "S07_ROOT")?);
        let key: [u8; 32] = input[32..64].try_into().map_err(|_| "S07_KEY")?;
        let scope = Scope {
            wallet_id: input[64..96].try_into().map_err(|_| "S07_SCOPE")?,
            root_ref: input[96..128].try_into().map_err(|_| "S07_SCOPE")?,
        };
        let mut catalog = ck(
            Catalog::open(
                &self.root.join("account-catalog"),
                StorageKey::from_bytes(key),
                scope,
                None,
            ),
            "S07_CAPTURE_CATALOG",
        )?;
        let rows = ck(catalog.accounts(), "S07_CAPTURE_ROWS")?;
        need(rows.len() == count, "S07_ACTUAL_STAGED_CATALOG_COUNT")?;
        if count == 1 {
            need(
                !self.root.join("w/q").exists(),
                "S07_Q_PRIVATE_MATERIAL_MUST_BE_ABSENT",
            )?;
        }
        let mut accounts = Vec::new();
        let mut factors = Vec::new();
        for (n, row) in rows.iter().enumerate() {
            need(
                row.path.account_index == n as u32,
                "S07_CAPTURE_ACCOUNT_INDEX",
            )?;
            let directory = self.root.join("w").join(["p", "q"][n]);
            let card = read(&directory.join("recovery-card.json"), package::MAX_CARD)?;
            let trust = ck(package::parse_card(&card), "S07_ORIGINAL_CARD")?;
            let binding = read(&directory.join("derived-account-binding"), 110)?;
            need(
                binding.len() == 110 && binding.starts_with(b"CEC-W03-SETUP\x01"),
                "S07_ORIGINAL_BINDING",
            )?;
            let owner = ck(
                crate::nam_owner_from_seed(root.derive_nam_account_seed(row.path).borrow_for_nam()),
                "S07_DERIVED_OWNER",
            )?;
            need(binding[46..78] == owner, "S07_CAPTURE_ACTUAL_OWNER")?;
            let allocation = ck(
                catalog.lookup_request([0x61 + n as u8; 32]),
                "S07_ORIGINAL_ALLOCATION",
            )?
            .ok_or("S07_ALLOCATION_ABSENT")?
            .clone();
            let c = self.genesis.ledger().context();
            accounts.push(AccountExpectation {
                allocation,
                account: row.clone(),
                expected: crate::pndr_recovery_kit::ExpectedKitAccount {
                    owner,
                    network: c.network,
                    config: c.config,
                    profile: c.profile,
                    genesis: self.genesis.ledger().genesis_hash(),
                    association: binding[14..46].try_into().map_err(|_| "S07_ASSOCIATION")?,
                },
                trust,
                kit_digest: Sha256::digest(read(
                    &directory.join("original-kit"),
                    package::MAX_KIT,
                )?)
                .into(),
                card_digest: Sha256::digest(&card).into(),
            });
            factors.push(FactorFiles {
                path: row.path,
                directory,
            });
        }
        let intended = IntendedCapture {
            personal: None,
            current: None,
            catalog: ck(catalog.identity(), "S07_CAPTURE_IDENTITY")?,
            accounts,
        };
        json_new(&base.join("intended.json"), &IntendedRecord::new(&intended))?;
        let checkpoint = base.join("catalog-checkpoint");
        ck(catalog.checkpoint(&checkpoint), "S07_CAPTURE_CHECKPOINT")?;
        let guard = ck(
            CaptureGuard::acquire(&catalog, &factors),
            "S07_CAPTURE_GUARD",
        )?;
        let checker = self.s07_checker(&format!("capture-{name}"))?;
        let captured = ck(
            package::capture(
                Zeroizing::new(input[..32].try_into().map_err(|_| "S07_ROOT")?),
                Zeroizing::new(key),
                Zeroizing::new(read(
                    &checkpoint,
                    cec_wallet_catalog::MAX_CHECKPOINT_CIPHERTEXT_BYTES,
                )?),
                &intended,
                &identity.to_public(),
                &guard,
                &checker,
            ),
            "S07_CAPTURE",
        )?;
        let approved = captured.preview().clone();
        json_new(&base.join("approval.json"), &ApprovalRecord::new(&approved))?;
        let saved = ck(
            package::export_saved(
                &captured,
                &approved,
                &identity.to_public(),
                &identity,
                &intended,
                &checker,
                &base.join("package"),
                &guard,
            ),
            "S07_EXPORT_AND_CHECK_SAVED",
        )?;
        if name == "old" {
            save(
                &self.root.join("p-only-capture-checked.json"),
                &json!({"status":"PASS","accounts":1,"saved_file_checked":true}),
            )?;
        }
        save(
            &self.root.join(format!("s07-capture-{name}.json")),
            &json!({"status":"PASS", "accounts":count,
            "generation":saved.package().summary().catalog.generation,
            "digest":hex::encode(saved.package().summary().content_digest),"later_account_count":"Unknown"}),
        )
    }
    pub(super) fn w03_s07_package_phase(&self, phase: &str, target: u64) -> Check {
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(fees::phase_deadline()?);
        match phase {
            "capture-old" => self.s07_capture("old", 1),
            "capture-latest" => self.s07_capture("latest", 2),
            "import-old-p" | "import-latest-q" => {
                let (name, n) = if phase == "import-old-p" {
                    ("old", 0)
                } else {
                    ("latest", 1)
                };
                let selected = self.s07_selected(name, n, phase)?;
                let destination = self.root.join("imports").join(["p", "q"][n]);
                ck(
                    selected.materialize_originals(OriginalMaterialization {
                        staging: destination.clone(),
                        destination: destination.join("originals"),
                        workspace: self
                            .root
                            .join("recovery-checks")
                            .join(format!("materialize-{n}")),
                        worker: self.archive_pin("archive")?,
                    }),
                    "S07_MATERIALIZE_SELECTED_ORIGINALS",
                )?;
                Ok(())
            }
            "restore-old-p"
            | "resume-old-p"
            | "resume-old-p-observer"
            | "resume-old-p-entropy"
            | "resume-old-p-publication"
            | "resume-old-p-deliveries"
            | "restore-q" => {
                let resume_old_p = matches!(
                    phase,
                    "resume-old-p"
                        | "resume-old-p-observer"
                        | "resume-old-p-entropy"
                        | "resume-old-p-publication"
                        | "resume-old-p-deliveries"
                );
                let (name, n) = if phase != "restore-q" {
                    ("old", 0)
                } else {
                    ("latest", 1)
                };
                let selected = self.s07_selected(name, n, phase)?;
                let role = ["p", "q"][n];
                let workspace = self.root.join("recovery-checks").join(match phase {
                    "resume-old-p" => "engine-0-resume-01".to_owned(),
                    "resume-old-p-observer" => "engine-0-resume-02".to_owned(),
                    "resume-old-p-entropy" => "engine-0-resume-03".to_owned(),
                    "resume-old-p-publication" => "engine-0-resume-04".to_owned(),
                    "resume-old-p-deliveries" => "engine-0-resume-05".to_owned(),
                    _ => format!("engine-{n}"),
                });
                let workspace = if phase == "resume-old-p-deliveries" {
                    // Checker scratch is disposable DATA; preserve every failed
                    // directory while resuming the same guarded financial state.
                    let mut selected = None;
                    for attempt in 0..256 {
                        let candidate = if attempt == 0 {
                            workspace.clone()
                        } else {
                            self.root
                                .join("recovery-checks")
                                .join(format!("engine-0-resume-05-attempt-{attempt}"))
                        };
                        match std::fs::symlink_metadata(&candidate) {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                selected = Some(candidate);
                                break;
                            }
                            Ok(_) => (),
                            Err(_) => return Err("S07_RESUME_CHECK_WORKSPACE".into()),
                        }
                    }
                    selected.ok_or("S07_FINITE_RESUME_CHECK_WORKSPACES")?
                } else {
                    workspace
                };
                if resume_old_p {
                    need(
                        matches!(std::fs::symlink_metadata(&workspace),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                        "S07_RESUME_CHECK_WORKSPACE_MUST_BE_ABSENT",
                    )?;
                }
                let execution = TrustedRestoreExecution {
                    destination: self.root.join("restored").join(role),
                    coordinator: self.root.join(role).join("c.sock"),
                    staging: self.root.join("imports").join(role),
                    workspace,
                    archive_worker: self.archive_pin("archive")?,
                    archive_verifier: self.archive_pin("verifier")?,
                    envelope_worker: self.archive_pin("envelope")?,
                    provider_worker: self.archive_pin("provider")?,
                    history_helper: self.archive_pin("helper")?,
                    engine_genesis: self.engine.clone(),
                    clock: self.root.join("clock"),
                    archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1,
                    deadline: fees::phase_deadline()?,
                    timeout_seconds: 7200,
                };
                let restored = if resume_old_p {
                    ck(selected.resume(execution), "S07_SELECTED_P_RESUME")?
                } else {
                    ck(selected.restore(execution), "S07_SELECTED_RESTORE")?
                };
                let r = restored.report().ok_or("S07_RESTORE_REPORT")?;
                save(
                    &self
                        .root
                        .join("restored")
                        .join(role)
                        .join("owner-paths.json"),
                    &json!({"indexed_wallet":r.indexed_wallet,
                    "keyring":r.keyring,"public_pages":r.public_pages,"history_cache":r.history_cache,"verified_height":r.verified_height,
                    "writer_generation":r.writer_generation,"disk_reopened":r.disk_reopened,"available_received":r.available_received}),
                )
            }
            "adopt-latest-p" => {
                let old = self.s07_selected("old", 0, "adopt-old-p")?;
                let config: OwnerRuntimeConfig = ck(
                    serde_json::from_value(self.w03_s07_restored_config(0, target, false)?),
                    "S07_REOPEN_CONFIG",
                )?;
                let prior = ck(
                    old.bind_existing(
                        &self.root.join("imports/p/originals"),
                        config,
                        fees::phase_deadline()?,
                    ),
                    "S07_REOPEN_OLD_P",
                )?;
                let latest = self.s07_selected("latest", 0, "adopt-latest-p")?;
                let adopted = ck(latest.adopt(&prior), "S07_EXACT_P_ADOPTION")?;
                let config = ck(
                    serde_json::from_value(self.w03_s07_restored_config(0, target, false)?),
                    "S07_ADOPTED_CONFIG",
                )?;
                ck(
                    ck(
                        adopted.start(config, fees::phase_deadline()?),
                        "S07_ADOPTED_CURRENT_REOPEN",
                    )?
                    .stop(),
                    "S07_ADOPTED_STOP",
                )?;
                save(
                    &self.root.join("restored/p/latest-adopted.json"),
                    &json!({"status":"PASS","second_fence":false}),
                )
            }
            _ => Err("S07_PACKAGE_PHASE".into()),
        }
    }
    pub(super) fn w03_s07_restored_config(
        &self,
        n: usize,
        target: u64,
        change: bool,
    ) -> Check<Value> {
        need(n < 2, "S07_RESTORED_ACCOUNT")?;
        let name = if n == 0 && !self.root.join("restored/p/latest-adopted.json").exists() {
            "old"
        } else {
            "latest"
        };
        // Configuration selects only retained independently trusted card DATA;
        // actual package/store authentication takes place at actor startup.
        let intended = ck(
            record::<IntendedRecord>(&custody()?.join(name).join("intended.json"))?.intended(),
            "S07_CONFIG_INTENDED",
        )?;
        let trust = &intended.accounts.get(n).ok_or("S07_CONFIG_ACCOUNT")?.trust;
        let role = ["p", "q"][n];
        let root = self.root.join("restored").join(role);
        let paths: Value = record(&root.join("owner-paths.json"))?;
        let material = root.join("original-inputs");
        let endpoint = self.root.join(role);
        let mut recipients = serde_json::Map::new();
        for i in 0..if name == "old" { 1 } else { 2 } {
            let key = self
                .root
                .join("public-contacts")
                .join(NAMES[i])
                .join("receive-key.cipher");
            if !key.exists() {
                continue;
            }
            let locator = pin(&key)?.sha256_hex;
            recipients.insert(locator.clone(),json!({"enrollment":pin(&endpoint.join("routes").join(&locator).join("enrollment"))?,"key_cipher":pin(&key)?}));
        }
        let c = self.genesis.ledger().context();
        Ok(
            json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":root,"wallet_directory":paths["indexed_wallet"],"restored_indexed_directory":paths["indexed_wallet"],
            "keyring_directory":paths["keyring"],"socket":self.root.join(format!("owner-{n}.sock")),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":hex::encode(trust.receive_root),"own_change_root_hex":hex::encode(trust.change_root),"engine_genesis":pin(&self.engine)?,"profile_directory":self.native.join("profile"),
            "history_helper":self.role("helper")?,"history_blocks":paths["history_cache"],"public_pages":paths["public_pages"],"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":{"archive_codec":"dpos_i5_local_v1","current_local_plan":null,"endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&material.join("enrollment"))?,
            "writer_context":pin(&root.join("writer-context"))?,"original":pin(&material.join("original"))?,"recovery_backend":pin(&material.join("software-backend"))?,"replacement_bootstrap":null,
            "clock":self.root.join("clock"),"recipients":recipients,"sender_key_cipher":pin(&material.join("change-key-cipher"))?,"discovery_original":pin(&material.join(if change {"change-discovery"}else{"receive-discovery"}))?,
            "discovery_key_cipher":pin(&material.join(if change{"change-key-cipher"}else{"receive-key-cipher"}))?,"archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"current_discovery_worker":null,"required_until":trust.required_until},
            "release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][1]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"escrow_worker":null,"startup_timeout_seconds":1800,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":target}),
        )
    }
    pub(super) fn w03_s07_check_store(
        &self,
        n: usize,
        store: &mut crate::wallet_store::WalletStore,
    ) -> Check {
        let name = if n == 0 && !self.root.join("restored/p/latest-adopted.json").exists() {
            "old"
        } else {
            "latest"
        };
        let selected = self.s07_selected(name, n, &format!("held-store-{n}"))?;
        ck(selected.check_store(store), "S07_SELECTED_HELD_STORE")
    }
    pub(super) fn w03_s07_start_restored(
        &self,
        n: usize,
        config: OwnerRuntimeConfig,
        deadline: Option<Instant>,
        ready: Option<NativeReadyHook>,
        response: Option<NativeResponseHook>,
    ) -> crate::pndr_owner_runtime::Result<OwnerRuntimeHandle> {
        let deadline = deadline.ok_or(crate::pndr_owner_runtime::Error::Configuration)?;
        let name = if n == 0 && !self.root.join("restored/p/latest-adopted.json").exists() {
            "old"
        } else {
            "latest"
        };
        let selected = self
            .s07_selected(name, n, &format!("startup-{n}"))
            .map_err(|_| crate::pndr_owner_runtime::Error::Wallet)?;
        selected
            .start_existing(
                &self
                    .root
                    .join("imports")
                    .join(["p", "q"][n])
                    .join("originals"),
                config,
                deadline,
                ready,
                response,
            )
            .map_err(|_| crate::pndr_owner_runtime::Error::Wallet)
    }
}
