//! S09 scheduling and private observations over the maintained owner APIs.
//! No recovery balance, note opening or current archive head enters restore.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn fixture_preflight(root: &Path) -> Check<Value> {
    use cec_core::pndr_publication::S28Local as L;
    need(root == Path::new(RECOVERY_ROOT), "RECOVERY_CANONICAL_ROOT")?;
    let input: Value = ck(
        serde_json::from_slice(&read(&root.join("runtime.json"), 65536)?),
        "RECOVERY_RUNTIME",
    )?;
    need(
        input["proof_timeout_seconds"] == 1800 && input["native_ready_parent_seconds"] == 7200,
        "RECOVERY_PROSPECTIVE_BUDGET",
    )?;
    // Three operations, eleven real outputs, five spent inputs. Restore/import
    // publications have finite headroom in the already maintained S28 profile.
    need(
        L::MAX_NATIVE_HEIGHT >= 48
            && L::MAX_PRIVATE_GENERATIONS >= 64
            && L::MAX_PUBLICATIONS >= 96
            && L::FUNDED_SECONDS >= 21600,
        "RECOVERY_FINITE_CAPACITY",
    )?;
    Ok(
        json!({"status":"PASS","monetary_operations":3,"real_outputs":11,"consumed_inputs":5,
        "native_checkpoint_budget":48,"capacity_id_hex":hex::encode(L::identity()),
        "proof_timeout_seconds":1800,"native_ready_parent_seconds":7200,
        "original_replacement_before_kit_required":true}),
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreProtectionClientSelection {
    schema: String,
    worker_build_id: String,
    original_runtime_sha256: String,
    native_manifest_sha256: String,
    provider_plan_sha256: String,
    original_archive_sha256: String,
    original_provider_sha256: String,
    original_current_discovery_sha256: String,
    original_archive: PinnedFile,
    original_provider: PinnedFile,
    original_current_discovery: PinnedFile,
    roles: std::collections::BTreeMap<String, PinnedFile>,
}
pub(super) fn selected_preprotection_workers(
    root: &Path,
    native: &Path,
    input: &Value,
    path: &Path,
) -> Check<Value> {
    need(
        root == Path::new(RECOVERY_ROOT)
            && path == root.join("pre-enrollment-worker-selection.json"),
        "RECOVERY_CLIENT_SELECTION_EXACT_SCOPE",
    )?;
    let raw = read(path, 65536)?;
    let selection: PreProtectionClientSelection =
        ck(serde_json::from_slice(&raw), "RECOVERY_CLIENT_SELECTION")?;
    need(
        selection.schema == "cec-nam-s09-pre-protection-client-v1"
            && hash(&selection.worker_build_id)
                .is_ok_and(|id| hex::encode(id) == selection.worker_build_id)
            && selection
                .roles
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                == ["current_discovery", "provider"]
            && selection.original_runtime_sha256 == pin(&root.join("runtime.json"))?.sha256_hex
            && selection.native_manifest_sha256 == pin(&native.join("manifest.json"))?.sha256_hex
            && selection.provider_plan_sha256 == pin(&root.join("provider-plan"))?.sha256_hex,
        "RECOVERY_CLIENT_ORIGINAL_CONTEXT",
    )?;
    for (role, original, digest) in [
        (
            "archive",
            &selection.original_archive,
            &selection.original_archive_sha256,
        ),
        (
            "provider",
            &selection.original_provider,
            &selection.original_provider_sha256,
        ),
        (
            "current_discovery",
            &selection.original_current_discovery,
            &selection.original_current_discovery_sha256,
        ),
    ] {
        let old: PinnedFile = ck(
            serde_json::from_value(input["roles"][role].clone()),
            "RECOVERY_CLIENT_ORIGINAL_ROLE",
        )?;
        need(
            original.path == old.path
                && original.sha256_hex == old.sha256_hex
                && *digest == old.sha256_hex,
            "RECOVERY_CLIENT_ORIGINAL_PIN",
        )?;
    }
    let provider = selection
        .roles
        .get("provider")
        .ok_or("RECOVERY_CLIENT_PROVIDER")?;
    let discovery = selection
        .roles
        .get("current_discovery")
        .ok_or("RECOVERY_CLIENT_DISCOVERY")?;
    need(
        provider.path == discovery.path && provider.sha256_hex == discovery.sha256_hex,
        "RECOVERY_CLIENT_ONE_CURRENT_BINARY",
    )?;
    hash(&provider.sha256_hex)?;
    let expected =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256")
            .join(&provider.sha256_hex);
    need(
        provider.path == expected
            && ck(
                std::fs::canonicalize(&expected),
                "RECOVERY_CLIENT_CANONICAL_OBJECT",
            )? == expected
            && pin(&expected)?.sha256_hex == provider.sha256_hex,
        "RECOVERY_CLIENT_ACTUAL_FROZEN_OBJECT",
    )?;
    let acceptance = root.join("pre-protection-client-acceptance.json");
    let accepted = json!({"schema":"cec-nam-s09-pre-protection-client-acceptance-v1","selection_sha256":hex::encode(Sha256::digest(&raw)),"worker_build_id":selection.worker_build_id});
    if !acceptance.exists() {
        for name in NAMES {
            for marker in [
                "protection-context",
                "protection-context-before-first-kit-history",
                "saved-kit-replacement-binding",
                "saved-kit-exported",
                "saved-kit-checked",
                "original-kit",
            ] {
                need(
                    !root
                        .join("w")
                        .join(name)
                        .join(marker)
                        .try_exists()
                        .map_err(|_| "RECOVERY_CLIENT_STAGE_METADATA")?,
                    "RECOVERY_CLIENT_BEFORE_FIRST_PROTECTION_ONLY",
                )?;
            }
        }
        need(
            [
                "recovery-kit-check.json",
                "recovery-protection-ready.json",
                "setup-result.json",
                "recovery-save-kit-authorized.json",
            ]
            .into_iter()
            .all(|name| !root.join(name).exists()),
            "RECOVERY_CLIENT_BEFORE_K_ONLY",
        )?;
    }
    save(&acceptance, &accepted)?;
    let mut roles = input["roles"].clone();
    roles["provider"] = ck(
        serde_json::to_value(provider),
        "RECOVERY_CLIENT_EFFECTIVE_PROVIDER",
    )?;
    roles["current_discovery"] = ck(
        serde_json::to_value(discovery),
        "RECOVERY_CLIENT_EFFECTIVE_DISCOVERY",
    )?;
    Ok(roles)
}

impl Run {
    pub(super) fn recovery_history_source_path(&self, n: usize) -> Check<PathBuf> {
        let selection = self.root.join("pre-enrollment-worker-selection.json");
        if self.s06_journey() || self.swaps_journey() {
            need(
                !selection.exists(),
                "ORIGINAL_NO_RETAINED_WORKER_RESELECTION",
            )?;
            return Ok(self.owner(n).join("history-trust"));
        }
        if selection.exists() {
            let value: PreProtectionClientSelection = ck(
                serde_json::from_slice(&read(&selection, 65536)?),
                "RECOVERY_HISTORY_CLIENT_SELECTION",
            )?;
            hash(&value.worker_build_id)?;
            Ok(self
                .owner(n)
                .join(format!("history-trust-s09-{}", value.worker_build_id)))
        } else {
            Ok(self.owner(n).join("history-trust"))
        }
    }
    pub(super) fn recovery_journey(&self) -> bool {
        self.root == Path::new(RECOVERY_ROOT) || self.healthy_original_pair_journey()
    }
    pub(super) fn healthy_original_pair_journey(&self) -> bool {
        self.s12_journey() || self.s06_journey() || self.swaps_journey()
    }
    fn recovery_record(&self, name: &str) -> Check<Value> {
        ck(
            serde_json::from_slice(&read(&self.root.join(name), 262144)?),
            "RECOVERY_RECORD",
        )
    }
    pub(super) fn recovery_history_trust(
        &self,
        path: &Path,
        source: crate::pndr_owner_restore::OriginalHistorySource,
    ) -> Check {
        let trust = self.genesis.initialization_trust();
        let helper = self.role("helper")?;
        let owners = self.recovery_record("owners.json")?;
        let worker_roles = if self.swaps_journey() {
            &cec_core::pndr_swaps_s04_binding::ROLES[..]
        } else {
            &cec_core::pndr_nam_binding::ROLES[..]
        };
        let workers = worker_roles
            .iter().copied()
            .map(|role| {
                let pin = self.role(role)?;
                Ok((
                    role.to_owned(),
                    json!({"path":pin.path,"sha256_hex":pin.sha256_hex,
                "abi":if self.swaps_journey(){cec_core::pndr_swaps_s04_binding::abi(role)}else{cec_core::pndr_nam_binding::abi(role)}}),
                ))
            })
            .collect::<Check<serde_json::Map<_, _>>>()?;
        let owner_bindings = ["alice", "bob", "carol"]
            .into_iter()
            .zip(NAMES)
            .map(|(name, dir)| {
                json!({
            "owner":name,"owner_key_hex":owners[name],"owner_root":if self.swaps_s09_journey(){self.root.join("w").join(dir).join("account")}else{self.root.join("w").join(dir)},
            "endpoint_root":self.root.join(dir)})
            })
            .collect::<Vec<_>>();
        let mut binding = json!({"capacity_id_hex":hex::encode(if self.healthy_original_pair_journey() { cec_core::pndr_publication::Capacity::DposI5LocalV1.identity() } else { cec_core::pndr_publication::S28Local::identity() }),
            "owners":owner_bindings,"workers":workers,"restored_owner_root":self.root.join("restored/bob")});
        // S07 enrolls both exact selected restore destinations in its original
        // public permit. No legacy Bob substitution can qualify P or Q.
        if cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
            .iter()
            .any(|root| self.root == Path::new(root))
        {
            binding
                .as_object_mut()
                .ok_or("W03_S07_BINDING")?
                .remove("restored_owner_root");
            binding["restored_owner_roots"] = json!({
                "alice":self.root.join("restored/p"),"bob":self.root.join("restored/q")});
        }
        if self.swaps_s09_journey() {
            binding
                .as_object_mut()
                .ok_or("S09_BINDING")?
                .remove("restored_owner_root");
            let identities = self.recovery_record("identities.json")?;
            binding["validator_keys_hex"] = identities["validator_keys_hex"].clone();
        }
        ck(
            if self.swaps_s09_journey() {
                cec_core::pndr_swaps_s09_binding::verify(&binding)
            } else if self.swaps_s08_journey() {
                cec_core::pndr_swaps_s08_binding::verify(&binding)
            } else if self.swaps_s07_journey() {
                cec_core::pndr_swaps_s07_binding::verify(&binding)
            } else if self.swaps_s06_journey() {
                cec_core::pndr_swaps_s06_binding::verify(&binding)
            } else if self.s05_journey() {
                cec_core::pndr_swaps_s05_binding::verify(&binding)
            } else if self.s04_journey() {
                cec_core::pndr_swaps_s04_binding::verify(&binding)
            } else if self.s06_journey() {
                cec_core::pndr_dpos_s06_binding::verify(&binding)
            } else if self.s12_journey() {
                cec_core::pndr_nam_s12_binding::verify(&binding)
            } else {
                cec_core::pndr_nam_binding::verify(&binding)
            },
            "RECOVERY_ORIGINAL_BINDING",
        )?;
        save(
            path,
            &json!({"schema":if self.swaps_s09_journey() { crate::pndr_owner_restore::SWAPS_S09_HISTORY_SOURCE_SCHEMA } else if self.swaps_s08_journey() { crate::pndr_owner_restore::SWAPS_S08_HISTORY_SOURCE_SCHEMA } else if self.swaps_s07_journey() { crate::pndr_owner_restore::SWAPS_S07_HISTORY_SOURCE_SCHEMA } else if self.swaps_s06_journey() { crate::pndr_owner_restore::SWAPS_S06_HISTORY_SOURCE_SCHEMA } else if self.s05_journey() { crate::pndr_owner_restore::SWAPS_S05_HISTORY_SOURCE_SCHEMA } else if self.s04_journey() { crate::pndr_owner_restore::SWAPS_S04_HISTORY_SOURCE_SCHEMA } else if self.s06_journey() { crate::pndr_owner_restore::DPOS_S06_HISTORY_SOURCE_SCHEMA } else if self.s12_journey() { "cec-pndr-original-nam-s12-history-source-v1" } else { "cec-pndr-original-nam-history-source-v1" },
            "history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,"profile":if self.swaps_s09_journey() { "swaps-s09-local-v1" } else if self.swaps_s08_journey() { "swaps-s08-local-v1" } else if self.swaps_s07_journey() { "swaps-s07-local-v1" } else if self.swaps_s06_journey() { "swaps-s06-local-v1" } else if self.s05_journey() { "swaps-s05-local-v1" } else if self.s04_journey() { "swaps-s04-local-v1" } else if self.s06_journey() { "dpos-s06-local-v3" } else if self.s12_journey() { "nam-s12-local-v1" } else { "nam-local-v1" },
                "source":source,"genesis_artifact_hex":hex::encode(trust.genesis.artifact),
                "proof_hex":hex::encode(trust.genesis.proof),"policy_hex":hex::encode(trust.genesis.policy),
                "descriptor_hex":hex::encode(trust.descriptor),
                "local_authorization_b64":cec_api::encode(&read(&self.native.join("pndr-local-authorization.json"),262144)?)},
            "history_helper_path":helper.path,"history_helper_sha256_hex":helper.sha256_hex,"binding":binding}),
        )
    }
    fn recovery_trust(&self) -> Check<crate::pndr_recovery_kit::KitTrust> {
        let card = self.recovery_record(
            if self.swaps_s08_journey() && self.root.join("original-owner-offline.json").is_file() {
                "s08-import/native/bob-original-card.json"
            } else {
                "saved-recovery/bob-original-card.json"
            },
        )?;
        Ok(crate::pndr_recovery_kit::KitTrust {
            original: ck(
                ck(
                    hex::decode(card["original"].as_str().ok_or("ORIGINAL_CARD")?),
                    "ORIGINAL_CARD_HEX",
                )?
                .try_into(),
                "ORIGINAL_CARD_LENGTH",
            )?,
            receive_root: hash(card["receive_root"].as_str().ok_or("RECEIVE_CARD")?)?,
            change_root: hash(card["change_root"].as_str().ok_or("CHANGE_CARD")?)?,
            required_until: card["required_until"].as_u64().ok_or("CARD_HORIZON")?,
            transport: TransportMode::Off,
        })
    }
    fn recovery_kit_check(&self) -> Check {
        need(
            !self.root.join("fee-operation-i.json").exists()
                && !self.root.join("fee-operation-t.json").exists()
                && !self.root.join("recovery-operation-i.json").exists()
                && !self.root.join("recovery-operation-m.json").exists()
                && !self.root.join("recovery-kit-check.json").exists(),
            "ORIGINAL_KIT_BEFORE_INCOMING",
        )?;
        need(
            self.root
                .join("saved-recovery/bob-original-writer-header")
                .is_file(),
            "RECOVERY_PRELOSS_STALE_HEADER_REQUIRED",
        )?;
        if !self.s06_journey() && !self.s04_journey() && !self.swaps_s08_journey() {
            self.initial()?;
        }
        let saved = self.root.join("saved-recovery");
        new_dir(&saved)?;
        let original = self.root.join("w/q");
        need(
            self.healthy_original_pair_journey()
                || self
                    .endpoint(1)
                    .join("original-replacement-bootstrap")
                    .is_file(),
            "ORIGINAL_REPLACEMENT_BEFORE_KIT",
        )?;
        let public = self.root.join("public-contacts");
        new_dir(&public)?;
        for name in NAMES {
            let target = public.join(name);
            new_dir(&target)?;
            for file in ["receive-bundle", "change-bundle", "receive-key.cipher"] {
                let bytes = read(&self.root.join("w").join(name).join(file), 65536)?;
                ck(
                    setup::write_new(&target.join(file), &bytes),
                    "RETAIN_PUBLIC_RECEIVING_ROUTE",
                )?;
            }
        }
        // Finish original-device reads before saved-kit presence switches all
        // ordinary Bob routing to the guarded replacement destination.
        for (src, dst) in [
            ("recovery-card.json", "bob-original-card.json"),
            ("original-kit", "bob-original-kit"),
        ] {
            let bytes = read(&original.join(src), 16 * 1024 * 1024)?;
            ck(
                setup::write_new(&saved.join(dst), &bytes),
                "RETAIN_ORIGINAL_RECOVERY_INPUT",
            )?;
        }
        let archive = self.role("archive")?;
        let checked = ck(
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::self_check(
                &crate::pndr_recovery_kit::KitCheckRequest {
                    trust: self.recovery_trust()?,
                    factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
                    kit: saved.join("bob-original-kit"),
                    worker: ArchiveWorkerPin {
                        path: archive.path,
                        sha256: hash(&archive.sha256_hex)?,
                    },
                    workspace: saved.join("independent-original-check"),
                },
            ),
            "RECOVERY_ORIGINAL_KIT_READBACK",
        )?;
        need(
            checked.read_back_authenticated,
            "RECOVERY_ORIGINAL_KIT_AUTHENTICATED",
        )?;
        save(
            &self.root.join("recovery-kit-check.json"),
            &json!({"status":"PASS",
            "kit":pin(&saved.join("bob-original-kit"))?,"card":pin(&saved.join("bob-original-card.json"))?,
            "original_files":checked.original_files,"bob_zero_before_incoming":!self.s06_journey() && !self.s04_journey() && !self.swaps_s08_journey(),
            "replacement_authorized_before_kit":!self.healthy_original_pair_journey(),"healthy_original_pair_selected_before_kit":self.healthy_original_pair_journey(),"original_wallet_use_ends_here":!self.s06_journey() && !self.s04_journey() && !self.swaps_s08_journey()}),
        )
    }
    fn recovery_restore(&self, resume: bool, fence: bool) -> Check {
        let parent = self.root.join("restored");
        new_dir(&parent)?;
        // S04's archive worker admits only Bob's actual destination beneath
        // restored/. Keep checking captures separate from that destination's
        // exact retained-state shape, without widening the worker's scope.
        let check_parent = if self.s04_journey() || self.swaps_s08_journey() {
            let path = self.root.join("recovery-checks");
            new_dir(&path)?;
            path
        } else {
            parent.clone()
        };
        let role = |name| -> Check<_> {
            let p = self.role(name)?;
            Ok(ArchiveWorkerPin {
                path: p.path,
                sha256: hash(&p.sha256_hex)?,
            })
        };
        let check_prefix = if resume && fence {
            "kit-check-resume-to-fence"
        } else if resume {
            "kit-check-resume"
        } else {
            "kit-check"
        };
        let workspace = (0..64)
            .map(|n| check_parent.join(format!("{check_prefix}-{n}")))
            .find(|p| !p.exists())
            .ok_or("RECOVERY_RESTORE_CHECK_BOUND")?;
        let request = crate::pndr_owner_restore::OwnerRestoreRequest {
            kit: crate::pndr_recovery_kit::KitCheckRequest {
                trust: self.recovery_trust()?,
                factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.root.join(
                    if self.swaps_s08_journey()
                        && self.root.join("original-owner-offline.json").is_file()
                    {
                        "s08-import/native/bob-original-kit"
                    } else {
                        "saved-recovery/bob-original-kit"
                    },
                ),
                worker: role("archive")?,
                workspace,
            },
            destination: parent.join("bob"),
            coordinator: if self.healthy_original_pair_journey() {
                self.root.join("q/c.sock")
            } else {
                self.root.join("recovery/q/c.sock")
            },
            archive_verifier: role("verifier")?,
            envelope_worker: role("envelope")?,
            provider_worker: role("provider")?,
            history_helper: role("helper")?,
            engine_genesis: self.engine.clone(),
            clock: self.root.join("clock"),
            archive_codec: if self.healthy_original_pair_journey() {
                crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1
            } else {
                crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1
            },
            timeout_seconds: if self.healthy_original_pair_journey() {
                self.recovery_phase_deadline()?
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1)
            } else {
                7200
            },
        };
        let report = ck(
            if fence && resume {
                crate::pndr_owner_restore::resume_to_fence(request)
            } else if fence {
                crate::pndr_owner_restore::restore_to_fence(request)
            } else if resume {
                crate::pndr_owner_restore::resume(request)
            } else {
                crate::pndr_owner_restore::restore(request)
            },
            "RECOVERY_ORIGINAL_ONLY_RESTORE",
        )?;
        let row = json!({"status":if fence {"FENCE_DURABLE_GUARDED"} else {"ORIGINAL_KIT_RESTORED"},
            "indexed_wallet":report.indexed_wallet,"keyring":report.keyring,"public_pages":report.public_pages,
            "history_cache":report.history_cache,"writer_context":report.writer_context,
            "verified_height":report.verified_height,"writer_generation":report.writer_generation,
            "available_received":report.available_received,"disk_reopened":report.disk_reopened,"history_policy":report.history_policy});
        if fence {
            need(!report.disk_reopened, "RECOVERY_FENCE_GUARDED")?;
            save(&self.root.join("restored/recovery-fence.json"), &row)
        } else {
            need(report.disk_reopened, "RECOVERY_DISK_REOPEN")?;
            save(&self.owner(1).join("owner-paths.json"), &row)
        }
    }
    pub(super) fn recovery_config(&self, target: u64, change: bool) -> Check<Value> {
        self.recovery_config_inner(target, change, false)
    }
    fn recovery_config_inner(&self, target: u64, change: bool, guarded: bool) -> Check<Value> {
        let root = self.root.join("restored/bob");
        if !guarded {
            need(
                read(&root.join("restore-complete"), 64)? == b"CEC-S26-RESTORED-REOPENED\n",
                "RECOVERY_COMPLETE_REQUIRED",
            )?;
        }
        let paths: Value = if guarded && !self.root.join("restored/recovery-fence.json").exists() {
            // Paths are DATA for a refusal probe only; retained keyring guard and
            // successor bytes are checked below. Resume authenticates the FENCE.
            json!({"indexed_wallet":root.join("restored/data"),"keyring":root.join("restored/keyring"),
                "public_pages":root.join("public-pages"),"history_cache":root.join("history-cache")})
        } else {
            ck(
                serde_json::from_slice(&read(
                    &if guarded {
                        self.root.join("restored/recovery-fence.json")
                    } else {
                        root.join("owner-paths.json")
                    },
                    65536,
                )?),
                "RECOVERY_REPORT_PATHS",
            )?
        };
        let material = root.join("original-inputs");
        let endpoint = if self.healthy_original_pair_journey() {
            self.root.join("q")
        } else {
            self.root.join("recovery/q")
        };
        let mut recipients = serde_json::Map::new();
        let recipient_indices = if guarded {
            Vec::new()
        } else if self.s04_journey() || self.swaps_s08_journey() {
            vec![0, 1, 2]
        } else if self.s06_journey() {
            vec![0, 2]
        } else {
            vec![0]
        };
        for n in recipient_indices {
            let key = if (self.s04_journey() || self.swaps_s08_journey()) && n == 1 {
                // Original-kit role-1 bytes, not the lost device's owner path.
                material.join("receive-key-cipher")
            } else {
                self.root
                    .join("public-contacts")
                    .join(NAMES[n])
                    .join("receive-key.cipher")
            };
            let locator = pin(&key)?.sha256_hex;
            // S30's single original-authorized outgoing namespace is carried
            // by the endpoint enrollment; its per-key route stores recv/ only.
            recipients.insert(
                locator.clone(),
                json!({"enrollment":pin(&if self.healthy_original_pair_journey() { endpoint.join("routes").join(&locator).join("enrollment") } else { endpoint.join("enrollment") })?,"key_cipher":pin(&key)?}),
            );
        }
        let trust = self.recovery_trust()?;
        let c = self.genesis.ledger().context();
        let services = json!({"archive_codec":if self.healthy_original_pair_journey() { "dpos_i5_local_v1" } else { "s28_local_v1" },"current_local_plan":null,"endpoint_root":endpoint,
            "enrollment":pin(&if guarded {material.join("enrollment")} else {endpoint.join("enrollment")})?,"receive_enrollment":pin(&material.join("enrollment"))?,
            "writer_context":pin(&root.join("writer-context"))?,"original":pin(&material.join("original"))?,
            "recovery_backend":pin(&material.join("software-backend"))?,"replacement_bootstrap":if self.healthy_original_pair_journey() { None } else { Some(pin(&material.join("replacement-bootstrap"))?) },
            "clock":self.root.join("clock"),"recipients":recipients,"sender_key_cipher":pin(&material.join("change-key-cipher"))?,
            "discovery_original":pin(&material.join(if change {"change-discovery"} else {"receive-discovery"}))?,
            "discovery_key_cipher":pin(&material.join(if change {"change-key-cipher"} else {"receive-key-cipher"}))?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,
            "provider_worker":self.role("provider")?,"current_discovery_worker":if self.swaps_s08_journey() && !change {Some(self.role("current_discovery")?)}else{None},"required_until":trust.required_until});
        let mut config = json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":root,"wallet_directory":paths["indexed_wallet"],
            "restored_indexed_directory":paths["indexed_wallet"],"keyring_directory":paths["keyring"],"socket":self.root.join("owner-1.sock"),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":hex::encode(trust.receive_root),"own_change_root_hex":hex::encode(trust.change_root),
            "engine_genesis":pin(&self.engine)?,"profile_directory":self.native.join("profile"),"history_helper":self.role("helper")?,
            "history_blocks":paths["history_cache"],"public_pages":paths["public_pages"],"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,"services":services,
            "release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][1]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"swap_external":if self.swaps_s08_journey() && !guarded {Some(pin(&PathBuf::from(paths["indexed_wallet"].as_str().ok_or("RECOVERY_WALLET_PATH")?).parent().ok_or("RECOVERY_WALLET_PATH")?.join("swap-external-selection.json"))?)}else{None},"escrow_worker":if self.s04_journey() || self.swaps_s08_journey(){Some(self.role("escrow")?)}else{None},"startup_timeout_seconds":1800,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":target});
        if self.swaps_s08_journey()
            && !guarded
            && change
            && std::env::var_os(PROTECTED_CLAIM_ENV).is_some()
            && std::env::var("CEC_SWAPS_S08_PHASE").as_deref() == Ok("protected-claim-continue")
        {
            use crate::pndr_owner_backend::claim_continuation::{
                S08_HANDOVER_PIN, S08_HANDOVER_TIME_PIN, S08_PROTECTED_PIN, S08_READINESS_PIN,
                S08_RELEASE_PIN,
            };
            let path = root.join(if protected_handover_time_selected(&self.root) {
                S08_HANDOVER_TIME_PIN
            } else if protected_handover_selected(&self.root) {
                S08_HANDOVER_PIN
            } else if protected_release_selected(&self.root) {
                S08_RELEASE_PIN
            } else if protected_readiness_selected(&self.root) {
                S08_READINESS_PIN
            } else {
                S08_PROTECTED_PIN
            });
            if path.exists() {
                config["swap_claim_continuation"] = json!(pin(&path)?);
            }
        }
        Ok(config)
    }
    fn recovery_request(
        &self,
        stage: &str,
    ) -> Check<(
        usize,
        Option<api::SupplyRequest>,
        Vec<api::PaymentLeg>,
        u64,
        usize,
    )> {
        let a = self.input["token_hex"]
            .as_str()
            .ok_or("RECOVERY_A")?
            .to_owned();
        let b = self.input["token_b_hex"]
            .as_str()
            .ok_or("RECOVERY_B")?
            .to_owned();
        let leg = |root_hex, asset_hex, amount| api::PaymentLeg {
            root_hex,
            asset_hex,
            amount,
        };
        match stage {
            "i" => Ok((
                0,
                Some(api::SupplyRequest::Mint {
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                    asset_hex: b.clone(),
                    legs: vec![leg(self.card(1, false)?.0, b, 80)],
                    fee: 0,
                }),
                vec![],
                0,
                1,
            )),
            "m" => {
                let r = self.card(1, false)?.0;
                Ok((
                    0,
                    None,
                    vec![
                        leg(r.clone(), hex::encode(cec_nam::note::NATIVE), 100),
                        leg(r, a, 200),
                    ],
                    7,
                    4,
                ))
            }
            "o" => {
                let r = self.card(0, false)?.0;
                Ok((
                    1,
                    None,
                    vec![
                        leg(r.clone(), hex::encode(cec_nam::note::NATIVE), 40),
                        leg(r.clone(), a, 60),
                        leg(r, b, 30),
                    ],
                    7,
                    6,
                ))
            }
            _ => Err("RECOVERY_THREE_OPERATIONS".into()),
        }
    }
    fn recovery_submit(&self, stage: &str, continuation: bool, cut: bool, target: u64) -> Check {
        need(
            self.root.join("saved-recovery/bob-original-kit").is_file(),
            "RECOVERY_KIT_PRECEDES_OPERATION",
        )?;
        let (sender, supply, legs, fee, _) = self.recovery_request(stage)?;
        need(!cut || stage == "o", "RECOVERY_ONE_ONWARD_CUT")?;
        let path = self.root.join(format!("recovery-operation-{stage}.json"));
        need(
            path.exists() == continuation,
            "RECOVERY_EXPLICIT_EXACT_CONTINUATION",
        )?;
        let handoff = native_ready_handoff()?;
        // A continuation can be query-only if already finalized. The inherited
        // scheduling hook is invoked only if the maintained release path needs it.
        need(handoff.is_some(), "RECOVERY_PROSPECTIVE_PARENT_REQUIRED")?;
        let (deadline, ready) = handoff.ok_or("RECOVERY_PARENT")?;
        if continuation {
            // Existing services authenticate retained reads before the actor can
            // queue this exact original. Early pre-proof cases have no baseline.
            self.recovery_capture(stage, target, "before-continue", Some(deadline))?;
        }
        let cut_seen = Arc::new(AtomicBool::new(false));
        let response: Option<NativeResponseHook> = if cut {
            let flag = cut_seen.clone();
            let marker = self.root.join("recovery-o-cut.json");
            Some(Arc::new(move |reply| {
                let raw = serde_json::to_vec(reply).map_err(|_| cec_api::Code::Unavailable)?;
                save(&marker,&json!({"status":"ACTUAL_QUEUE_REPLY_SUPPRESSED","response_sha256":hex::encode(Sha256::digest(raw)),
                    "possible_native_publication":true,"cut_after_exact_proof_outbox_and_protection":true}))
                    .map_err(|_|cec_api::Code::Unavailable)?;
                flag.store(true, Ordering::SeqCst);
                Err(cec_api::Code::Unavailable)
            }))
        } else {
            None
        };
        let label = self.unused_label(&format!(
            "recovery-{stage}-{}",
            if cut {
                "cut"
            } else if continuation {
                "continue"
            } else {
                "submit"
            }
        ))?;
        self.actor_until_with_recovery(sender,target,true,&label,Some(deadline),Some(ready),None,response,|client,actor| {
            let (command,retained)=if continuation {
                let old=self.recovery_record(&format!("recovery-operation-{stage}.json"))?;
                need(old["supply"]==ck(serde_json::to_value(&supply),"RECOVERY_SUPPLY_ENCODING")?
                    && old["legs"]==ck(serde_json::to_value(&legs),"RECOVERY_LEGS_ENCODING")? && old["fee"]==fee,"RECOVERY_RETAINED_WHOLE_AUTHORIZATION")?;
                let retained=ck(client.load(old["local_request_id"].as_str().ok_or("RECOVERY_LOCAL_REQUEST")?),"RECOVERY_LOAD_EXACT")?;
                need(retained.request_sha256_hex()==old["request_sha256"].as_str().ok_or("RECOVERY_HASH")?,"RECOVERY_EXACT_RETAINED_BYTES")?;
                (old["command"].as_str().ok_or("RECOVERY_COMMAND")?.to_owned(),retained)
            } else {
                let command=ck(client.new_contact_command_id(),"RECOVERY_COMMAND")?;
                let approval=if let Some(request)=supply.clone() {Command::Supply{command_id:command.clone(),request}}
                else {
                    let query=Command::Quote{legs:legs.clone(),fee,memo:"current original-kit recovery journey".into(),request_id:None};
                    let answer=loop {match client.contact_payment(query.clone()) {
                        Ok(v)=>break v,Err(ClientError::UnknownQueryOriginal) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(200)),
                        Err(_)=>return Err("RECOVERY_QUOTE".into()),}};
                    need(answer.valid_for(&query),"RECOVERY_EXACT_QUOTE")?;
                    let Response::Quote{quote}=answer else {return Err("RECOVERY_QUOTE_RESPONSE".into())};
                    need(quote.payments()==legs && quote.fee==fee,"RECOVERY_WHOLE_AUTHORIZATION")?;
                    Command::Confirm{command_id:command.clone(),quote}
                };
                let retained=ck(client.retain(crate::runtime_ipc::TypedRuntimeCommand::ContactPayment{operation:approval}),"RECOVERY_RETAIN")?;
                save(&path,&json!({"stage":stage,"command":command,"local_request_id":retained.local_request_id(),
                    "request_sha256":retained.request_sha256_hex(),"supply":supply,"legs":legs,"fee":fee}))?;
                (command,retained)
            };
            let receipt=ck(client.receipt_file(&retained),"RECOVERY_RECEIPT")?;
            let admission=if continuation && receipt.exists() {client.continue_original_contact_payment(&retained)} else {client.deliver_once(&retained)};
            match admission {
                Ok(reply)=>need(matches!(reply.status,ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Unknown),"RECOVERY_ADMISSION")?,
                Err(ClientError::UnknownQueryOriginal)=>(),Err(_)=>return Err("RECOVERY_DELIVERY".into()),
            }
            loop {
                if cut_seen.load(Ordering::SeqCst) {return Ok(())}
                need(!actor.is_finished() && Instant::now()<deadline,"RECOVERY_OBSERVATION_DEADLINE")?;
                if let Ok(reply)=client.query_original(&retained) {
                    if let Some(Response::Operation{operation})=reply.contact_payment {
                        need(operation.command_id.as_deref()==Some(command.as_str()) && operation.supply==supply
                            && (supply.is_some() || operation.legs==legs && operation.fee==Some(fee)),"RECOVERY_EXACT_OBSERVED_OPERATION")?;
                        if !cut {if let Some(tx)=operation.transaction_id_hex {
                            let address=ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("RECOVERY_API")?.parse(),"RECOVERY_API")?;
                            if let Ok(reply)=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.clone()},65536,Duration::from_secs(3)) {
                                if reply.into_result().is_ok_and(|r|r["status"]=="CHECKPOINTED") {
                                    save(&self.root.join(format!("recovery-submitted-{stage}.json")),&json!({"command":command,"transaction":tx,"scope":"node_hint_authenticated_receipt_follows"}))?;
                                    return Ok(())
                                }
                            }
                        }}
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        if cut {
            need(
                cut_seen.load(Ordering::SeqCst),
                "RECOVERY_ACTUAL_REPLY_CUT_REQUIRED",
            )?;
        }
        self.recovery_capture(
            stage,
            target,
            if cut { "uncertain" } else { "submitted" },
            Some(deadline),
        )?;
        if continuation
            && (self
                .root
                .join(format!("recovery-{stage}-before-continue-retained.json"))
                .exists()
                || stage == "o"
                    && self
                        .root
                        .join("recovery-o-uncertain-retained.json")
                        .exists())
        {
            let report = self.recovery_record(&format!("{label}-actor.json"))?;
            need(
                report["proof_jobs_started"] == 0,
                "RECOVERY_CONTINUATION_NO_SECOND_PROOF",
            )?;
        }
        Ok(())
    }
    fn recovery_preflight_o(&self, target: u64) -> Check {
        need(target == 6, "RECOVERY_PREFLIGHT_O_RETAINED_HISTORY")?;
        let original = self.recovery_record("recovery-operation-o.json")?;
        let (_, supply, legs, fee, _) = self.recovery_request("o")?;
        need(
            original["supply"] == ck(serde_json::to_value(supply), "RECOVERY_PREFLIGHT_O_SUPPLY")?
                && original["legs"] == ck(serde_json::to_value(legs), "RECOVERY_PREFLIGHT_O_LEGS")?
                && original["fee"] == fee,
            "RECOVERY_PREFLIGHT_O_ORIGINAL_AUTHORIZATION",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(
                    original["command"]
                        .as_str()
                        .ok_or("RECOVERY_PREFLIGHT_O_COMMAND")?,
                ),
                "RECOVERY_PREFLIGHT_O_COMMAND_HEX",
            )?
            .try_into(),
            "RECOVERY_PREFLIGHT_O_COMMAND_LENGTH",
        )?;
        let deadline = self.recovery_phase_deadline()?;
        let _request_deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let config = self.config(1, target, true)?;
        let services = self.services(&config)?;
        let mut owner = self.published_until(1, &config, Some(deadline))?;
        need(
            owner.view.height() == target,
            "RECOVERY_PREFLIGHT_O_CURRENT_HEIGHT",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "RECOVERY_PREFLIGHT_O_WORKFLOW",
        )?
        .ok_or("RECOVERY_PREFLIGHT_O_RETAINED_WORKFLOW_REQUIRED")?;
        let native = operation.native_command;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "RECOVERY_PREFLIGHT_O_REQUEST",
        )?
        .ok_or("RECOVERY_PREFLIGHT_O_RETAINED_REQUEST_REQUIRED")?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "RECOVERY_PREFLIGHT_O_INTENT",
        )?;
        let workflow_matches = operation.command == command;
        let request_native_matches = request.command == native && intent.id == native;
        // Ordinary sends retain a separate internal send ID. The outer API
        // approval is joined through WorkflowOperation.native_command.
        let internal_send_id_nonzero = request.local_command != [0; 16];
        let request_intent_matches = ck(
            request.matches_intent(&intent),
            "RECOVERY_PREFLIGHT_O_INTENT_BINDING",
        )?;
        let prepared = matches!(
            ck(
                owner.wallet.store.intent_state(&native),
                "RECOVERY_PREFLIGHT_O_INTENT_STATE"
            )?,
            Some(crate::wallet_store::IntentState::Prepared)
        );
        let dispatched = ck(
            owner.wallet.pndr_owner_proof_dispatched(native),
            "RECOVERY_PREFLIGHT_O_DISPATCH",
        )?;
        let outbox_exists = ck(
            owner.wallet.store.pndr_outbox(&native),
            "RECOVERY_PREFLIGHT_O_OUTBOX",
        )?
        .is_some();
        let prerequisites = json!({"workflow_outer_command_matches":workflow_matches,"request_native_command_matches":request_native_matches,
            "internal_send_id_nonzero":internal_send_id_nonzero,"internal_send_id_equals_outer_approval":request.local_command==command,
            "request_matches_intent":request_intent_matches,"original_intent_prepared":prepared,"proof_dispatched":dispatched,"signed_outbox_exists":outbox_exists});
        let marker = (0..64)
            .map(|n| self.root.join(format!("recovery-preflight-o-{n}.json")))
            .find(|path| !path.exists())
            .ok_or("RECOVERY_PREFLIGHT_O_CAPTURE_BOUND")?;
        let before = self.financial_observation(&mut owner, native)?;
        let rejection = if !workflow_matches {
            Some("RECOVERY_PREFLIGHT_O_WORKFLOW_ID")
        } else if !request_native_matches {
            Some("RECOVERY_PREFLIGHT_O_NATIVE_ID")
        } else if !internal_send_id_nonzero {
            Some("RECOVERY_PREFLIGHT_O_INTERNAL_SEND_ID")
        } else if !request_intent_matches {
            Some("RECOVERY_PREFLIGHT_O_REQUEST_INTENT")
        } else if !prepared {
            Some("RECOVERY_PREFLIGHT_O_PREPARED_INTENT_REQUIRED")
        } else if dispatched {
            Some("RECOVERY_PREFLIGHT_O_ALREADY_DISPATCHED")
        } else if outbox_exists {
            Some("RECOVERY_PREFLIGHT_O_SIGNED_OUTBOX_PRESENT")
        } else {
            None
        };
        if let Some(class) = rejection {
            save(
                &marker,
                &json!({"status":"FAIL","preflight_called":false,"error_class":class,"prerequisites":prerequisites,"before":before,
                "retained_operation_sha256":pin(&self.root.join("recovery-operation-o.json"))?.sha256_hex,"history_target":target,
                "actor_started":false,"begin_confirmed_called":false,"authorization_created":false,"financial_proof_or_signature_dispatched":false,"release_called":false}),
            )?;
            return Err(class.into());
        }
        let result = services.preflight_full_workflow(
            &mut owner.wallet,
            native,
            services.send_publication_bound(),
        );
        let after = self.financial_observation(&mut owner, native);
        let unchanged = after.as_ref().is_ok_and(|value| value == &before);
        let (status, class, projection) = match &result {
            Ok(value) => (
                "PASS",
                "none".to_owned(),
                json!({"native_publications_observed":value.native_publications_observed,
                "native_publications_planned":value.native_publications_planned,"recipient_members":value.recipient_members,
                "recipient_bytes":value.recipient_bytes,"completion_reserve":value.completion_reserve,
                "service_credit_authorization_verified":value.service_credit_authorization_verified,
                "admitted_head":value.admitted_head.map(hex::encode),"admission_commitment":value.admission_commitment.map(hex::encode)}),
            ),
            Err(error) => ("FAIL", format!("{error:?}"), Value::Null),
        };
        save(
            &marker,
            &json!({"status":if status=="PASS" && unchanged {"PASS"} else {"FAIL"},"preflight_status":status,
            "error_class":if status=="PASS" && !unchanged {"FinancialStateChanged".to_owned()} else {class},"retained_operation_sha256":pin(&self.root.join("recovery-operation-o.json"))?.sha256_hex,
            "history_target":target,"preflight_called":true,"prerequisites":prerequisites,"financial_state_unchanged":unchanged,"before":before,"after":after.as_ref().ok(),"preflight":projection,
            "actor_started":false,"begin_confirmed_called":false,"authorization_created":false,"financial_proof_or_signature_dispatched":false,"release_called":false}),
        )?;
        if let Err(error) = result {
            return Err(format!("RECOVERY_PREFLIGHT_O_{error:?}"));
        }
        need(unchanged, "RECOVERY_PREFLIGHT_O_FINANCIAL_STATE_CHANGED")
    }
    fn recovery_capture(
        &self,
        stage: &str,
        target: u64,
        suffix: &str,
        parent: Option<Instant>,
    ) -> Check {
        let (sender, _, _, _, output_count) = self.recovery_request(stage)?;
        let before_continue = suffix == "before-continue";
        let original = self.recovery_record(&format!("recovery-operation-{stage}.json"))?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(original["command"].as_str().ok_or("RECOVERY_COMMAND")?),
                "RECOVERY_COMMAND_HEX",
            )?
            .try_into(),
            "RECOVERY_COMMAND_LENGTH",
        )?;
        let mut owner =
            self.published_until(sender, &self.config(sender, target, true)?, parent)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "RECOVERY_WORKFLOW",
        )?;
        if before_continue && operation.is_none() {
            return Ok(());
        }
        let operation = operation.ok_or("RECOVERY_WORKFLOW_MISSING")?;
        let native = operation.native_command;
        let row = ck(owner.wallet.store.pndr_outbox(&native), "RECOVERY_OUTBOX")?;
        if before_continue && row.is_none() {
            return Ok(());
        }
        let row = row.ok_or("RECOVERY_OUTBOX_MISSING")?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "RECOVERY_SEND_REQUEST",
        )?
        .ok_or("RECOVERY_SEND_REQUEST_MISSING")?;
        let intent = ck(owner.wallet.store.intent_data(&native), "RECOVERY_INTENT")?;
        let frames = ck(owner.wallet.store.pndr_frames(&native), "RECOVERY_FRAMES")?;
        if before_continue && frames.is_none() {
            return Ok(());
        }
        let frames = frames.unwrap_or_default();
        if before_continue && frames.len() != output_count {
            return Ok(());
        }
        need(
            row.outputs.len() == output_count && frames.len() == output_count,
            "RECOVERY_ALL_REAL_OUTPUT_FRAMES_RETAINED",
        )?;
        need(
            ck(
                owner.wallet.pndr_owner_proof_dispatched(native),
                "RECOVERY_DISPATCH",
            )?,
            "RECOVERY_DISPATCH_RETAINED",
        )?;
        let initial_protection = ck(
            owner.wallet.store.pndr_workflow_initial_protection(&native),
            "RECOVERY_INITIAL_PROTECTION",
        )?;
        need(
            before_continue || initial_protection,
            "RECOVERY_FULL_INITIAL_PROTECTION",
        )?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&row.bytes),
            "RECOVERY_CANDIDATE",
        )?;
        need(!candidate.proof.is_empty(), "RECOVERY_REAL_PROOF")?;
        let outputs=row.outputs.iter().map(|o| {
            let p=ck(cec_nam::private::Payload::decode(&o.payload),"RECOVERY_PAYLOAD")?;
            Ok(json!({"index":p.output_index,"commitment":hex::encode(ck(p.opening.commitment(),"RECOVERY_COMMITMENT")?.bytes()),
                "asset":hex::encode(p.opening.asset),"amount":p.opening.amount.to_string(),"role":o.role,"leg":o.leg}))
        }).collect::<Check<Vec<_>>>()?;
        let financial = self.financial_observation(&mut owner, native)?;
        let data = json!({"stage":stage,"command":hex::encode(command),"native_command":hex::encode(native),"transaction":hex::encode(row.tx),
            "candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),"proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),
            "proof_or_signing_dispatch_retained":true,"full_initial_protection":initial_protection,
            "send_request_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&request),"RECOVERY_REQUEST_CAPTURE")?)),
            "intent_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&intent),"RECOVERY_INTENT_CAPTURE")?)),
            "signed_outbox_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&row),"RECOVERY_OUTBOX_CAPTURE")?)),
            "local_financial_state_sha256":hex::encode(ck(owner.wallet.store.pndr_send_local_state(&native),"RECOVERY_RESERVED_LOCAL_STATE")?),
            "inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"fee":request.fee.to_string(),"outputs":outputs,
            "frames_sha256":frames.iter().map(|f|hex::encode(Sha256::digest(&f.note))).collect::<Vec<_>>(),"financial":financial});
        let baseline_name = format!("recovery-{stage}-before-continue-retained.json");
        if self.root.join(&baseline_name).exists() {
            let baseline = self.recovery_record(&baseline_name)?;
            for key in [
                "command",
                "native_command",
                "transaction",
                "candidate_sha256",
                "proof_sha256",
                "inputs",
                "outputs",
                "frames_sha256",
                "fee",
                "send_request_sha256",
                "intent_sha256",
                "signed_outbox_sha256",
            ] {
                need(
                    data[key] == baseline[key],
                    "RECOVERY_IDENTICAL_CONTINUED_FINANCIAL_BYTES",
                )?;
            }
            // Reuse the first retained observation; head/counters may advance
            // through genuine protection/finality while these bytes stay exact.
            if before_continue {
                return Ok(());
            }
        }
        if stage == "o" && !before_continue && suffix != "uncertain" {
            let old = self.recovery_record("recovery-o-uncertain-retained.json")?;
            for key in [
                "command",
                "native_command",
                "transaction",
                "candidate_sha256",
                "proof_sha256",
                "inputs",
                "outputs",
                "frames_sha256",
                "fee",
            ] {
                need(
                    data[key] == old[key],
                    "RECOVERY_IDENTICAL_ONWARD_CANDIDATE_PROOF_FRAMES_INPUTS",
                )?;
            }
        }
        if suffix == "uncertain" {
            need(
                financial["owned_locked_note_count"] == 3,
                "RECOVERY_UNCERTAIN_INPUT_LOCKS_RETAINED",
            )?;
        }
        save(
            &self
                .root
                .join(format!("recovery-{stage}-{suffix}-retained.json")),
            &data,
        )?;
        if stage == "o" && !before_continue {
            use crate::wallet_store::pndr_recovery::{
                Original, audit_pending_nam_archive, audit_settled_pending_nam_archive,
            };
            let config = self.config(sender, target, true)?;
            let original = Original(ck(
                read(
                    Path::new(
                        config["services"]["original"]["path"]
                            .as_str()
                            .ok_or("RECOVERY_ORIGINAL_PATH")?,
                    ),
                    160,
                )?
                .try_into(),
                "RECOVERY_ORIGINAL_LENGTH",
            )?);
            let audit_root = self.root.join("pending-o-archive");
            if suffix == "uncertain" {
                need(!audit_root.exists(), "RECOVERY_FRESH_PENDING_ARCHIVE")?;
                new_dir(&audit_root)?;
                let deadline = parent.ok_or("RECOVERY_PENDING_ARCHIVE_ORIGINAL_PARENT")?;
                need(
                    Instant::now() < deadline,
                    "RECOVERY_PENDING_ARCHIVE_DEADLINE",
                )?;
                let audit = ck(
                    audit_pending_nam_archive(
                        &mut owner.wallet.store,
                        &original,
                        &native,
                        &command,
                        &audit_root,
                        &self.genesis,
                        &self.role("helper")?.path,
                        &self.engine,
                        Arc::new(AtomicBool::new(false)),
                        deadline,
                    ),
                    "RECOVERY_PENDING_ARCHIVE_GUARDED_IMPORT",
                )?;
                save(&self.root.join("pending-o-archive-result.json"), &audit)?;
            } else if suffix == "inspect" {
                let audit = ck(
                    audit_settled_pending_nam_archive(
                        &original,
                        &native,
                        &audit_root,
                        &mut owner.view,
                    ),
                    "RECOVERY_PENDING_ARCHIVE_SETTLED_RECONCILIATION",
                )?;
                save(
                    &self.root.join("pending-o-archive-settled-result.json"),
                    &audit,
                )?;
            }
        }
        Ok(())
    }
    fn recovery_phase_deadline(&self) -> Check<Instant> {
        let end = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
            .map_err(|_| "RECOVERY_ORIGINAL_PHASE_PARENT")?
            .parse::<u128>()
            .map_err(|_| "RECOVERY_PHASE_PARENT_ENCODING")?;
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } == 0
                && now.tv_sec >= 0
                && now.tv_nsec >= 0,
            "RECOVERY_PHASE_MONOTONIC_CLOCK",
        )?;
        let current = (now.tv_sec as u128) * 1_000_000_000 + now.tv_nsec as u128;
        let left = end
            .checked_sub(current)
            .filter(|left| *left > 0 && *left <= 7_200_000_000_000)
            .ok_or("RECOVERY_PHASE_PARENT_EXPIRED_OR_UNBOUNDED")?;
        Ok(Instant::now()
            + Duration::from_nanos(u64::try_from(left).map_err(|_| "RECOVERY_PHASE_PARENT_RANGE")?))
    }
    fn recovery_frozen_preflight(&self) -> Check<Value> {
        need(
            self.healthy_original_pair_journey(),
            "CURRENT_FROZEN_PREFLIGHT_SCOPE",
        )?;
        let deadline = self.recovery_phase_deadline()?;
        let checks = self.root.join("frozen-preflight");
        new_dir(&checks)?;
        let root = (0..64)
            .map(|n| checks.join(format!("frozen-archive-preflight-{n}")))
            .find(|p| !p.exists())
            .ok_or("RECOVERY_PREFLIGHT_CAPTURE_BOUND")?;
        new_dir(&root)?;
        let helper = self.role("helper")?;
        // The current export profile belongs to the actual enrolled owner.
        // A fresh random local wallet has no publication capacity and must
        // retain the normal unselected-export refusal. Bob's separate
        // original-kit restore exercises the initially empty owner route.
        let mut alice = self.published(0, &self.config(0, 1, false)?)?;
        let audit = ck(
            crate::wallet_store::pndr_recovery::frozen_nonempty_nam_archive_preflight(
                &mut alice.wallet.store,
                &self.role("verifier")?.path,
                &root,
                &self.genesis,
                &helper.path,
                &self.engine,
                Arc::new(AtomicBool::new(false)),
                deadline,
            ),
            "S12_FROZEN_NONEMPTY_NAM_ARCHIVE",
        )?;
        save(&root.join("result.json"), &audit)?;
        Ok(json!({"root":root,"source":"actual-published-enrolled-alice","result":audit}))
    }
    fn recovery_materialize_original_inputs(&self) -> Check {
        let root = self.root.join("recovery");
        new_dir(&root)?;
        let destination = root.join("original-inputs");
        let ordinal = (0..64)
            .find(|n| {
                !root.join(format!("kit-check-inputs-{n}")).exists()
                    && !root.join(format!("original-inputs-readback-{n}")).exists()
            })
            .ok_or("RECOVERY_INPUT_READBACK_BOUND")?;
        let materialized = if destination.exists() {
            root.join(format!("original-inputs-readback-{ordinal}"))
        } else {
            destination.clone()
        };
        let archive = self.role("archive")?;
        ck(
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::materialize(
                &crate::pndr_recovery_kit::KitImportRequest {
                    check: crate::pndr_recovery_kit::KitCheckRequest {
                        trust: self.recovery_trust()?,
                        factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
                        kit: self.root.join(
                            if self.swaps_s08_journey()
                                && self.root.join("original-owner-offline.json").is_file()
                            {
                                "s08-import/native/bob-original-kit"
                            } else {
                                "saved-recovery/bob-original-kit"
                            },
                        ),
                        worker: ArchiveWorkerPin {
                            path: archive.path,
                            sha256: hash(&archive.sha256_hex)?,
                        },
                        workspace: root.join(format!("kit-check-inputs-{ordinal}")),
                    },
                    destination: materialized.clone(),
                },
            ),
            "RECOVERY_MATERIALIZE_ORIGINAL_INPUTS",
        )?;
        if materialized != destination {
            ck(
                setup::private_directory(&destination),
                "RECOVERY_RETAINED_INPUT_DIRECTORY",
            )?;
            let files = ck(
                std::fs::read_dir(&materialized),
                "RECOVERY_AUTHENTICATED_INPUTS",
            )?
            .map(|entry| {
                let entry = ck(entry, "RECOVERY_INPUT_ENTRY")?;
                need(
                    ck(entry.file_type(), "RECOVERY_INPUT_TYPE")?.is_file(),
                    "RECOVERY_INPUT_FLAT_FILE",
                )?;
                Ok(entry.file_name())
            })
            .collect::<Check<std::collections::BTreeSet<_>>>()?;
            for entry in ck(std::fs::read_dir(&destination), "RECOVERY_RETAINED_INPUTS")? {
                let entry = ck(entry, "RECOVERY_RETAINED_ENTRY")?;
                need(
                    files.contains(&entry.file_name())
                        && ck(entry.file_type(), "RECOVERY_RETAINED_TYPE")?.is_file(),
                    "RECOVERY_NO_ADDED_ORIGINAL_ROLE",
                )?;
                need(
                    read(&entry.path(), 16 * 1024 * 1024)?
                        == read(&materialized.join(entry.file_name()), 16 * 1024 * 1024)?,
                    "RECOVERY_EXACT_RETAINED_ORIGINAL_BYTES",
                )?;
            }
            // Complete only missing authenticated original files. No monetary
            // archive, current head or writer state is supplied here.
            for file in files
                .iter()
                .filter(|file| file.as_os_str() != std::ffi::OsStr::new("kit-materialized"))
            {
                let target = destination.join(file);
                if !target.exists() {
                    ck(
                        setup::write_new(
                            &target,
                            &read(&materialized.join(file), 16 * 1024 * 1024)?,
                        ),
                        "RECOVERY_COMPLETE_ORIGINAL_ROLE",
                    )?;
                }
            }
            let marker = destination.join("kit-materialized");
            if !marker.exists() {
                ck(
                    setup::write_new(&marker, &read(&materialized.join("kit-materialized"), 64)?),
                    "RECOVERY_ORIGINAL_INPUTS_COMPLETE",
                )?;
            }
        }
        save(
            &root.join("inputs-ready.json"),
            &json!({"status":"PASS","original_inputs":destination,"current_wallet_imported":false}),
        )
    }
    fn recovery_accounting(&self, target: u64) -> Check {
        let alice = self.recovery_record(&format!("recovery-alice-{target}-snapshot.json"))?;
        let bob = self.recovery_record(&format!("recovery-bob-{target}-snapshot.json"))?;
        for key in [
            "height",
            "state_hash",
            "tree_root",
            "tree_size",
            "payment_count",
            "fee_holding",
            "supplies",
        ] {
            need(
                alice[key] == bob[key],
                "RECOVERY_COMMON_AUTHENTICATED_FINAL_STATE",
            )?;
        }
        let a = self.input["token_hex"].as_str().ok_or("RECOVERY_A")?;
        let b = self.input["token_b_hex"].as_str().ok_or("RECOVERY_B")?;
        for (row, values) in [(&alice, [933u64, 560, 930]), (&bob, [53, 140, 50])] {
            for (asset, amount) in [
                (hex::encode(cec_nam::note::NATIVE), values[0]),
                (a.to_owned(), values[1]),
                (b.to_owned(), values[2]),
            ] {
                need(
                    row["balances"][asset] == amount.to_string(),
                    "RECOVERY_EXACT_FINAL_BALANCES",
                )?;
            }
            need(
                row["notes"]
                    .as_array()
                    .ok_or("RECOVERY_NOTES")?
                    .iter()
                    .all(|n| n["locked"] == false),
                "RECOVERY_NO_STALE_LOCKS",
            )?;
        }
        need(alice["fee_holding"] == "14", "RECOVERY_EXACT_TWO_FEES")?;
        let initial = self.recovery_record("initial-0-snapshot.json")?;
        need(
            alice["tree_size"].as_u64()
                == initial["tree_size"]
                    .as_u64()
                    .and_then(|n| n.checked_add(11))
                && alice["payment_count"].as_u64()
                    == initial["payment_count"]
                        .as_u64()
                        .and_then(|n| n.checked_add(3)),
            "RECOVERY_EXACT_THREE_OPERATIONS_ELEVEN_OUTPUTS",
        )?;
        let tokens = alice["supplies"]["tokens"]
            .as_array()
            .ok_or("RECOVERY_REGISTRY")?;
        let before = initial["supplies"]["tokens"]
            .as_array()
            .ok_or("RECOVERY_INITIAL_REGISTRY")?;
        let token = |rows: &[Value], asset: &str| {
            rows.iter()
                .find(|r| r["asset"] == asset)
                .cloned()
                .ok_or("RECOVERY_TOKEN")
        };
        need(
            token(tokens, a)? == token(before, a)?,
            "RECOVERY_A_REGISTRY_UNCHANGED",
        )?;
        let old = token(before, b)?;
        let now = token(tokens, b)?;
        for key in [
            "asset",
            "precision",
            "issuer",
            "policy",
            "lifetime_cap",
            "burned",
        ] {
            need(
                old[key] == now[key],
                "RECOVERY_B_POLICY_AUTHORITY_UNCHANGED",
            )?;
        }
        for (key, delta) in [
            ("lifetime_issued", 80u128),
            ("outstanding", 80),
            ("authority_nonce", 1),
        ] {
            let value = |v: &Value| {
                v[key]
                    .as_str()
                    .ok_or("RECOVERY_REGISTRY_DECIMAL")?
                    .parse::<u128>()
                    .map_err(|_| "RECOVERY_REGISTRY_DECIMAL")
            };
            need(
                value(&now)?
                    == value(&old)?
                        .checked_add(delta)
                        .ok_or("RECOVERY_COUNTER_OVERFLOW")?,
                "RECOVERY_EXACT_B_MINT_COUNTERS",
            )?;
        }
        need(
            alice["supplies"]["native"] == initial["supplies"]["native"],
            "RECOVERY_NATIVE_ISSUANCE_UNCHANGED",
        )?;
        let mut associations = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for stage in ["i", "m", "o"] {
            let retained =
                self.recovery_record(&format!("recovery-{stage}-inspect-retained.json"))?;
            need(
                ids.insert(
                    retained["transaction"]
                        .as_str()
                        .ok_or("RECOVERY_TX")?
                        .to_owned(),
                ),
                "RECOVERY_DISTINCT_TRANSACTIONS",
            )?;
            let outputs = retained["outputs"].as_array().ok_or("RECOVERY_OUTPUTS")?;
            for output in outputs {
                let mut matches = Vec::new();
                for (owner, row) in [("alice", &alice), ("bob", &bob)] {
                    for note in row["notes"].as_array().ok_or("RECOVERY_NOTES")? {
                        if note["origin"] == retained["transaction"]
                            && note["index"] == output["index"]
                        {
                            matches.push((owner, note));
                        }
                    }
                }
                need(matches.len() == 1, "RECOVERY_EVERY_OUTPUT_ONE_OWNER")?;
                let (owner, note) = matches[0];
                for key in ["commitment", "asset", "amount"] {
                    need(
                        note[key] == output[key],
                        "RECOVERY_OUTPUT_OPENING_NATIVE_ASSOCIATION",
                    )?;
                }
                associations.push(json!({"stage":stage,"transaction":retained["transaction"],"index":output["index"],"owner":owner,
                    "position":note["position"],"asset":note["asset"],"amount":note["amount"],"spent":note["spent"],"eligible":note["eligible"]}));
            }
            for nf in retained["inputs"].as_array().ok_or("RECOVERY_INPUTS")? {
                let notes = [&alice, &bob]
                    .into_iter()
                    .flat_map(|row| row["notes"].as_array().into_iter().flatten())
                    .filter(|n| n["nullifier"] == *nf)
                    .collect::<Vec<_>>();
                need(
                    notes.len() == 1 && notes[0]["spent"] == true && notes[0]["locked"] == false,
                    "RECOVERY_SPENT_INPUT_LOCK_RETIRED",
                )?;
            }
        }
        let onward = self.recovery_record("recovery-o-inspect-retained.json")?;
        let used = onward["inputs"]
            .as_array()
            .ok_or("RECOVERY_ONWARD_INPUTS")?;
        need(used.len() == 3, "RECOVERY_THREE_ACTUAL_RECOVERED_INPUTS")?;
        for nf in used {
            let note = bob["notes"]
                .as_array()
                .ok_or("RECOVERY_BOB_NOTES")?
                .iter()
                .find(|n| n["nullifier"] == *nf)
                .ok_or("RECOVERY_RECOVERED_INPUT")?;
            let i = self.recovery_record("recovery-i-inspect-retained.json")?;
            let m = self.recovery_record("recovery-m-inspect-retained.json")?;
            need(
                note["origin"] == i["transaction"] || note["origin"] == m["transaction"],
                "RECOVERY_ONWARD_USES_ONLY_LATER_RECEIPTS",
            )?;
        }
        save(
            &self.root.join("result.json"),
            &json!({"status":"PASS","scope":"S09 native original-only mixed-note recovery and exact uncertain onward continuation",
            "height":target,"state_hash":alice["state_hash"],"tree_root":alice["tree_root"],"tree_size":alice["tree_size"],
            "supplies":alice["supplies"],"fee_holding":alice["fee_holding"],"monetary_operations":3,"real_outputs":associations.len(),
            "output_associations":associations,"balances":{"alice":alice["balances"],"bob":bob["balances"]},
            "recovered_inputs":3,"activation":false}),
        )
    }
    pub(super) fn recovery_phase(&self, phase: &str, target: u64) -> Check {
        need(self.recovery_journey(), "RECOVERY_CANONICAL_PHASE")?;
        if self.s04_journey() {
            need(
                matches!(
                    phase,
                    "recovery-preflight"
                        | "recovery-authority-preflight"
                        | "recovery-save-kit"
                        | "recovery-save-stale-header"
                        | "recovery-stale-writer-check"
                        | "recovery-kit-check"
                        | "recovery-inputs"
                        | "recovery-restore"
                        | "recovery-restore-to-fence"
                        | "recovery-resume"
                        | "recovery-resume-to-fence"
                        | "recovery-guard-refusal"
                ),
                "S04_RECOVERY_LIFECYCLE_ONLY",
            )?;
        }
        match phase {
            "recovery-preflight" => {
                let capacity = if self.s04_journey() {
                    json!({"native_capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity()),
                        "native_height_capacity":cec_core::pndr_s28_capacity::SwapsS04Local::MAX_NATIVE_HEIGHT,
                        "delivery_capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                        "healthy_original_pair":true})
                } else if self.s06_journey() {
                    json!({"native_capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),
                        "native_height_capacity":cec_core::pndr_s28_capacity::DposS06Local::MAX_NATIVE_HEIGHT,
                        "delivery_capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                        "healthy_original_pair":true})
                } else if self.s12_journey() {
                    self.fee_capacity_record()?
                } else {
                    fixture_preflight(&self.root)?
                };
                for role in [
                    "helper",
                    "archive",
                    "provider",
                    "verifier",
                    "envelope",
                    "seal",
                    "contact",
                    "current_discovery",
                    "history",
                ] {
                    ck(self.role(role)?.worker(), "RECOVERY_FROZEN_WORKER_IDENTITY")?;
                }
                if self.s04_journey() {
                    ck(self.role("escrow")?.worker(), "S04_ORIGINAL_ESCROW_WORKER")?;
                }
                let frozen = self.recovery_frozen_preflight()?;
                save(
                    &self.root.join("recovery-preflight.json"),
                    &json!({"status":"PASS","roles":self.roles,
                    "capacity":capacity,"engine_genesis":pin(&self.engine)?,"source_context_authenticated":true,"financial_proofs_or_calls":0,
                    "actual_frozen_archive_verifier":frozen}),
                )
            }
            "recovery-authority-preflight" => {
                for n in 0..3 {
                    let endpoint = self.endpoint(n).join("c.sock");
                    ck(
                        crate::wallet_store::pndr_recovery::verify_s28_endpoint_authority(
                            &endpoint,
                        ),
                        "RECOVERY_RETAINED_ARCHIVE_ENDPOINT_AUTHORITY",
                    )?;
                    ck(
                        cec_core::pndr_s28_grant::verify_local_endpoint_files(
                            &endpoint,
                            if self.healthy_original_pair_journey() {
                                cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()
                            } else {
                                cec_core::pndr_publication::Capacity::S28LocalV1.identity()
                            },
                        ),
                        "RECOVERY_RETAINED_DELIVERY_ENDPOINT_AUTHORITY",
                    )?;
                }
                save(
                    &self.root.join("recovery-authority-preflight.json"),
                    &json!({"status":"PASS","original_signed_endpoint_roles":3,
                    "archive_endpoint_and_delivery_endpoint_verified":true,"network_calls_or_wallet_opens":0,"provider_client":self.role("provider")?}),
                )
            }
            "recovery-provision" => {
                let mut owner = self.published(0, &self.config(0, target, false)?)?;
                let seed = supply_authority_seed(&self.root, "issuer_k0")?;
                let expected_key = ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes();
                let keys = self.supply_keys()?;
                need(
                    hex::encode(expected_key) == keys["issuer_k0"],
                    "RECOVERY_SELECTED_ISSUER",
                )?;
                // Authenticate the issuer before a private publication advances
                // the wallet head and invalidates this view's existing lease.
                let registry = ck(owner.view.nam_registry(), "RECOVERY_CURRENT_ISSUER")?;
                need(
                    registry
                        .tokens()
                        .get(&hash(
                            self.input["token_b_hex"].as_str().ok_or("RECOVERY_B")?,
                        )?)
                        .is_some_and(|t| t.issuer == expected_key),
                    "RECOVERY_GENESIS_B_ISSUER_MATCH",
                )?;
                let key = ck(
                    owner
                        .wallet
                        .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, *seed),
                    "RECOVERY_PROVISION_ISSUER",
                )?;
                need(key == expected_key, "RECOVERY_PROVISION_EXACT_SAME_ISSUER")?;
                save(
                    &self.root.join("recovery-provisioned.json"),
                    &json!({"status":"PASS","issuer":hex::encode(key),"ordinary_holder_authorities":0}),
                )
            }
            "recovery-save-kit" => {
                need(
                    self.healthy_original_pair_journey()
                        || self
                            .endpoint(1)
                            .join("original-replacement-bootstrap")
                            .is_file(),
                    "RECOVERY_ORIGINAL_REPLACEMENT_REQUIRED",
                )?;
                save(
                    &self.root.join("recovery-save-kit-authorized.json"),
                    &json!({"original_replacement_precedes_export":!self.healthy_original_pair_journey(),"healthy_original_pair_selected":self.healthy_original_pair_journey()}),
                )?;
                self.protect()
            }
            "recovery-save-stale-header" => {
                need(
                    !self.root.join("saved-recovery/bob-original-kit").exists(),
                    "RECOVERY_STALE_HEADER_PRELOSS_ONLY",
                )?;
                new_dir(&self.root.join("saved-recovery"))?;
                let digest = ck(
                    crate::pndr_owner_restore::nam_save_stale_writer_request(
                        &self.root.join("saved-recovery/bob-original-writer-header"),
                        &self.recovery_history_source_path(1)?,
                    ),
                    "RECOVERY_SAVE_ORIGINAL_STALE_HEADER",
                )?;
                save(
                    &self
                        .root
                        .join("saved-recovery/bob-original-writer-header.saved.json"),
                    &json!({"sha256":hex::encode(digest),"saved_before_loss":true}),
                )
            }
            "recovery-stale-writer-check" => {
                let digest = ck(
                    crate::pndr_owner_restore::nam_check_stale_writer_request(
                        &self.root.join("saved-recovery/bob-original-writer-header"),
                    ),
                    "RECOVERY_ORIGINAL_STALE_WRITER_DENIED",
                )?;
                let saved =
                    self.recovery_record("saved-recovery/bob-original-writer-header.saved.json")?;
                need(
                    saved["sha256"] == hex::encode(digest),
                    "RECOVERY_EXACT_PRELOSS_STALE_HEADER",
                )?;
                save(
                    &self
                        .root
                        .join("restored/recovery-stale-writer-refusal.json"),
                    &json!({"status":"PASS","saved_original_header_sha256":hex::encode(digest),
                    "selected_original_survivor_denied_stale_header":true,"request_body_dispatched":false,"new_signature_or_old_wallet_start":false}),
                )
            }
            "recovery-kit-check" => self.recovery_kit_check(),
            "recovery-inputs" => self.recovery_materialize_original_inputs(),
            "recovery-restore" => self.recovery_restore(false, false),
            "recovery-restore-to-fence" => self.recovery_restore(false, true),
            "recovery-resume" => self.recovery_restore(true, false),
            "recovery-resume-to-fence" => self.recovery_restore(true, true),
            "recovery-guard-refusal" => {
                let root = self.root.join("restored/bob");
                let guard = root
                    .join("restored/keyring")
                    .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER);
                let before = pin(&guard)?;
                let writer = pin(&root.join("writer-context"))?;
                let config = ck(
                    serde_json::from_value(self.recovery_config_inner(target, false, true)?),
                    "RECOVERY_GUARDED_CONFIG",
                )?;
                match OwnerRuntimeHandle::start(config) {
                    Ok(actor) => {
                        let _ = actor.stop();
                        return Err("RECOVERY_PARTIAL_ACTOR_MUST_REFUSE".into());
                    }
                    Err(_) => (),
                }
                need(
                    pin(&guard)?.sha256_hex == before.sha256_hex
                        && pin(&root.join("writer-context"))?.sha256_hex == writer.sha256_hex
                        && !root.join("restore-complete").exists(),
                    "RECOVERY_PARTIAL_GUARD_AND_FENCE_UNCHANGED",
                )?;
                save(
                    &self.root.join("restored/recovery-guard-refusal.json"),
                    &json!({"status":"PASS","ordinary_actor_refused":true,
                    "guard_sha256":before.sha256_hex,"writer_context_sha256":writer.sha256_hex,
                    "writer_context_b64":cec_api::encode(&read(&root.join("writer-context"),40)?),
                    "successor_bytes_retained":true,"resume_authenticates_same_fence":true}),
                )
            }
            "recovery-import-checks" if self.s06_journey() => {
                self.s06_recovery_checks(target, false)
            }
            "recovery-reopen" if self.s06_journey() => self.s06_recovery_checks(target, true),
            "recovery-import-checks" if self.s12_journey() => {
                self.s12_recovery_checks(target, false)
            }
            "recovery-reopen" if self.s12_journey() => self.s12_recovery_checks(target, true),
            "recovery-preflight-o" => self.recovery_preflight_o(target),
            "recovery-submit-i" => self.recovery_submit("i", false, false, target),
            "recovery-submit-m" => self.recovery_submit("m", false, false, target),
            "recovery-continue-i" => self.recovery_submit("i", true, false, target),
            "recovery-continue-m" => self.recovery_submit("m", true, false, target),
            "recovery-cut-o" => self.recovery_submit(
                "o",
                self.root.join("recovery-operation-o.json").exists(),
                true,
                target,
            ),
            "recovery-capture-cut-o" => {
                need(
                    self.root.join("recovery-o-cut.json").is_file(),
                    "RECOVERY_ACTUAL_CUT_RETAINED",
                )?;
                let parent = native_ready_handoff()?
                    .map(|(end, _)| end)
                    .ok_or("RECOVERY_CAPTURE_ORIGINAL_PARENT")?;
                self.recovery_capture("o", target, "uncertain", Some(parent))
            }
            "recovery-continue-o" => self.recovery_submit("o", true, false, target),
            "recovery-inspect-i" => self.recovery_capture("i", target, "inspect", None),
            "recovery-inspect-m" => self.recovery_capture("m", target, "inspect", None),
            "recovery-inspect-o" => self.recovery_capture("o", target, "inspect", None),
            "recovery-bob-observe" if self.s06_journey() => self.s06_recovery_checks(target, false),
            "recovery-bob-observe" => {
                self.observe(1, target, &format!("recovery-bob-{target}"))?;
                let row = self.recovery_record(&format!("recovery-bob-{target}-snapshot.json"))?;
                if !self.root.join("recovery-operation-o.json").exists()
                    && !self.root.join("fee-operation-o.json").exists()
                {
                    let a = self.input["token_hex"].as_str().ok_or("RECOVERY_A")?;
                    let b = self.input["token_b_hex"].as_str().ok_or("RECOVERY_B")?;
                    need(
                        row["balances"][hex::encode(cec_nam::note::NATIVE)] == "100"
                            && row["balances"][a] == "200"
                            && row["balances"][b] == "80"
                            && row["notes"].as_array().is_some_and(|n| {
                                n.len() == 3 && n.iter().all(|n| n["eligible"] == true)
                            }),
                        "RECOVERY_GENUINE_MIXED_HOLDINGS_BEFORE_ONWARD",
                    )?;
                }
                Ok(())
            }
            "recovery-alice-observe" => {
                self.observe(0, target, &format!("recovery-alice-{target}"))
            }
            "recovery-accounting" => self.recovery_accounting(target),
            _ => Err("RECOVERY_PHASE".into()),
        }
    }
}

impl Run {
    fn s12_recovery_checks(&self, target: u64, reopened: bool) -> Check {
        need(self.s12_journey(), "S12_RECOVERED_CHECK_SCOPE")?;
        let config = self.recovery_config(target, false)?;
        let mut owner = self.published(1, &config)?;
        need(
            owner.view.height() == target,
            "S12_RECOVERED_AUTHENTICATED_HEIGHT",
        )?;
        let preflight = self.root == Path::new(cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT);
        // A local approval or capture never establishes terminality. Match the
        // original outbox to the authenticated dense history before choosing the
        // post-onward checks.
        let mut onward = None;
        if !preflight && self.root.join("fee-operation-o.json").exists() {
            let original = self.recovery_record("fee-operation-o.json")?;
            let command: [u8; 16] = ck(
                ck(
                    hex::decode(original["command"].as_str().ok_or("S12_O_COMMAND")?),
                    "S12_O_COMMAND",
                )?
                .try_into(),
                "S12_O_COMMAND",
            )?;
            if let Some(operation) = ck(
                owner.wallet.store.pndr_workflow_operation(&command),
                "S12_O_WORKFLOW",
            )? {
                if let Some(outbox) = ck(
                    owner.wallet.store.pndr_outbox(&operation.native_command),
                    "S12_O_OUTBOX",
                )? {
                    for index in 0..owner.view.payment_count() {
                        let row = ck(owner.view.payment(index), "S12_O_AUTHENTICATED_HISTORY")?;
                        if row.tx == outbox.tx {
                            need(row.payment == outbox.bytes, "S12_O_EXACT_FINAL_CANDIDATE")?;
                            let candidate = ck(
                                cec_nam::operation::Candidate::decode(&row.payment),
                                "S12_O_FINAL_CANDIDATE",
                            )?;
                            need(
                                ck(candidate.identity(), "S12_O_FINAL_ID")? == row.tx
                                    && candidate.body.fee == 0
                                    && candidate.body.nullifiers.len() == 3
                                    && candidate.body.outputs.len() == 6,
                                "S12_O_AUTHENTICATED_SHAPE",
                            )?;
                            need(
                                onward.replace((row.tx, candidate)).is_none(),
                                "S12_O_EXACTLY_ONE_FINAL_ROW",
                            )?;
                        }
                    }
                }
            }
        }
        let notes = ck(
            owner.wallet.store.nam_notes(None, 128),
            "S12_RECOVERED_NOTES",
        )?;
        need(
            notes.len()
                == if preflight {
                    0
                } else if onward.is_some() {
                    6
                } else {
                    3
                },
            "S12_EXACT_RECOVERED_NOTE_COUNT",
        )?;
        let mut original_holdings = Vec::new();
        let mut live_holdings = Vec::new();
        let mut associations = Vec::new();
        for note in notes {
            let opening = ck(note.opening(), "S12_RECOVERED_OPENING")?;
            let spent = ck(owner.view.spend(&note.nullifier), "S12_RECOVERED_SPEND")?;
            let eligible = match owner.wallet.pndr_eligible(&mut owner.view, note.nullifier) {
                Ok(_) => true,
                Err(crate::WalletError::RecoveryGuarded) if spent.is_some() => false,
                Err(_) => return Err("S12_RECOVERED_ELIGIBILITY".into()),
            };
            need(
                ck(
                    owner.wallet.store.lock_data(&note.nullifier),
                    "S12_RECOVERED_LOCK",
                )?
                .is_none()
                    && ck(
                        owner.view.commitment(note.position),
                        "S12_RECOVERED_COMMITMENT",
                    )? == note.commitment,
                "S12_RECOVERED_CURRENT_STATE",
            )?;
            let is_onward_change = onward.as_ref().is_some_and(|(tx, _)| note.origin == *tx);
            if is_onward_change {
                let (_, candidate) = onward.as_ref().ok_or("S12_O_FINAL")?;
                need(
                    spent.is_none()
                        && eligible
                        && candidate
                            .body
                            .outputs
                            .get(note.output_index as usize)
                            .is_some_and(|commitment| commitment.bytes() == note.commitment),
                    "S12_O_LIVE_CHANGE_CURRENT_AND_SPENDABLE",
                )?;
                live_holdings.push((opening.asset, opening.amount));
            } else {
                let stage = if opening.asset == [2; 32] { "i" } else { "t" };
                let source: Value = ck(
                    serde_json::from_slice(&read(
                        &self
                            .root
                            .join(format!("fee-{stage}-terminal-snapshot.json")),
                        1048576,
                    )?),
                    "S12_RECOVERED_SOURCE",
                )?;
                need(
                    source["observation"]["transaction"] == hex::encode(note.origin)
                        && source["outputs"].as_array().is_some_and(|outputs| {
                            outputs.iter().any(|output| {
                                output["index"] == note.output_index
                                    && output["commitment"] == hex::encode(note.commitment)
                                    && output["asset"] == hex::encode(opening.asset)
                                    && output["amount"] == opening.amount.to_string()
                            })
                        }),
                    "S12_RECOVERED_ORIGINAL_INCOMING_ASSOCIATION",
                )?;
                if let Some((tx, candidate)) = &onward {
                    need(
                        spent == Some(*tx)
                            && !eligible
                            && candidate
                                .body
                                .nullifiers
                                .iter()
                                .any(|nf| nf.bytes() == note.nullifier),
                        "S12_O_CONSUMED_EXACT_ORIGINAL_RECEIPT",
                    )?;
                } else {
                    need(spent.is_none() && eligible, "S12_RECOVERED_NOTE_SPENDABLE")?;
                    live_holdings.push((opening.asset, opening.amount));
                }
                original_holdings.push((opening.asset, opening.amount));
            }
            associations.push(json!({"origin":hex::encode(note.origin),"index":note.output_index,"position":note.position,"commitment":hex::encode(note.commitment),"asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),"spent":spent.map(hex::encode),"eligible":eligible,"onward_change":is_onward_change}));
        }
        original_holdings.sort();
        live_holdings.sort();
        if !preflight {
            let mut expected = vec![(cec_nam::note::NATIVE, 100), ([1; 32], 200), ([2; 32], 80)];
            expected.sort();
            need(
                original_holdings == expected,
                "S12_EXACT_ORIGINAL_MIXED_HOLDINGS",
            )?;
            if onward.is_some() {
                expected = vec![(cec_nam::note::NATIVE, 60), ([1; 32], 140), ([2; 32], 50)];
                expected.sort();
            }
            need(live_holdings == expected, "S12_EXACT_LIVE_MIXED_HOLDINGS")?;
        }
        let base = if reopened && onward.is_some() {
            "recovery-reopen-final"
        } else if reopened {
            "recovery-reopen"
        } else {
            "recovery-import-checks"
        };
        let label = if !self.root.join(format!("{base}.json")).exists() {
            base.to_owned()
        } else {
            (0..256)
                .map(|n| format!("{base}-at-{target}-attempt-{n}"))
                .find(|label| !self.root.join(format!("{label}.json")).exists())
                .ok_or("S12_RECOVERY_CHECK_CAPTURE_BOUND")?
        };
        save(
            &self.root.join(format!("{label}.json")),
            &json!({"status":"PASS","height":target,"original_kit_only":true,"healthy_original_pair":true,"disk_reopened":true,"all_live_notes_eligible":true,"holdings":live_holdings.iter().map(|(asset,amount)|json!({"asset":hex::encode(asset),"amount":amount.to_string()})).collect::<Vec<_>>(),"original_receipts":original_holdings.iter().map(|(asset,amount)|json!({"asset":hex::encode(asset),"amount":amount.to_string()})).collect::<Vec<_>>(),"onward_authenticated_terminal":onward.as_ref().map(|(tx,_)|hex::encode(tx)),"note_associations":associations,"scope":if preflight { "cold-zero-inventory-same-pair-restore" } else if onward.is_some() { "actual-original-receipts-spent-by-O-and-live-O-change-reopened" } else { "actual-later-I-T-receipts-restored-and-spendable" },"new_financial_approval_or_proof":false}),
        )
    }
}

impl Run {
    fn s06_recovery_checks(&self, target: u64, reopened: bool) -> Check {
        need(self.s06_journey(), "S06_RECOVERED_CHECK_SCOPE")?;
        let config = self.recovery_config(target, false)?;
        let mut owner = self.published(1, &config)?;
        self.s06_recovery_checks_with_owner(target, reopened, &config, &mut owner)
            .map(|_| ())
    }

    pub(super) fn s06_recovery_checks_with_owner(
        &self,
        target: u64,
        reopened: bool,
        config: &Value,
        owner: &mut Owner,
    ) -> Check<PathBuf> {
        need(
            self.s06_journey() && owner.root == self.owner(1),
            "S06_RECOVERED_CHECK_SCOPE",
        )?;
        // Direct published-open restores the selected view. Advance the same
        // successor through ordinary authenticated history before inspecting a
        // later captured bound; this is not another recovery or FENCE.
        ck(
            self.services(config)?.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                target,
                fees::phase_deadline()?,
            ),
            "S06_RECOVERED_ADVANCE_HISTORY",
        )?;
        need(
            owner.view.height() == target,
            "S06_RECOVERED_AUTHENTICATED_HEIGHT",
        )?;
        let inventory = ck(
            crate::wallet_store::pndr_recovery::audit_s06_mixed_recovery(
                &mut owner.wallet.store,
                &mut owner.view,
                &self.genesis,
            ),
            "S06_RECOVERED_FULL_MIXED_HISTORY",
        )?;
        let mut notes = Vec::new();
        let mut after = None;
        loop {
            let page = ck(
                owner.wallet.store.nam_notes(after, 128),
                "S06_RECOVERED_NOTES",
            )?;
            if page.is_empty() {
                break;
            }
            after = page.last().map(|note| note.nullifier);
            notes.extend(page);
        }
        let mut associations = Vec::new();
        for note in notes {
            let opening = ck(note.opening(), "S06_RECOVERED_NOTE_OPENING")?;
            let spent = ck(
                owner.view.spend(&note.nullifier),
                "S06_RECOVERED_NOTE_SPEND",
            )?;
            let lock = ck(
                owner.wallet.store.lock_data(&note.nullifier),
                "S06_RECOVERED_NOTE_LOCK",
            )?;
            need(
                ck(
                    owner.view.commitment(note.position),
                    "S06_RECOVERED_NOTE_COMMITMENT",
                )? == note.commitment,
                "S06_RECOVERED_NOTE_AUTHENTICATED_POSITION",
            )?;
            let eligible = if spent.is_none() && lock.is_none() {
                ck(
                    owner.wallet.pndr_eligible(&mut owner.view, note.nullifier),
                    "S06_RECOVERED_LIQUID_ELIGIBILITY",
                )?;
                true
            } else {
                false
            };
            associations.push(
                json!({"origin":hex::encode(note.origin),"index":note.output_index,
                "position":note.position,"commitment":hex::encode(note.commitment),
                "asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),
                "spent":spent.map(hex::encode),"locked":lock.is_some(),"eligible":eligible}),
            );
        }
        let base = if reopened {
            "recovery-reopen"
        } else {
            "recovery-import-checks"
        };
        let path = (0..256)
            .map(|n| self.root.join(format!("{base}-s06-at-{target}-{n}.json")))
            .find(|path| !path.exists())
            .ok_or("S06_RECOVERY_CHECK_CAPTURE_BOUND")?;
        save(
            &path,
            &json!({"status":"PASS","height":target,"original_kit_only":true,
            "healthy_original_pair":true,"disk_reopened":true,"inventory":inventory,
            "note_associations":associations,"scope":"authenticated-mixed-liquid-funded-entry-move-exit-history",
            "new_financial_approval_or_proof":false}),
        )?;
        Ok(path)
    }
}
