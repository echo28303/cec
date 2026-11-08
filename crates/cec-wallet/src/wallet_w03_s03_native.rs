//! Exact finite W03 account setup/selection over the maintained native actor.
use super::*;
use crate::{
    dpos_genesis::w03_fixture,
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_wallet_catalog::{BackendReference, KnownCoverage, MetadataFreshness};

impl Run {
    pub(super) fn w03_binding(&self, n: usize) -> AccountBinding {
        let c = self.genesis.ledger().context();
        AccountBinding {
            context: AccountContext {
                network: c.network,
                configuration: c.config,
                profile: c.profile,
                genesis: self.genesis.ledger().genesis_hash(),
            },
            backend: BackendReference {
                opaque_id: [0x91 + n as u8; 32],
                version: 1,
                genesis: self.genesis.ledger().genesis_hash(),
                configuration: c.config,
                profile: c.profile,
            },
        }
    }
    pub(super) fn w03_create(
        &self,
        n: usize,
        request: &CreateWallet,
        env: &SetupEnvironment<'_>,
    ) -> Check<setup::SetupStatus> {
        let settings = if self.owner(n).join("original-kit").exists() {
            Some(ck(
                serde_json::from_value::<ServiceSettings>(self.settings_value(n, false, true)?),
                "W03_SETUP_SERVICES",
            )?)
        } else {
            None
        };
        let create = |catalog: &mut cec_wallet_catalog::Catalog,
                      account: &crate::wallet_accounts::AllocatedAccount,
                      prepared: Option<&crate::wallet_replacement::PreparedReplacement>|
         -> Check<setup::SetupStatus> {
            let owners: Value = ck(
                serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
                "W03_GENESIS_OWNERS",
            )?;
            need(
                owners[if n == 0 { "alice" } else { "bob" }]
                    == hex::encode(ck(account.owner(), "W03_OWNER")?),
                "W03_SELECTED_GENESIS_OWNER",
            )?;
            let binding = self.w03_binding(n);
            if !request.directory.join("setup-command").exists() {
                let mut wrong = self.w03_binding(n);
                wrong.context.genesis[0] ^= 1;
                need(
                    account.create(catalog, &wrong, request, env, None).is_err(),
                    "W03_WRONG_CONTEXT_REFUSED",
                )?;
                wrong = self.w03_binding(n);
                wrong.backend.profile[0] ^= 1;
                need(
                    account.create(catalog, &wrong, request, env, None).is_err(),
                    "W03_WRONG_BACKEND_REFUSED",
                )?;
                need(
                    !request.directory.join("setup-secrets").exists()
                        && !request.directory.join("derived-account-binding").exists(),
                    "W03_REFUSAL_BEFORE_IDENTITY",
                )?;
            }
            let result = ck(
                if let Some(prepared) = prepared {
                    prepared.create(catalog, &binding, request, env, settings.as_ref())
                } else {
                    account.create(catalog, &binding, request, env, settings.as_ref())
                },
                "W03_DERIVED_CREATE",
            )?;
            // Exercise the public derived identity-ready reentry boundary using
            // the same authentic catalog allocation, but a different root leaf.
            let before = ck(
                setup::read(&request.directory.join("setup-secrets"), 224),
                "W03_RETAINED_IDENTITY",
            )?;
            let private = ck(
                setup::read(&w03_fixture::input_path(&self.root, n)?, 160),
                "W03_PRIVATE_INPUT",
            )?;
            let mut wrong_bytes = zeroize::Zeroizing::new(
                <[u8; 32]>::try_from(&private[..32]).map_err(|_| "W03_PRIVATE_INPUT")?,
            );
            wrong_bytes[0] ^= 1;
            let wrong_root = cec_wallet_keys::RootSecret::from_bytes(*wrong_bytes);
            let original = ck(
                catalog.lookup_request(w03_fixture::allocation_request(&self.root, n)?),
                "W03_RETAINED_ALLOCATION",
            )?
            .ok_or("W03_RETAINED_ALLOCATION")?
            .clone();
            let wrong = ck(
                crate::wallet_accounts::AllocatedAccount::authenticate(
                    catalog,
                    &wrong_root,
                    original.command.scope,
                    &original,
                    original.path,
                ),
                "W03_WRONG_ROOT_ALLOCATION",
            )?;
            need(
                wrong
                    .create(catalog, &binding, request, env, settings.as_ref())
                    .is_err(),
                "W03_IDENTITY_READY_WRONG_ROOT_REFUSED",
            )?;
            let after = ck(
                setup::read(&request.directory.join("setup-secrets"), 224),
                "W03_RETAINED_IDENTITY",
            )?;
            need(
                before.as_slice() == after.as_slice(),
                "W03_WRONG_ROOT_ALL_224_IDENTITY_BYTES_UNCHANGED",
            )?;
            save(
                &self.root.join(format!("results/w03-refusals-{n}.json")),
                &json!({"status":"PASS","wrong_context_backend_refused_before_identity":true,"identity_ready_wrong_root_refused":true,"all_224_identity_bytes_unchanged":true}),
            )?;
            Ok(result)
        };
        if w03_fixture::independent_root(&self.root) && n == 1 {
            w03_fixture::with_prepared(
                &self.root,
                Some(self.w03_binding(n).context),
                |catalog, prepared, _| create(catalog, prepared.account(), Some(prepared)),
            )
        } else {
            w03_fixture::with_selected(&self.root, n, false, |catalog, account| {
                create(catalog, account, None)
            })
        }
    }
    pub(super) fn w03_protect(
        &self,
        n: usize,
        env: &SetupEnvironment<'_>,
        settings: ServiceSettings,
        history: PathBuf,
    ) -> Check<setup::ProtectedEnrollment> {
        if w03_fixture::independent_root(&self.root) && n == 1 {
            return w03_fixture::with_prepared(
                &self.root,
                Some(self.w03_binding(n).context),
                |catalog, prepared, _| {
                    ck(
                        prepared.protect(
                            catalog,
                            &self.w03_binding(n),
                            &self.request(n),
                            env,
                            settings,
                            history,
                        ),
                        "W03_S08_PREPARED_PROTECT",
                    )
                },
            );
        }
        w03_fixture::with_selected(&self.root, n, false, |catalog, account| {
            ck(
                account.protect(
                    catalog,
                    &self.w03_binding(n),
                    &self.request(n),
                    env,
                    settings,
                    history,
                ),
                "W03_DERIVED_PROTECT",
            )
        })
    }
    pub(super) fn w03_start(
        &self,
        n: usize,
        config: OwnerRuntimeConfig,
        deadline: Option<Instant>,
        ready: Option<NativeReadyHook>,
        recovery: Option<OwnerProofRecoveryRequest>,
        response: Option<NativeResponseHook>,
    ) -> crate::pndr_owner_runtime::Result<OwnerRuntimeHandle> {
        let run = || -> Check<OwnerRuntimeHandle> {
            need(recovery.is_none(), "W03_NO_RECOVERY_ACTOR")?;
            let helper = self.input_helper();
            let history = self.root.join("history");
            let archive = self.role("archive")?;
            let env = SetupEnvironment {
                genesis: self.genesis.clone(),
                history_helper: &helper,
                engine_genesis: &self.engine,
                history_blocks: &history,
                original_height: 1,
                archive_worker: ArchiveWorkerPin {
                    path: archive.path,
                    sha256: hash(&archive.sha256_hex)?,
                },
            };
            w03_fixture::with_selected(&self.root, n, false, |catalog, account| {
                let binding = self.w03_binding(n);
                let request = self.request(n);
                let result = match (deadline, ready) {
                    (Some(end), Some(ready)) => account.start_until_with_native_ready(
                        catalog, &binding, &request, &env, config, end, ready, response,
                    ),
                    (Some(end), None) => {
                        need(response.is_none(), "W03_RESPONSE_WITHOUT_READY")?;
                        account.start_until(catalog, &binding, &request, &env, config, end)
                    }
                    (None, None) => {
                        need(response.is_none(), "W03_RESPONSE_WITHOUT_READY")?;
                        account.start(catalog, &binding, &request, &env, config)
                    }
                    _ => return Err("W03_ORIGINAL_READY_PARENT_REQUIRED".into()),
                };
                ck(result, "W03_SELECTED_ACTOR")
            })
        };
        run().map_err(|_| crate::pndr_owner_runtime::Error::Wallet)
    }
    pub(super) fn w03_profile(&self) -> Check {
        need(self.w03_journey(), "W03_EXACT_ROOT")?;
        let epoch = self
            .genesis
            .ledger()
            .staking()
            .ok_or("W03_STAKING")?
            .config()
            .epoch_blocks();
        need(epoch == 5, "W03_ACTUAL_FIVE_BLOCK_EPOCH")?;
        let owners = (0..2)
            .map(|n| w03_fixture::selected_owner(&self.root, n, false))
            .collect::<Check<Vec<_>>>()?;
        need(owners[0] != owners[1], "W03_DISTINCT_ACCOUNTS")?;
        save(
            &self.root.join("results/w03-profile.json"),
            &json!({"status":"PASS","epoch_blocks":epoch,"profile":"DposS06Local","derived_owners":owners.iter().map(hex::encode).collect::<Vec<_>>(),"genesis":hex::encode(self.genesis.ledger().genesis_hash())}),
        )
    }
    pub(super) fn w03_reconcile(&self) -> Check {
        need(self.w03_journey(), "W03_EXACT_ROOT")?;
        let helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        for n in 0..2 {
            let settings: ServiceSettings = ck(
                serde_json::from_value(self.settings_value(n, false, true)?),
                "W03_SERVICES",
            )?;
            w03_fixture::with_selected(&self.root, n, false, |catalog, account| {
                let binding = self.w03_binding(n);
                let request = self.request(n);
                let status = ck(
                    account.query(catalog, &binding, &request, &env, Some(&settings)),
                    "W03_REOPEN_STATUS",
                )?;
                need(
                    status.state == SetupState::ReadyToReceive
                        && !status.service_protection_verified,
                    "W03_REOPEN_NOT_FRESH_CHALLENGE",
                )?;
                ck(
                    account.reconcile_dependencies(
                        catalog,
                        &binding,
                        &request,
                        &env,
                        Some(&settings),
                    ),
                    "W03_CHECKED_DEPENDENCIES",
                )?;
                Ok(())
            })?;
        }
        w03_fixture::with_selected(&self.root, 0, false, |catalog, _| {
            let coverage = ck(catalog.coverage(), "W03_METADATA_COVERAGE")?;
            need(
                coverage.metadata == MetadataFreshness::MetadataOlder
                    && matches!(
                        coverage.known,
                        KnownCoverage::MissingKnownAccountsOrDependencies { .. }
                    ),
                "W03_OLDER_INCOMPLETE_METADATA",
            )?;
            save(
                &self.root.join("results/w03-reconcile.json"),
                &json!({"status":"PASS","ready_accounts":2,"reopened_status_is_fresh_challenge":false,"prior_metadata":"OLDER_INCOMPLETE","catalog_enrollment":"Unenrolled","catalog_independent_material":"Pending","aggregate_recovery":false}),
            )
        })
    }
    pub(super) fn w03_accounting(&self, target: u64) -> Check {
        need(self.w03_journey(), "W03_EXACT_ROOT")?;
        let paid: Value = ck(
            serde_json::from_slice(&read(&self.root.join("results/w03-payment.json"), 16384)?),
            "W03_PAYMENT",
        )?;
        let tx = hash(paid["transaction"].as_str().ok_or("W03_TRANSACTION")?)?;
        let mut current = self.published(0, &self.config(0, target, true)?)?;
        let descriptor = self.genesis.ledger().descriptor();
        let verifier = ck(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts(),
            ),
            "W03_MONEY_VERIFIER",
        )?;
        let mut found = None;
        for i in 0..current.view.payment_count() {
            let row = ck(current.view.payment(i), "W03_AUTHENTICATED_PAYMENT")?;
            if row.tx == tx {
                need(found.is_none(), "W03_UNIQUE_PAYMENT")?;
                let checked = ck(verifier.verify(&row.payment), "W03_REAL_PAYMENT_PROOF")?;
                need(
                    checked.identity() == tx
                        && checked.body().fee == 1
                        && matches!(&checked.body().kind, cec_nam::operation::Kind::Transfer)
                        && ck(current.view.applied(&tx), "W03_APPLIED")?
                            == Some((row.height, row.index))
                        && target > row.height,
                    "W03_VERIFIED_EXACT_PAYMENT",
                )?;
                found = Some((row.height, checked.body().outputs.len()));
            }
        }
        let (height, outputs) = found.ok_or("W03_PAYMENT_NOT_AUTHENTICATED")?;
        drop(current);
        let mut summaries = Vec::new();
        for n in 0..2 {
            let before: Value = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join(format!("s06-w03-before-owner-{n}-snapshot.json")),
                    262144,
                )?),
                "W03_BEFORE",
            )?;
            let after: Value = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join(format!("s06-w03-after-owner-{n}-snapshot.json")),
                    262144,
                )?),
                "W03_AFTER",
            )?;
            for asset in [[0; 32], [1; 32]] {
                let key = hex::encode(asset);
                let total = |v: &Value| -> Check<u128> {
                    v["balances"][&key]
                        .as_str()
                        .unwrap_or("0")
                        .parse()
                        .map_err(|_| "W03_BALANCE".into())
                };
                let pre = total(&before)?;
                let post = total(&after)?;
                need(
                    if n == 0 {
                        pre.checked_sub(if asset == [0; 32] { 6 } else { 5 }) == Some(post)
                    } else {
                        pre.checked_add(5) == Some(post)
                    },
                    "W03_EXACT_ACCOUNT_ASSET_FEE_DELTA",
                )?;
            }
            let mut state = self.published(n, &self.config(n, target, n == 0)?)?;
            let selected = w03_fixture::selected_owner(&self.root, n, false)?;
            let mut recovered = Vec::new();
            for note in ck(state.wallet.store.nam_notes(None, 128), "W03_NOTES")? {
                if note.origin == tx {
                    let opening = ck(note.opening(), "W03_OPENING")?;
                    need(
                        opening.owner.bytes() == selected
                            && state
                                .wallet
                                .pndr_eligible(&mut state.view, note.nullifier)
                                .is_ok(),
                        "W03_DESTINATION_CHANGE_SPENDABILITY",
                    )?;
                    if n == 1 {
                        need(
                            opening.amount == 5 && [[0; 32], [1; 32]].contains(&opening.asset),
                            "W03_RECIPIENT_OUTPUT",
                        )?;
                    }
                    recovered.push(json!({"asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),"internal":note.internal}));
                }
            }
            need(recovered.len() == 2, "W03_TWO_ASSET_OUTPUTS_PER_ACCOUNT")?;
            summaries.push(json!({"account":n,"outputs":recovered}));
        }
        save(
            &self.root.join("results/w03-accounting.json"),
            &json!({"status":"PASS","transaction":hex::encode(tx),"verified_inclusion":height,"signed_successor":target,"outputs":outputs,"cec_recipient_delta":5,"cec_sender_expenditure":6,"nam_recipient_delta":5,"nam_sender_expenditure":5,"cec_fee":1,"accounts":summaries,"recipient_spendable":true,"same_selected_account_change":true}),
        )
    }
}

#[test]
#[ignore = "exact W03 controller, original services and signed native history required"]
fn native_w03_phase() {
    let root = PathBuf::from(std::env::var_os("CEC_DPOS_S06_ROOT").expect("W03_ROOT"));
    assert!(w03_fixture::exact_root(&root), "W03_EXACT_ROOT");
    let phase = std::env::var("CEC_DPOS_S06_PHASE").expect("W03_PHASE");
    assert!(
        [
            "identity",
            "create",
            "protect",
            "recovery-authority-preflight",
            "recovery-save-kit",
            "contacts",
            "transfer",
            "snapshot",
            "w03-profile",
            "w03-accounting",
            "w03-reconcile"
        ]
        .contains(&phase.as_str()),
        "W03_PHASE_SCOPE"
    );
    let deadline = fees::phase_deadline().expect("W03_ORIGINAL_PARENT");
    let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
    dpos_s06::native_s06_phase();
    println!("W03_S03_PHASE_PASS");
}
