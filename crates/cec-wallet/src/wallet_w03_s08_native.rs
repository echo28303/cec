//! One closed S08 ordinary replacement case, sharing the established native
//! payment mechanics. It never restores, fences, sweeps or archives an account.
use super::*;
use crate::{
    dpos_genesis::w03_fixture as fixture,
    wallet_recovery_package::{self as package, *},
};
use age::secrecy::ExposeSecret;
use cec_wallet_catalog::{Catalog, Scope, StorageKey};
use cec_wallet_keys::RootSecret;
use std::str::FromStr;
use zeroize::Zeroizing;

fn record(path: &Path) -> Check<Value> {
    ck(
        serde_json::from_slice(&read(path, 1_048_576)?),
        "W03_S08_RECORD",
    )
}
fn custody() -> Check<PathBuf> {
    let selected =
        PathBuf::from(std::env::var_os("CEC_W03_S08_CUSTODY").ok_or("W03_S08_CUSTODY_REQUIRED")?);
    need(
        selected == Path::new("/home/echo/.local/state/cec-w03-s08-20261108/r1"),
        "W03_S08_EXACT_CUSTODY",
    )?;
    Ok(selected)
}
fn exact_terms(sender: usize, recipient: usize, amounts: &[u64], fee: u64) -> bool {
    sender == 0 && recipient == 1 && amounts == [37, 37] && fee == 1
}
impl Run {
    pub(super) fn w03_s08_journey(&self) -> bool {
        cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS
            .iter()
            .any(|r| self.root == Path::new(r))
    }
    pub(super) fn w03_s08_scope(&self) -> Check {
        need(self.w03_s08_journey(), "W03_S08_EXACT_R1")?;
        let staking = self.genesis.ledger().staking().ok_or("W03_S08_STAKING")?;
        let timing = staking.config();
        need(
            cec_core::pndr_s28_capacity::DposS06Local::MAX_NATIVE_HEIGHT == 4096
                && cec_core::pndr_s28_capacity::DposS06Local::MIN_ACTIVE_MEMBERS == 3
                && cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT == 4096
                && cec_core::pndr_publication::S28Local::FUNDED_SECONDS == 604800
                && cec_core::pndr_publication::S28Local::MONETARY_ADMISSION_MARGIN == 86400,
            "W03_S08_PRESERVED_CAPACITY_SERVICE_BOUNDS",
        )?;
        need(
            timing.epoch_blocks() == 5
                && timing.trust_seconds == 3000
                && timing.evidence_seconds == 3600
                && timing.unbonding_seconds == 4200,
            "W03_S08_EXACT_CLOCK",
        )?;
        need(
            self.genesis
                .ledger()
                .registry()
                .tokens()
                .contains_key(&[1; 32])
                && self
                    .genesis
                    .ledger()
                    .registry()
                    .tokens()
                    .contains_key(&[2; 32]),
            "W03_S08_BOTH_TOKENS",
        )?;
        need(
            !self.root.join("original-owner-offline.json").exists()
                && !self.root.join("restored").exists(),
            "W03_S08_NO_RESTORE_OR_FENCE",
        )
    }
    fn w03_s08_profile(&self) -> Check {
        self.w03_s08_scope()?;
        let owners = [
            fixture::selected_owner(&self.root, 0, false)?,
            fixture::selected_owner(&self.root, 1, false)?,
        ];
        need(owners[0] != owners[1], "W03_S08_INDEPENDENT_OWNERS")?;
        let p = ck(
            setup::read(&fixture::input_path(&self.root, 0)?, 160),
            "W03_S08_P_INPUT",
        )?;
        let q = ck(
            setup::read(&fixture::input_path(&self.root, 1)?, 160),
            "W03_S08_Q_INPUT",
        )?;
        need(
            p.len() == 160 && q.len() == 160 && p[..32] != q[..32] && p[32..64] != q[32..64],
            "W03_S08_INDEPENDENT_ROOT_AND_STORAGE",
        )?;
        need(
            fixture::catalog_path(&self.root, 0)? != fixture::catalog_path(&self.root, 1)?
                && fixture::derivation_index(&self.root, 0)? == 0
                && fixture::derivation_index(&self.root, 1)? == 0,
            "W03_S08_PHYSICAL_ROLE_IS_NOT_INDEX",
        )?;
        need(
            self.manifest["validators"]
                .as_array()
                .is_some_and(|v| v.len() == 4)
                && self.manifest["resources"]["checkpoint_interval_ms"] == 12000,
            "W03_S08_ACTUAL_MANIFEST_TOPOLOGY_CADENCE",
        )?;
        let c = self.genesis.ledger().context();
        save(
            &self.root.join("results/w03-s08-profile.json"),
            &json!({"status":"PASS","profile":"DposS06Local",
            "epoch_blocks":5,"trust_seconds":3000,"evidence_seconds":3600,"unbonding_seconds":4200,
            "independent_roots":true,"separate_catalogs":true,"derivation_indices":[0,0],
            "owners":owners.iter().map(hex::encode).collect::<Vec<_>>(),"network":hex::encode(c.network),
            "configuration":hex::encode(c.config),"proof_profile":hex::encode(c.profile),
            "genesis":hex::encode(self.genesis.ledger().genesis_hash()),"engine_genesis_sha256":hex::encode(self.genesis.engine_sha256()),
            "capacity_profile":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity())}),
        )
    }
    /// Capture the actual Q allocation in Q's Catalog. Physical Q is ordinal 1,
    /// while its independently rooted Catalog allocation has derivation index 0.
    fn w03_s08_q_package(&self) -> Check {
        self.w03_s08_scope()?;
        let custody = custody()?;
        setup::private_directory(&custody).map_err(|_| "W03_S08_PRIVATE_CUSTODY")?;
        let base = custody.join("replacement");
        new_dir(&base)?;
        let identity_path = custody.join("keys/package-age-identity");
        if !identity_path.exists() {
            let identity = Identity::generate();
            ck(
                setup::write_new(
                    &identity_path,
                    identity.to_string().expose_secret().as_bytes(),
                ),
                "W03_S08_OPENING_IDENTITY",
            )?;
        }
        let encoded = Zeroizing::new(read(&identity_path, 256)?);
        let identity = ck(
            Identity::from_str(ck(std::str::from_utf8(&encoded), "W03_S08_IDENTITY_UTF8")?.trim()),
            "W03_S08_IDENTITY",
        )?;
        let input = ck(
            setup::read(&fixture::input_path(&self.root, 1)?, 160),
            "W03_S08_Q_INPUT",
        )?;
        need(input.len() == 160, "W03_S08_Q_INPUT_LENGTH")?;
        let root = RootSecret::from_bytes(input[..32].try_into().map_err(|_| "W03_S08_Q_ROOT")?);
        let key: [u8; 32] = input[32..64].try_into().map_err(|_| "W03_S08_Q_KEY")?;
        let scope = Scope {
            wallet_id: input[64..96].try_into().map_err(|_| "W03_S08_Q_SCOPE")?,
            root_ref: input[96..128].try_into().map_err(|_| "W03_S08_Q_SCOPE")?,
        };
        let mut catalog = ck(
            Catalog::open(
                &fixture::catalog_path(&self.root, 1)?,
                StorageKey::from_bytes(key),
                scope,
                None,
            ),
            "W03_S08_Q_CATALOG",
        )?;
        let rows = ck(catalog.accounts(), "W03_S08_Q_ROWS")?;
        need(
            rows.len() == 1 && rows[0].path.account_index == 0,
            "W03_S08_Q_EXACT_ACCOUNT",
        )?;
        let row = rows[0].clone();
        let directory = self.owner(1);
        let card = read(&directory.join("recovery-card.json"), package::MAX_CARD)?;
        let trust = ck(package::parse_card(&card), "W03_S08_Q_CARD")?;
        let binding = read(&directory.join("derived-account-binding"), 110)?;
        let owner = ck(
            crate::nam_owner_from_seed(root.derive_nam_account_seed(row.path).borrow_for_nam()),
            "W03_S08_Q_OWNER",
        )?;
        need(
            binding.len() == 110
                && binding.starts_with(b"CEC-W03-SETUP\x01")
                && binding[46..78] == owner
                && owner == fixture::public_owner(&self.root, 1)?,
            "W03_S08_Q_ACTUAL_BINDING",
        )?;
        let allocation = ck(
            catalog.lookup_request(fixture::allocation_request(&self.root, 1)?),
            "W03_S08_Q_ALLOCATION",
        )?
        .ok_or("W03_S08_Q_ALLOCATION")?
        .clone();
        let c = self.genesis.ledger().context();
        let intended = IntendedCapture {
            personal: None,
            current: None,
            catalog: ck(catalog.identity(), "W03_S08_Q_CATALOG_IDENTITY")?,
            accounts: vec![AccountExpectation {
                allocation,
                account: row.clone(),
                expected: crate::pndr_recovery_kit::ExpectedKitAccount {
                    owner,
                    network: c.network,
                    config: c.config,
                    profile: c.profile,
                    genesis: self.genesis.ledger().genesis_hash(),
                    association: binding[14..46]
                        .try_into()
                        .map_err(|_| "W03_S08_Q_ASSOCIATION")?,
                },
                trust,
                kit_digest: Sha256::digest(read(
                    &directory.join("original-kit"),
                    package::MAX_KIT,
                )?)
                .into(),
                card_digest: Sha256::digest(&card).into(),
            }],
        };
        save(
            &base.join("intended.json"),
            &package::records::IntendedRecord::new(&intended),
        )?;
        let checkpoint = base.join("catalog-checkpoint");
        ck(catalog.checkpoint(&checkpoint), "W03_S08_Q_CHECKPOINT")?;
        let factors = [FactorFiles {
            path: row.path,
            directory,
        }];
        let guard = ck(
            CaptureGuard::acquire(&catalog, &factors),
            "W03_S08_Q_CAPTURE_GUARD",
        )?;
        let checker_path = self.root.join("recovery-checks/q-capture");
        new_dir(&self.root.join("recovery-checks"))?;
        new_dir(&checker_path)?;
        let archive = self.role("archive")?;
        let checker = OfflineChecker {
            worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
            workspace: checker_path,
        };
        let captured = ck(
            package::capture(
                Zeroizing::new(input[..32].try_into().map_err(|_| "W03_S08_Q_ROOT")?),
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
            "W03_S08_Q_CAPTURE",
        )?;
        let approval = captured.preview().clone();
        save(
            &base.join("approval.json"),
            &package::records::ApprovalRecord::new(&approval),
        )?;
        let saved = ck(
            package::export_saved(
                &captured,
                &approval,
                &identity.to_public(),
                &identity,
                &intended,
                &checker,
                &base.join("package"),
                &guard,
            ),
            "W03_S08_Q_EXPORT_SAVED_READBACK",
        )?;
        // Saved readback is complete. Normal setup query reacquires its own
        // exclusive lease; do not recursively acquire the capture's lease.
        drop(guard);
        self.w03_s08_ready(
            &catalog,
            &root,
            scope,
            &intended.accounts[0].allocation,
            &saved,
        )?;
        save(
            &self.root.join("results/w03-s08-q-package.json"),
            &json!({"status":"PASS","physical_role":"Q","derivation_index":0,"accounts":1,
            "owner":hex::encode(owner),"catalog_path":fixture::catalog_path(&self.root,1)?,"package":base.join("package"),
            "opening_identity_retained_separately":true,"saved_file_checked":true,"restore_or_fence":false,
            "content_digest":hex::encode(saved.package().summary().content_digest)}),
        )
    }
    fn w03_s08_ready(
        &self,
        catalog: &Catalog,
        root: &RootSecret,
        scope: Scope,
        allocation: &cec_wallet_catalog::Receipt,
        saved: &CheckedSavedRecovery,
    ) -> Check<crate::wallet_replacement::ReadyReplacement> {
        let c = self.genesis.ledger().context();
        let context = crate::wallet_accounts::AccountContext {
            network: c.network,
            configuration: c.config,
            profile: c.profile,
            genesis: self.genesis.ledger().genesis_hash(),
        };
        let assessment = fixture::assessment(&self.root, Some(context))?;
        let prepared = ck(
            crate::wallet_replacement::PreparedReplacement::authenticate_existing(
                &assessment,
                catalog,
                root,
                scope,
                allocation,
                fixture::public_owner(&self.root, 1)?,
                &fixture::catalog_path(&self.root, 1)?.join("replacement-preparation.json"),
            ),
            "W03_S08_Q_PREPARED_ASSOCIATION",
        )?;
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
        let settings: ServiceSettings = ck(
            serde_json::from_value(self.settings_value(1, false, true)?),
            "W03_S08_Q_SETTINGS",
        )?;
        ck(
            prepared.ready(
                catalog,
                &self.w03_binding(1),
                &self.request(1),
                &env,
                Some(&settings),
                saved,
            ),
            "W03_S08_Q_READY_WITH_SAVED_RECOVERY",
        )
    }
    /// Reauthenticate the saved Q package without another capture or restore.
    /// This is retained-data validation; the ordinary actor owns live authority.
    fn w03_s08_with_ready<T>(
        &self,
        tag: &str,
        action: impl FnOnce(crate::wallet_replacement::ReadyReplacement) -> Check<T>,
    ) -> Check<T> {
        fixture::with_selected(&self.root, 1, false, |catalog, _| {
            let base = custody()?.join("replacement");
            let encoded = Zeroizing::new(read(&custody()?.join("keys/package-age-identity"), 256)?);
            let identity = ck(
                Identity::from_str(
                    ck(std::str::from_utf8(&encoded), "W03_S08_IDENTITY_UTF8")?.trim(),
                ),
                "W03_S08_IDENTITY",
            )?;
            let intended: package::records::IntendedRecord = ck(
                serde_json::from_slice(&read(&base.join("intended.json"), 1_048_576)?),
                "W03_S08_INTENDED_RECORD",
            )?;
            let intended = ck(intended.intended(), "W03_S08_INTENDED")?;
            let approval: package::records::ApprovalRecord = ck(
                serde_json::from_slice(&read(&base.join("approval.json"), 1_048_576)?),
                "W03_S08_PACKAGE_APPROVAL",
            )?;
            let approval = ck(approval.approval(), "W03_S08_PACKAGE_APPROVAL")?;
            need(
                intended.accounts.len() == 1
                    && intended.accounts[0].account.path.account_index == 0,
                "W03_S08_Q_PACKAGE_SCOPE",
            )?;
            let factors = [FactorFiles {
                path: intended.accounts[0].account.path,
                directory: self.owner(1),
            }];
            let guard = ck(
                CaptureGuard::acquire(catalog, &factors),
                "W03_S08_Q_RECHECK_GUARD",
            )?;
            let workspace = self.root.join("recovery-checks").join(tag);
            new_dir(&workspace)?;
            let archive = self.role("archive")?;
            let checker = OfflineChecker {
                worker: ArchiveWorkerPin {
                    path: archive.path,
                    sha256: hash(&archive.sha256_hex)?,
                },
                workspace,
            };
            let saved = ck(
                package::check_saved(
                    &base.join("package"),
                    &identity,
                    &intended,
                    &approval,
                    &checker,
                    &guard,
                ),
                "W03_S08_Q_SAVED_RECHECK",
            )?;
            drop(guard);
            let input = ck(
                setup::read(&fixture::input_path(&self.root, 1)?, 160),
                "W03_S08_Q_INPUT",
            )?;
            need(input.len() == 160, "W03_S08_Q_INPUT_LENGTH")?;
            let root =
                RootSecret::from_bytes(input[..32].try_into().map_err(|_| "W03_S08_Q_ROOT")?);
            let scope = Scope {
                wallet_id: input[64..96].try_into().map_err(|_| "W03_S08_Q_SCOPE")?,
                root_ref: input[96..128].try_into().map_err(|_| "W03_S08_Q_SCOPE")?,
            };
            action(self.w03_s08_ready(
                catalog,
                &root,
                scope,
                &intended.accounts[0].allocation,
                &saved,
            )?)
        })
    }
    fn w03_s08_approved(
        &self,
        quote: api::Quote,
        approved_at: u64,
        tag: &str,
    ) -> Check<crate::wallet_replacement::ApprovedPayment> {
        let legs = quote.payments();
        need(
            exact_terms(
                0,
                1,
                &legs.iter().map(|l| l.amount).collect::<Vec<_>>(),
                quote.fee,
            ) && legs.iter().map(|l| l.asset_hex.clone()).collect::<Vec<_>>()
                == [[0; 32], [1; 32]].map(hex::encode),
            "W03_S08_EXACT_SEPARATE_APPROVAL",
        )?;
        let c = self.genesis.ledger().context();
        let context = crate::wallet_accounts::AccountContext {
            network: c.network,
            configuration: c.config,
            profile: c.profile,
            genesis: self.genesis.ledger().genesis_hash(),
        };
        let assessment = fixture::assessment(&self.root, Some(context))?;
        self.w03_s08_with_ready(tag, |ready| {
            let (q_root, q_card) = self.card(1, false)?;
            let receiving = ck(
                cec_crypto::pndr_nd1::Context::new(
                    c.network,
                    c.config,
                    c.profile,
                    context.genesis,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                    1,
                    1,
                ),
                "W03_S08_Q_CONTACT_CONTEXT",
            )?;
            let destination = ck(
                ready.verify_contact(&q_card, hash(&q_root)?, &receiving, approved_at),
                "W03_S08_Q_CONTACT_OWNER",
            )?;
            let (p_root, p_card) = self.card(0, true)?;
            let sending = ck(
                cec_crypto::pndr_nd1::Context::new(
                    c.network,
                    c.config,
                    c.profile,
                    context.genesis,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                    2,
                    1,
                ),
                "W03_S08_P_CONTACT_CONTEXT",
            )?;
            let source = ck(
                assessment
                    .source()
                    .verify_contact(&p_card, hash(&p_root)?, &sending, approved_at),
                "W03_S08_SOURCE_CHANGE_OWNER",
            )?;
            let explicit = quote.clone();
            ck(
                destination.approve(&assessment, &source, quote, &explicit),
                "W03_S08_APPROVE_BOUND_WHOLE_QUOTE",
            )
        })
    }
    pub(super) fn w03_s08_retain(
        &self,
        client: &RuntimeClient,
        command: String,
        quote: api::Quote,
    ) -> Check<crate::wallet_replacement::RetainedReplacementPayment> {
        let now = ck(
            self.services(&self.config(0, 1, true)?)?.trusted_now(),
            "W03_S08_APPROVAL_CLOCK",
        )?;
        // The owner authorized exactly these two 37-atom legs and fee1. Retain
        // that independent approval and time before any financial dispatch.
        let approved = self.w03_s08_approved(quote.clone(), now, "q-approval-check")?;
        save(
            &self.root.join("requests/replacement-explicit-quote.json"),
            &json!({"quote":quote,"approved_at":now,"command":command}),
        )?;
        ck(approved.retain(client, command), "W03_S08_RETAIN_APPROVED")
    }
    pub(super) fn w03_s08_load(
        &self,
        client: &RuntimeClient,
        local_id: &str,
    ) -> Check<crate::wallet_replacement::RetainedReplacementPayment> {
        let saved = record(&self.root.join("requests/replacement-explicit-quote.json"))?;
        need(
            saved["command"] == local_id,
            "W03_S08_REOPEN_ORIGINAL_COMMAND",
        )?;
        let quote: api::Quote = ck(
            serde_json::from_value(saved["quote"].clone()),
            "W03_S08_ORIGINAL_QUOTE",
        )?;
        let approved = self.w03_s08_approved(
            quote,
            saved["approved_at"]
                .as_u64()
                .ok_or("W03_S08_ORIGINAL_APPROVAL_TIME")?,
            "q-reopened-check",
        )?;
        ck(
            approved.load(client, local_id),
            "W03_S08_LOAD_APPROVED_EXACT_ORIGINAL",
        )
    }
    fn w03_s08_initial(&self, target: u64) -> Check {
        self.w03_s08_scope()?;
        for (n, amounts) in [(0, [1000u128, 700, 900]), (1, [30, 0, 0])] {
            let label = format!("w03-s08-initial-{n}");
            self.snapshot(n, target, &label)?;
            let row = record(&self.root.join(format!("{label}-snapshot.json")))?;
            need(
                row["payment_count"] == 0,
                "W03_S08_PREPARATION_ZERO_PAYMENT_EFFECTS",
            )?;
            for (asset, expected) in [[0; 32], [1; 32], [2; 32]].into_iter().zip(amounts) {
                need(
                    row["balances"][hex::encode(asset)]
                        .as_str()
                        .unwrap_or("0")
                        .parse::<u128>()
                        .ok()
                        == Some(expected),
                    "W03_S08_SYNTHETIC_GENESIS_NOT_MIGRATION",
                )?;
            }
        }
        let origin = u64::from_be_bytes(
            read(&self.root.join("funding-origin"), 8)?
                .try_into()
                .map_err(|_| "W03_S08_FUNDING_ORIGIN")?,
        );
        let horizon = origin
            .checked_add(604800)
            .ok_or("W03_S08_FUNDING_OVERFLOW")?;
        let now = ck(
            self.services(&self.config(0, target, false)?)?
                .trusted_now(),
            "W03_S08_CURRENT_CLOCK",
        )?;
        need(
            origin > 0 && origin <= now && self.until()? == horizon - 1 && now < horizon - 86400,
            "W03_S08_ACTUAL_REMAINING_PROVIDER_AUTHORITY",
        )?;
        need(
            !self
                .root
                .join("requests/replacement-approval.json")
                .exists(),
            "W03_S08_PREPARATION_NO_CONFIRM",
        )?;
        save(
            &self.root.join("results/w03-s08-preparation.json"),
            &json!({"status":"PASS","financial_dispatches":0,"payment_effects":0,
            "baseline_funding":"synthetic genesis allocation","unselected_token_02":"900","bond_responsibilities_retained":true,
            "funding_origin":origin,"observed_now":now,"funded_until":horizon-1,"monetary_admission_until":horizon-86400,
            "funded_seconds":604800,"monetary_admission_margin_seconds":86400,"maximum_native_height":4096,
            "whole_wallet_complete":false,"root_response":"partial"}),
        )
    }
    fn w03_s08_accounting(&self, target: u64) -> Check {
        self.w03_s08_scope()?;
        let retained = record(&self.root.join("results/replacement-reopened-retained.json"))?;
        need(
            retained
                == record(
                    &self
                        .root
                        .join("results/replacement-uncertain-retained.json"),
                )?,
            "W03_S08_EXACT_CANDIDATE_PROOF_INPUTS",
        )?;
        let tx = hash(
            retained["transaction"]
                .as_str()
                .ok_or("W03_S08_TRANSACTION")?,
        )?;
        let mut current = self.published(0, &self.config(0, target, false)?)?;
        need(
            current.view.height() == target && current.view.payment_count() == 1,
            "W03_S08_EXACT_ONE_PAYMENT",
        )?;
        let descriptor = self.genesis.ledger().descriptor();
        let verifier = ck(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts(),
            ),
            "W03_S08_VERIFIER",
        )?;
        let payment = ck(current.view.payment(0), "W03_S08_AUTHENTICATED_PAYMENT")?;
        let checked = ck(verifier.verify(&payment.payment), "W03_S08_REAL_PROOF")?;
        need(
            payment.tx == tx
                && checked.identity() == tx
                && checked.body().fee == 1
                && matches!(&checked.body().kind, cec_nam::operation::Kind::Transfer)
                && payment.height < target
                && ck(current.view.applied(&tx), "W03_S08_APPLIED")?
                    == Some((payment.height, payment.index)),
            "W03_S08_SIGNED_INCLUSION_SUCCESSOR",
        )?;
        let mut actual = checked
            .body()
            .nullifiers
            .iter()
            .map(|n| hex::encode(n.bytes()))
            .collect::<Vec<_>>();
        actual.sort();
        let mut intended = retained["inputs"]
            .as_array()
            .ok_or("W03_S08_INPUTS")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "W03_S08_INPUT".to_owned())
            })
            .collect::<Check<Vec<_>>>()?;
        intended.sort();
        need(actual == intended, "W03_S08_PROOF_INPUT_JOIN")?;
        for input in &actual {
            need(
                ck(current.view.spend(&hash(input)?), "W03_S08_INPUT_SPENT")? == Some(tx),
                "W03_S08_ORIGINAL_INPUTS_SPENT",
            )?;
        }
        let state_hash = hex::encode(current.view.state_hash());
        let holding = ck(current.view.collected_fees(), "W03_S08_FEE_HOLDING")?;
        let staking = ck(current.view.staking(), "W03_S08_STAKING")?.ok_or("W03_S08_STAKING")?;
        need(
            staking.height() == target
                && holding.checked_add(staking.funded_fee_atoms()) == Some(1),
            "W03_S08_FEE_DISPOSITION_NOT_CUMULATIVE_HOLDING",
        )?;
        // Genesis responsibilities remain outside the ordinary-note result.
        let partition = self.genesis.ledger().descriptor().nam_genesis().partition();
        let mut bonds = Vec::new();
        for entitlement in partition.entitlements() {
            let live = ck(
                staking.entitlement(entitlement.identity),
                "W03_S08_RETAINED_BOND",
            )?;
            need(
                live == entitlement && !live.consumed && !staking.source_consumed(live.identity),
                "W03_S08_NO_BOND_MIGRATION",
            )?;
            bonds.push(json!({"identity":hex::encode(live.identity),"owner":hex::encode(live.owner.bytes()),"amount":live.amount.to_string(),"role":match live.role {cec_nam::genesis_partition::Role::SelfBond=>"self_bond",cec_nam::genesis_partition::Role::Delegation=>"delegation"},"consumed":live.consumed}));
        }
        need(!bonds.is_empty(), "W03_S08_KNOWN_BONDS_REMAIN")?;
        need(
            ck(current.wallet.nam_owner(), "W03_S08_P_NATIVE_OWNER")?.bytes()
                == fixture::public_owner(&self.root, 0)?,
            "W03_S08_P_EXPECTED_OWNER",
        )?;
        self.snapshot_with_owner(0, target, "w03-s08-final-0", &mut current)?;
        let client = ck(
            RuntimeClient::open(
                &self.root.join("owner-0.sock"),
                &self.owner(0).join("client"),
            ),
            "W03_S08_ORIGINAL_CLIENT_DATA",
        )?;
        let approval = record(&self.root.join("requests/replacement-approval.json"))?;
        let original = self.w03_s08_load(
            &client,
            approval["local_request_id"]
                .as_str()
                .ok_or("W03_S08_ORIGINAL_REQUEST_ID")?,
        )?;
        need(
            Some(original.original().request_sha256_hex()) == approval["request_sha256"].as_str(),
            "W03_S08_RECEIPT_ORIGINAL_REQUEST",
        )?;
        let original_identity = ck(
            original.authenticate_original_parts(&mut current.wallet),
            "W03_S08_AUTHENTICATED_ORIGINAL_IDENTITY",
        )?;
        need(
            original_identity.transaction() == tx,
            "W03_S08_ORIGINAL_OUTBOX_TRANSACTION_JOIN",
        )?;
        drop(current);
        let first_query = record(&self.root.join("results/replacement-first-query.json"))?;
        let operation: api::ActivityItem = ck(
            serde_json::from_value(first_query["operation"].clone()),
            "W03_S08_ORIGINAL_ACTIVITY",
        )?;
        let context = self.w03_binding(0).context;
        let assessment = fixture::assessment(&self.root, Some(context))?;
        let mut verified_receipt = None;
        let mut accounts = Vec::new();
        for (n, amounts) in [(0, [962u128, 663, 900]), (1, [67, 37, 0])] {
            let label = format!("w03-s08-final-{n}");
            if n == 1 {
                // Readiness authenticates setup using its normal opener before
                // this one common-cut financial owner acquires the wallet.
                let ready = self.w03_s08_with_ready("q-receipt-check", Ok)?;
                let mut recipient = self.published(n, &self.config(n, target, false)?)?;
                need(
                    ck(recipient.wallet.nam_owner(), "W03_S08_Q_NATIVE_OWNER")?.bytes()
                        == fixture::public_owner(&self.root, 1)?,
                    "W03_S08_Q_EXPECTED_OWNER",
                )?;
                (|| -> Check {
                    let mut progress = crate::wallet_replacement::Progress::declared(&assessment);
                    ck(progress.mark_ready(&ready), "W03_S08_PROJECT_READY")?;
                    ck(
                        progress.project_operation(
                            &original,
                            &api::Response::Operation {
                                operation: operation.clone(),
                            },
                        ),
                        "W03_S08_PROJECT_ORIGINAL",
                    )?;
                    let receipt = ck(
                        original.verify_received_parts(
                            &ready,
                            &mut recipient.wallet,
                            &mut recipient.view,
                            &original_identity,
                            &cec_crypto::NativeCrypto::new(),
                        ),
                        "W03_S08_AUTHENTICATED_RECEIPT_SCOPE",
                    )?;
                    need(
                        receipt.cut().height == target
                            && hex::encode(receipt.cut().state_hash) == state_hash
                            && receipt.transaction() == tx
                            && receipt.inclusion_height() == payment.height,
                        "W03_S08_RECEIPT_COMMON_CUT",
                    )?;
                    ck(
                        progress.record_verified_receipt(receipt),
                        "W03_S08_PROJECT_VERIFIED_RECEIPT",
                    )?;
                    need(
                        progress.selected_receipt_verified()
                            && !progress.whole_wallet_complete()
                            && !progress.whole_root_complete(),
                        "W03_S08_SCOPED_PROGRESS_ONLY",
                    )?;
                    let receipt = progress
                        .verified_receipt()
                        .ok_or("W03_S08_VERIFIED_RECEIPT_REQUIRED")?;
                    verified_receipt = Some(
                        json!({"selected_ordinary_scope_verified":progress.selected_receipt_verified(),
                        "scope":receipt.scope(),"path":{"version":receipt.path().version.as_u16(),"network_namespace":hex::encode(receipt.path().network_namespace),"account_index":receipt.path().account_index,"purpose":receipt.path().purpose.as_u16()},"owner":hex::encode(receipt.owner()),
                        "transaction":hex::encode(receipt.transaction()),"inclusion_height":receipt.inclusion_height(),
                        "cut":{"height":receipt.cut().height,"state_hash":hex::encode(receipt.cut().state_hash),"native_block":hex::encode(receipt.cut().native_block)},
                        "amounts":receipt.amounts().iter().map(|a|json!({"asset":hex::encode(a.asset()),"amount":a.amount().to_string()})).collect::<Vec<_>>(),
                        "fee":receipt.payment_fee(),"financial":progress.financial,"delivery":progress.delivery,
                        "protection":progress.protection,"freshness":progress.freshness,
                        "operation_projection_source":"retained exact original accepted query DATA",
                        "unresolved_obligations":progress.unresolved.len(),"whole_wallet_complete":progress.whole_wallet_complete(),"whole_root_complete":progress.whole_root_complete()}),
                    );
                    Ok(())
                })()?;
                self.snapshot_with_owner(n, target, &label, &mut recipient)?;
            }
            fixture::with_selected(&self.root, n, false, |catalog, _| {
                let rows = ck(catalog.accounts(), "W03_S08_FINAL_CATALOG")?;
                need(
                    rows.len() == 1 && !rows[0].archived,
                    "W03_S08_NO_AUTOMATIC_ARCHIVE",
                )
            })?;
            let row = record(&self.root.join(format!("{label}-snapshot.json")))?;
            need(
                row["height"] == target && row["state_hash"] == state_hash,
                "W03_S08_COMMON_AUTHENTICATED_CUT",
            )?;
            for (asset, expected) in [[0; 32], [1; 32], [2; 32]].into_iter().zip(amounts) {
                need(
                    row["balances"][hex::encode(asset)]
                        .as_str()
                        .unwrap_or("0")
                        .parse::<u128>()
                        .ok()
                        == Some(expected),
                    "W03_S08_EXACT_FINAL_BALANCE",
                )?;
            }
            let notes = row["notes"].as_array().ok_or("W03_S08_NOTES")?;
            let outputs = notes
                .iter()
                .filter(|note| note["origin"] == retained["transaction"])
                .collect::<Vec<_>>();
            need(
                outputs.len() == 2
                    && outputs
                        .iter()
                        .all(|note| note["eligible"] == true && note["spent"] == false),
                "W03_S08_RECIPIENT_AND_CHANGE_ELIGIBLE",
            )?;
            let expected = if n == 0 { [962u64, 663] } else { [37, 37] };
            for (asset, amount) in [[0; 32], [1; 32]].into_iter().zip(expected) {
                let matches = outputs
                    .iter()
                    .filter(|note| {
                        note["asset"] == hex::encode(asset) && note["amount"] == amount.to_string()
                    })
                    .collect::<Vec<_>>();
                need(matches.len() == 1, "W03_S08_EXACT_OUTPUT_ASSET_AMOUNT")?;
                let note = matches[0];
                let out = retained["outputs"]
                    .as_array()
                    .ok_or("W03_S08_OUTBOX")?
                    .iter()
                    .find(|o| o["index"] == note["index"] && o["commitment"] == note["commitment"])
                    .ok_or("W03_S08_OUTPUT_COMMITMENT_POSITION_JOIN")?;
                need(
                    out["asset"] == note["asset"] && out["amount"] == note["amount"],
                    "W03_S08_OUTPUT_JOIN",
                )?;
            }
            accounts.push(row);
        }
        let verified_receipt = verified_receipt.ok_or("W03_S08_AUTHENTICATED_RECEIPT_MISSING")?;
        let selected_verified = verified_receipt["selected_ordinary_scope_verified"] == true;
        save(
            &self.root.join("results/w03-s08-accounting.json"),
            &json!({"status":"PASS","transaction":hex::encode(tx),"inclusion_height":payment.height,
            "verified_cut":target,"signed_successor":target,"state_hash":state_hash,"unique_payments":1,"proof_derived_cec_fees":1,
            "current_cec_fee_holding":holding,"funded_cec_fees":staking.funded_fee_atoms(),"original_inputs":actual,"accounts":accounts,
            "retained_bonds":bonds,"selected_ordinary_scope_verified":selected_verified,"verified_receipt":verified_receipt,"root_response":"partial","whole_wallet_complete":false,
            "unresolved":["remaining P ordinary balances and token02","genesis bonds/reserves","old receiving arrangements","independent recovery factors","unassessed namespaces and other responsibilities"],"source_archived":false}),
        )
    }
}

#[test]
fn exact_s08_terms() {
    assert!(exact_terms(0, 1, &[37, 37], 1));
    for (p, q, a, f) in [
        (1, 0, [37, 37], 1),
        (0, 1, [37, 36], 1),
        (0, 1, [37, 37], 2),
    ] {
        assert!(!exact_terms(p, q, &a, f));
    }
    let root = Path::new(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0]);
    assert!(fixture::exact_root(root));
    assert!(!fixture::exact_root(&root.parent().unwrap().join("r2")));
    assert_eq!(fixture::derivation_index(root, 1).unwrap(), 0);
    assert_ne!(
        fixture::input_path(root, 0).unwrap(),
        fixture::input_path(root, 1).unwrap()
    );
    assert_ne!(
        fixture::catalog_path(root, 0).unwrap(),
        fixture::catalog_path(root, 1).unwrap()
    );
}
#[test]
fn compiled_profile() {
    let monetary = cec_nam::proof::Artifacts::derive().expect("COMPILED_MONETARY_PROFILE");
    println!(
        "W03_S08_COMPILED_PROFILE capacity={} dpos={} monetary={} monetary_source={}",
        hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),
        hex::encode(cec_nam::dpos::Artifacts::profile()),
        hex::encode(monetary.identity()),
        hex::encode(monetary.source_identity())
    );
}
#[test]
#[ignore = "single authorized fresh S08 r1 controller and authenticated native services required"]
fn native_w03_s08_phase() {
    let result = (|| -> Check {
        if let Some(raw) = std::env::var_os("CEC_NAM_NATIVE_READY_FD") {
            native_ready_fd_cloexec(
                raw.to_str()
                    .ok_or("W03_S08_READY_FD")?
                    .parse()
                    .map_err(|_| "W03_S08_READY_FD")?,
            )?;
        }
        let root = PathBuf::from(std::env::var_os("CEC_DPOS_S06_ROOT").ok_or("W03_S08_ROOT")?);
        need(
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS
                .iter()
                .any(|r| root == Path::new(r)),
            "W03_S08_EXACT_R1",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_DPOS_S06_PHASE").map_err(|_| "W03_S08_PHASE")?;
        let _scope = cec_abci::pndr_transport::request_deadline_scope(fees::phase_deadline()?);
        if phase == "identity" {
            return dpos_s06::identity(&root);
        }
        let run = Run::load()?;
        run.w03_s08_scope()?;
        let target = std::env::var("CEC_DPOS_S06_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "W03_S08_HEIGHT")?;
        match phase.as_str() {
            "w03-s08-profile" => run.w03_s08_profile(),
            "create-p" => run.w03_staged_create(0),
            "protect-p" => run.w03_staged_protect(0),
            "create-q" => run.w03_staged_create(1),
            "protect-q-package" => run
                .w03_staged_protect(1)
                .and_then(|()| run.w03_s08_q_package()),
            "initial" => run.w03_s08_initial(target),
            "payment-cut" => run.selected_mixed_payment("replacement", target, true, false),
            "payment-query" => run.selected_mixed_payment("replacement", target, false, true),
            "intake-p" => run.observe_actor(0, target, "w03-s08-intake-p"),
            "intake-q" => run.observe_actor(1, target, "w03-s08-intake-q"),
            "accounting" => run.w03_s08_accounting(target),
            _ => Err("W03_S08_PHASE_SCOPE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("W03_S08_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "W03_S08_PHASE_FAILED");
    println!("W03_S08_PHASE_PASS");
}
