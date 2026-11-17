//! Exact R3 manual release of the already proved and initially protected Claim.
//! Selection supplies scope, never replacement money, proof, clocks or consent.
use super::*;
use serde_json::{Value, json};

const CLAIM: &str = "8a5cbf94f599df1c70838bfba9640856";
const REQUEST: &str = "b09fc496455cf95d4ec8683ba37912ca9f0d10d41808fcd9fb0f9145d9aa291c";
const CANDIDATE: &str = "8d126f27a5eb0dbfc0c50d50fd39307dd42c7db4434b55c3bf71f3133d22f111";
const STANDING: &str = "6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82";

pub(super) struct S18Continuation {
    pin: PinnedFile,
    selected: Value,
    deadline: Instant,
    work_ns: u64,
    context: [Id; 4],
    used: bool,
}

fn parse(raw: &[u8]) -> Result<Value> {
    cec_core::cj::parse_unique(raw, 2 * 1024 * 1024).map_err(|_| WalletError::Artifact)
}
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    crate::secret_store::read_private(path, maximum).map_err(|_| WalletError::Artifact)
}
fn sha(value: &Value) -> Result<&str> {
    let text = value.as_str().ok_or(WalletError::Artifact)?;
    require(
        text.len() == 64 && full_id(text).is_ok() && text.bytes().all(|b| !b.is_ascii_uppercase()),
    )?;
    Ok(text)
}
fn verified_claim_candidate(
    verifier: &cec_nam::proof::Verifier,
    raw: &[u8],
    expected: Id,
) -> Result<cec_nam::operation::Candidate> {
    let checked = verifier.verify(raw).map_err(|_| WalletError::Crypto)?;
    let candidate =
        cec_nam::operation::Candidate::decode(raw).map_err(|_| WalletError::Artifact)?;
    let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
        return Err(WalletError::RecoveryGuarded);
    };
    let statement =
        cec_nam::swap::Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
    require(
        checked.identity() == expected
            && candidate.identity().map_err(|_| WalletError::Artifact)? == expected
            && !candidate.proof.is_empty()
            && candidate.body.fee == 1
            && statement.branch == cec_nam::swap::Branch::Claim,
    )?;
    Ok(candidate)
}
fn checked_selection(path: &Path, pin: &str, selected: &Value) -> Result<u64> {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root);
    sha(&json!(pin))?;
    let sequence = selected["sequence"]
        .as_u64()
        .filter(|n| *n >= 27)
        .ok_or(WalletError::Artifact)?;
    require(
        path.as_os_str()
            == root
                .join(format!(
                    "live-continuations/selection-{sequence:04}-{}.json",
                    &pin[..16]
                ))
                .as_os_str()
            && selected["schema"] == "cec-swaps-s18-r3-funded-continuation-v1"
            && selected["root"] == json!(root)
            && selected["stage"] == "accepted-native-claim-uncertain-before-payout"
            && selected["authorization_sha256"] == STANDING
            && selected["native_claim"]["command_id_hex"] == CLAIM
            && selected["native_claim"]["local_request_id"] == CLAIM
            && selected["native_claim"]["command_request_sha256"] == REQUEST
            && selected["native_claim"]["original_label"] == "native-claim"
            && selected["native_candidate"]
                == json!({"source_result":"resident-1/results/000055.json","transaction_id_hex":CANDIDATE}),
    )?;
    for (field, path) in [
        ("review", "requests/native-claim-review.json"),
        ("request", "resident-1/inbox/000034.json"),
        ("accepted_result", "resident-1/results/000034.json"),
        ("observed_query", "resident-1/results/000035.json"),
        ("failed_query", "resident-1/results/000036.json"),
    ] {
        require(selected["native_claim"][field] == path)?;
        sha(&selected["retained"][path])?;
    }
    sha(&selected["retained"]["resident-1/results/000055.json"])?;
    Ok(sequence)
}

// This reuses the normal SDK reset/use checker. Only small independently pinned
// public scheduling records are read; wallet history is audited by its owner.
fn checked_schedule(pin: &PinnedFile, selected: &Value, sequence: u64) -> Result<u64> {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root);
    let parent_raw = read(&root.join("controller-parent.json"), 262144)?;
    let parent_sha = digest(&parent_raw);
    let parent = parse(&parent_raw)?;
    let grant = read(
        &root
            .parent()
            .ok_or(WalletError::Artifact)?
            .join("authority/standing-0001.json"),
        262144,
    )?;
    require(
        digest(&grant) == STANDING
            && parent["fresh_instance_authorization_sha256"] == STANDING
            && parent["schema"] == "cec-swaps-s18-parent-v1"
            && parent["root"] == json!(root)
            && parent["funded_journeys_max"] == 1
            && parent["maximum_handovers"] == 50
            && selected["parent_sha256"] == parent_sha
            && selected["retained"]["controller-parent.json"] == parent_sha,
    )?;
    let original_raw = read(&root.join("operational-windows/window-0001.json"), 65536)?;
    let original_sha = digest(&original_raw);
    let original = parse(&original_raw)?;
    let boot =
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| WalletError::Io)?;
    let start = original["started_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let work = original["work_deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let end = original["deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    require(
        original["schema"] == "cec-swaps-s18-r3-operational-window-v1"
            && original["root"] == json!(root)
            && original["authorization_sha256"] == STANDING
            && original["sequence"] == 1
            && original["first_combined_invocation"] == 21
            && original["budget_seconds"] == 28800
            && original["cleanup_reserve_seconds"] == 1800
            && original["boot_id"] == boot.trim()
            && parent["boot_id"] == boot.trim()
            && start.checked_add(28_800_000_000_000) == Some(end)
            && end.checked_sub(1_800_000_000_000) == Some(work)
            && parent["started_monotonic_ns"] == start
            && parent["work_deadline_monotonic_ns"] == work
            && parent["deadline_monotonic_ns"] == end
            && parent["fresh_attempt_authority"]["window_sha256"] == original_sha
            && selected["window_sha256"] == original_sha,
    )?;
    let reference = &selected["scheduling_window"];
    require(
        std::env::var_os("CEC_SWAPS_S18_SCHEDULING_WINDOW_PATH")
            .is_some_and(|path| reference["path"] == json!(PathBuf::from(path)))
            && std::env::var("CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256")
                .is_ok_and(|pin| reference["sha256"] == pin),
    )?;
    let used = parse(&read(
        &root.join(format!("live-uses/use-{sequence:04}.json")),
        65536,
    )?)?;
    let (_, _, (active_start, active_work, _)) =
        crate::pndr_owner_services::checked_s18_r3_scheduling_reset(
            root,
            &parent,
            &parent_sha,
            &original,
            &original_sha,
            boot.trim(),
            reference,
            &pin.path,
            &pin.sha256_hex,
            selected,
            &used,
            read,
        )?;
    let now = monotonic_ns()?;
    require(
        active_start <= now
            && now < active_work
            && used["admitted_monotonic_ns"]
                .as_u64()
                .is_some_and(|admitted| admitted <= now),
    )?;
    Ok(active_work)
}

impl S18Continuation {
    pub(super) fn load(config: &OwnerRuntimeConfig) -> Result<Self> {
        let owner = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.restored);
        let pin = config
            .swap_claim_continuation
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            config.owner_root.as_os_str() == owner.as_os_str()
                && config.wallet_directory.as_os_str()
                    == owner.join("reconstruction/restored").as_os_str()
                && config.restored_indexed_directory.as_ref()
                    == Some(&owner.join("reconstruction/restored/data"))
                && config.keyring_directory.as_os_str()
                    == owner.join("reconstruction/restored/keyring").as_os_str()
                && matches!(
                    config.open_mode,
                    crate::pndr_owner_runtime::OpenMode::Published
                )
                && local_release(&config.release)
                && config.swap_fund_continuation.is_none()
                && std::env::var_os("CEC_SWAPS_S18_OPERATION_SELECTION")
                    .is_some_and(|path| path == pin.path.as_os_str())
                && std::env::var("CEC_SWAPS_S18_OPERATION_SELECTION_SHA256")
                    .is_ok_and(|hash| hash == pin.sha256_hex),
        )?;
        let raw = pin
            .private_bytes(2 * 1024 * 1024)
            .map_err(|_| WalletError::Artifact)?;
        let selected = parse(&raw)?;
        let sequence = checked_selection(&pin.path, &pin.sha256_hex, &selected)?;
        let work_ns = checked_schedule(pin, &selected, sequence)?;
        let deadline = original_deadline(work_ns, monotonic_ns()?, Instant::now())?;
        let context = [
            full_id(&config.expected.network_hex)?,
            full_id(&config.expected.config_hex)?,
            full_id(&config.expected.profile_hex)?,
            full_id(&config.expected.genesis_hex)?,
        ];
        Ok(Self {
            pin: pin.clone(),
            selected,
            deadline,
            work_ns,
            context,
            used: false,
        })
    }
    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(super) fn effect_deadline(&self) -> Option<Instant> {
        self.used.then_some(self.deadline)
    }
    pub(super) fn allows(&self, command: &TypedRuntimeCommand) -> bool {
        match command {
            TypedRuntimeCommand::Status
            | TypedRuntimeCommand::Resume
            | TypedRuntimeCommand::Stop => true,
            TypedRuntimeCommand::CommandStatus { command_id }
            | TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Query { command_id },
            }
            | TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue { command_id },
            } => command_id == CLAIM,
            _ => false,
        }
    }
    pub(super) fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        trusted_now: u64,
    ) -> Result<()> {
        let checked_at = Instant::now();
        require(!self.used && Instant::now() < self.deadline && monotonic_ns()? < self.work_ns)?;
        let raw = self
            .pin
            .private_bytes(2 * 1024 * 1024)
            .map_err(|_| WalletError::Artifact)?;
        let selected = parse(&raw)?;
        require(selected == self.selected)?;
        let sequence = checked_selection(&self.pin.path, &self.pin.sha256_hex, &selected)?;
        require(checked_schedule(&self.pin, &selected, sequence)? == self.work_ns)?;
        let descriptor = view.network_descriptor();
        require(
            crate::pndr_owner_backend::s18_start_descriptor_admitted(descriptor)
                && self.context
                    == [
                        view.context().network,
                        view.context().config,
                        view.context().profile,
                        view.genesis_hash(),
                    ]
                && cec_core::pndr_swaps_s18_binding::route_for_binding(
                    &descriptor
                        .local_pndr_authorization()
                        .ok_or(WalletError::Network)?
                        .manifest()["pndr_binding"],
                )
                .map_err(|_| WalletError::Network)?
                    == cec_core::pndr_swaps_s18_binding::FRESH_R3
                && hex::encode(operation.command) == CLAIM
                && wallet
                    .store
                    .pndr_workflow_operation(&operation.command)?
                    .as_ref()
                    == Some(operation),
        )?;
        let context = crate::swap_owner::native_context(view)?;
        wallet.store.audit_swap_native_context(&context)?;
        let approval = operation.swap().ok_or(WalletError::RecoveryGuarded)?;
        require(approval.branch == 2 && approval.fee == 1)?;
        let trade = wallet.store.swap_trade(&approval.trade)?;
        let owner = wallet.nam_owner()?.bytes();
        let (approved, _) = trade.restore(&context, owner)?;
        require(
            trade.role == Role::ExternalContributor
                && trade.owner == owner
                && approved.intent().claim_owner.bytes() == owner
                && trusted_now < approved.timing().native_refund
                && view
                    .consensus_time()
                    .is_some_and(|time| time.before_second(approved.timing().native_refund)),
        )?;
        // The existing exposure gate decides whether first disclosure is still
        // private; this capability never renews the quote or reveal clock.
        let reveal_before =
            wallet.pndr_claim_reveal_deadline(view, operation.native_command, trusted_now)?;
        let financial_cut = reveal_before.map_or(approved.timing().native_refund, |reveal| {
            reveal.min(approved.timing().native_refund)
        });
        let financial_deadline = checked_at
            .checked_add(Duration::from_secs(
                financial_cut
                    .checked_sub(trusted_now)
                    .filter(|remaining| *remaining > 0)
                    .ok_or(WalletError::RecoveryGuarded)?,
            ))
            .ok_or(WalletError::Limit)?;
        self.deadline = self.deadline.min(financial_deadline);
        let outbox = wallet
            .store
            .pndr_outbox(&operation.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        require_retained_stage(
            true,
            wallet.pndr_owner_proof_dispatched(operation.native_command)?,
            wallet
                .store
                .pndr_workflow_initial_protection(&operation.native_command)?,
            wallet
                .store
                .pndr_frames(&operation.native_command)?
                .is_some(),
        )?;
        let candidate = verified_claim_candidate(
            &crate::wallet_v2::native_verifier(descriptor)?,
            &outbox.bytes,
            full_id(CANDIDATE)?,
        )?;
        require(
            outbox.command == operation.native_command
                && hex::encode(outbox.tx) == CANDIDATE
                && matches!(wallet.store.intent_state(&operation.native_command)?,Some(crate::wallet_store::IntentState::Proved{tx}) if tx == outbox.tx)
                && view
                    .applied(&outbox.tx)
                    .map_err(|_| WalletError::History)?
                    .is_none(),
        )?;
        let request = wallet
            .store
            .pndr_send_request(&operation.native_command)?
            .ok_or(WalletError::Artifact)?;
        let plan = request.swap.as_ref().ok_or(WalletError::Artifact)?;
        let intent = wallet.store.intent_data(&operation.native_command)?;
        wallet.store.check_swap_reservation(&intent, plan)?;
        plan.check_candidate(&trade, &intent, &candidate)?;
        require(plan.trade == approval.trade && plan.branch == 2 && plan.fee == 1)?;
        for nf in &intent.inputs {
            require(
                view.spend(nf).map_err(|_| WalletError::History)?.is_none()
                    && wallet
                        .store
                        .lock_data(nf)?
                        .is_some_and(|lock| lock.original == outbox.tx),
            )?;
        }
        require(
            view.spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_none(),
        )?;
        wallet.store.check_native_writable()?;
        wallet.store.check_joint_selection(view.selection_hash())?;
        require(
            Instant::now() < self.deadline
                && Instant::now() < financial_deadline
                && monotonic_ns()? < self.work_ns,
        )?;
        let marker = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.restored).join(format!(
            "swap-s18-original-release-{}.used",
            self.pin.sha256_hex
        ));
        consume_marker(&marker, self.pin.sha256_hex.as_bytes())?;
        self.used = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn selection() -> (Value, PinnedFile) {
        let mut selected = json!({"schema":"cec-swaps-s18-r3-funded-continuation-v1",
            "root":cec_core::pndr_swaps_s18_binding::FRESH_R3.root,"sequence":34,
            "stage":"accepted-native-claim-uncertain-before-payout","authorization_sha256":STANDING,
            "native_claim":{"command_id_hex":CLAIM,"local_request_id":CLAIM,
                "command_request_sha256":REQUEST,"original_label":"native-claim",
                "review":"requests/native-claim-review.json","request":"resident-1/inbox/000034.json",
                "accepted_result":"resident-1/results/000034.json","observed_query":"resident-1/results/000035.json",
                "failed_query":"resident-1/results/000036.json"},
            "native_candidate":{"source_result":"resident-1/results/000055.json","transaction_id_hex":CANDIDATE},
            "retained":{}});
        for path in [
            "requests/native-claim-review.json",
            "resident-1/inbox/000034.json",
            "resident-1/results/000034.json",
            "resident-1/results/000035.json",
            "resident-1/results/000036.json",
            "resident-1/results/000055.json",
        ] {
            selected["retained"][path] = json!("ab".repeat(32));
        }
        let pin = digest(&serde_json::to_vec(&selected).unwrap());
        let path = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root).join(format!(
            "live-continuations/selection-0034-{}.json",
            &pin[..16]
        ));
        (
            selected,
            PinnedFile {
                path,
                sha256_hex: pin,
            },
        )
    }
    #[test]
    fn s18_selected_release_closes_foreign_intents_and_control_scope() {
        let (selected, pin) = selection();
        assert_eq!(
            checked_selection(&pin.path, &pin.sha256_hex, &selected).unwrap(),
            34
        );
        for (field, value) in [
            (
                "root",
                json!(cec_core::pndr_swaps_s18_binding::PRIMARY.root),
            ),
            ("stage", json!("replace-claim")),
            ("sequence", json!(26)),
            ("authorization_sha256", json!("00".repeat(32))),
        ] {
            let mut foreign = selected.clone();
            foreign[field] = value;
            assert!(checked_selection(&pin.path, &pin.sha256_hex, &foreign).is_err());
        }
        for field in [
            "command_id_hex",
            "local_request_id",
            "command_request_sha256",
            "request",
        ] {
            let mut foreign = selected.clone();
            foreign["native_claim"][field] = json!("00".repeat(32));
            assert!(checked_selection(&pin.path, &pin.sha256_hex, &foreign).is_err());
        }
        let mut foreign = selected.clone();
        foreign["native_candidate"]["transaction_id_hex"] = json!("00".repeat(32));
        assert!(checked_selection(&pin.path, &pin.sha256_hex, &foreign).is_err());
        assert!(checked_selection(&pin.path.join("."), &pin.sha256_hex, &selected).is_err());
        assert!(checked_selection(&pin.path, &pin.sha256_hex.to_uppercase(), &selected).is_err());
        let mut cap = S18Continuation {
            pin,
            selected,
            deadline: Instant::now() + Duration::from_secs(1),
            work_ns: 1,
            context: [[1; 32]; 4],
            used: false,
        };
        for command in [
            TypedRuntimeCommand::Status,
            TypedRuntimeCommand::Resume,
            TypedRuntimeCommand::Stop,
            TypedRuntimeCommand::CommandStatus {
                command_id: CLAIM.into(),
            },
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue {
                    command_id: CLAIM.into(),
                },
            },
        ] {
            assert!(cap.allows(&command));
        }
        for command in [
            TypedRuntimeCommand::Pause,
            TypedRuntimeCommand::Sync,
            TypedRuntimeCommand::CommandStatus {
                command_id: "00".repeat(16),
            },
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::ProtectiveClaim {
                    admission: None,
                    command_id: CLAIM.into(),
                    trade_id_hex: "11".repeat(32),
                    fee: 1,
                },
            },
        ] {
            assert!(!cap.allows(&command));
        }
        assert!(cap.effect_deadline().is_none());
        cap.used = true;
        assert_eq!(cap.effect_deadline(), Some(cap.deadline));
    }

    #[test]
    #[ignore = "one genuine native Claim proof; component proof boundary only, no services or retained run state"]
    fn s18_selected_release_verifies_genuine_claim_proof_and_refuses_replacement() {
        use cec_nam::{
            note::{self, FieldBytes, Opening},
            operation::Context,
            proof::{Artifacts, NoteTree, SpendWitness},
            swap,
        };
        let artifacts = std::sync::Arc::new(Artifacts::derive().unwrap());
        let field = |n: u8| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            FieldBytes::new(bytes).unwrap().field()
        };
        let owner = |n| FieldBytes::from_field(note::owner(field(n)).unwrap());
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: artifacts.identity(),
            policy: [4; 32],
        };
        let escrow = swap::EscrowOpening::new(swap::NativeIntent {
            context: context.clone(),
            terms: [5; 32],
            nonce: [6; 32],
            asset: note::NATIVE,
            principal: 100,
            claim_owner: owner(22),
            refund_owner: owner(33),
            condition: Sha256::digest([77; 32]).into(),
            refund_after: 500,
            funding_fee_cap: 1,
            claim_fee_cap: 1,
            refund_fee_cap: 1,
            native_bindings: [8; 32],
            external_bindings: [9; 32],
        })
        .unwrap();
        let fee = Opening::new(note::NATIVE, 17, owner(44)).unwrap();
        let tree =
            NoteTree::new(&[escrow.commitment().unwrap(), fee.commitment().unwrap()]).unwrap();
        let prover =
            swap::Prover::new(swap::Artifacts::shared(artifacts.clone()).unwrap()).unwrap();
        let candidate = prover
            .resolve(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &escrow,
                swap::Branch::Claim,
                tree.membership(0).unwrap(),
                vec![SpendWitness::new(fee, field(44), tree.membership(1).unwrap()).unwrap()],
                &Opening::new(note::NATIVE, 100, owner(22)).unwrap(),
                &[Opening::new(note::NATIVE, 16, owner(44)).unwrap()],
                1,
                Some([77; 32]),
            )
            .unwrap();
        let raw = candidate.encode().unwrap();
        let verifier = cec_nam::proof::Verifier::new(context, artifacts)
            .unwrap()
            .with_swap_bindings([8; 32]);
        let tx = candidate.identity().unwrap();
        assert!(verified_claim_candidate(&verifier, &raw, tx).is_ok());
        assert!(verified_claim_candidate(&verifier, &raw, [0; 32]).is_err());
        let mut corrupt = raw;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(verified_claim_candidate(&verifier, &corrupt, tx).is_err());
        // Run-specific identity remains closed even for this genuine foreign proof.
        assert_ne!(hex::encode(tx), CANDIDATE);
    }
}
