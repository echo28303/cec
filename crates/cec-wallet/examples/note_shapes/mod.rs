//! Two fixed, private note recipes; lifecycle belongs to the external lab.
//! The reference execute() and its timing/censor/dependency rules are unchanged.
//! Extra initial/post checks are explicitly outside its payment timing path.
use super::*;
use cec_wallet::note_shapes::{ExpectedInput, InputOrigin};

const AUDIT_LIMIT: usize = 64 * 1024;
const OVERALL_SECONDS: u64 = 1000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workflow {
    Basic,
    Economic,
}
impl Workflow {
    fn name(self) -> &'static str {
        match self {
            Self::Basic => "two_payment_consolidation_split",
            Self::Economic => "six_payment_three_input_three_recipient_workflow",
        }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Genesis,
    Recipient(usize),
    Change(usize),
}
struct Step {
    sender: usize,
    recipient: usize,
    amount: u64,
    inputs: Vec<(u64, Source)>,
    change: u64,
    depends_on: Option<usize>,
}
fn step(
    sender: usize,
    recipient: usize,
    amount: u64,
    inputs: &[(u64, Source)],
    change: u64,
    depends_on: Option<usize>,
) -> Step {
    Step {
        sender,
        recipient,
        amount,
        inputs: inputs.to_vec(),
        change,
        depends_on,
    }
}
fn recipe(workflow: Workflow) -> Vec<Step> {
    use Source::{Change, Genesis, Recipient};
    // Roles 0/1 are a completely separate warmup pair. The following roles
    // are A/B/C (basic) or A/B/C/D/E/F (economic). Values never serialize.
    let mut steps = vec![step(0, 1, 2, &[(3, Genesis)], 0, None)];
    steps.push(step(2, 3, 10, &[(5, Genesis), (6, Genesis)], 0, None));
    match workflow {
        Workflow::Basic => steps.push(step(3, 4, 4, &[(10, Recipient(1))], 5, Some(1))),
        Workflow::Economic => {
            steps.push(step(2, 3, 6, &[(7, Genesis)], 0, None));
            // These multi-receipt/change edges cannot truthfully be encoded as
            // the parent's single-receipt, otherwise-empty depends_on rule.
            // Their exact private origins and strictly prior signed checkpoint
            // heights are checked after the unchanged sequential execution.
            steps.push(step(
                3,
                4,
                15,
                &[(10, Recipient(1)), (6, Recipient(2))],
                0,
                None,
            ));
            steps.push(step(4, 5, 4, &[(15, Recipient(3))], 10, Some(3)));
            steps.push(step(4, 6, 4, &[(10, Change(4))], 5, None));
            steps.push(step(4, 7, 4, &[(5, Change(5))], 0, None));
        }
    }
    steps
}
fn allocations(workflow: Workflow) -> Vec<Vec<u64>> {
    match workflow {
        Workflow::Basic => vec![vec![3], vec![], vec![5, 6], vec![], vec![]],
        Workflow::Economic => vec![
            vec![3],
            vec![],
            vec![5, 6, 7],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        ],
    }
}
fn terminal_balances(workflow: Workflow) -> Vec<u128> {
    match workflow {
        Workflow::Basic => vec![0, 2, 0, 5, 4],
        Workflow::Economic => vec![0, 2, 0, 0, 0, 4, 4, 4],
    }
}

fn recipe_roles(
    plan: &Plan,
    amounts: &[u64],
    fee: u64,
    workflow: Workflow,
) -> Result<Vec<PathBuf>> {
    let steps = recipe(workflow);
    require(
        plan.drain_seconds.is_none()
            && plan.actions.len() == steps.len()
            && amounts.len() == steps.len()
            && fee == 1,
        "NOTE_SHAPE_FIXED_RECIPE",
    )?;
    let mut roles: BTreeMap<usize, PathBuf> = BTreeMap::new();
    for (index, ((action, amount), step)) in
        plan.actions.iter().zip(amounts).zip(&steps).enumerate()
    {
        let expected_sample = if index == 0 {
            Sample::Warmup
        } else {
            Sample::Measured
        };
        require(
            action.sample == expected_sample
                && action.depends_on == step.depends_on
                && *amount == step.amount,
            "NOTE_SHAPE_FIXED_RECIPE",
        )?;
        for (role, path) in [
            (step.sender, &action.sender_config),
            (step.recipient, &action.recipient_config),
        ] {
            if let Some(previous) = roles.get(&role) {
                require(previous == path, "NOTE_SHAPE_ROLE_CHANGED")?;
            } else {
                roles.insert(role, path.clone());
            }
        }
    }
    require(
        roles.keys().copied().eq(0..allocations(workflow).len()),
        "NOTE_SHAPE_ROLE_CENSUS",
    )?;
    let roles: Vec<_> = roles.into_values().collect();
    require(
        roles.iter().collect::<BTreeSet<_>>().len() == roles.len(),
        "NOTE_SHAPE_ROLE_ALIAS",
    )?;
    Ok(roles)
}
fn bind_roles(run: &Run, workflow: Workflow) -> Result<Vec<PathBuf>> {
    let amounts: Vec<_> = run.requests.iter().map(PaymentRequest::amount).collect();
    let roles = recipe_roles(
        &run.plan,
        &amounts,
        run.genesis.ledger().payment_context().fee,
        workflow,
    )?;
    let private_directories: Vec<_> = roles
        .iter()
        .flat_map(|path| {
            let config = &run.configs[path];
            [&config.wallet_dir, &config.keyring_dir]
        })
        .collect();
    for (index, first) in private_directories.iter().enumerate() {
        for second in private_directories.iter().skip(index + 1) {
            require(
                !first.starts_with(second) && !second.starts_with(first),
                "NOTE_SHAPE_WALLET_ALIAS",
            )?;
        }
    }
    Ok(roles)
}

#[derive(Serialize)]
struct Audit {
    schema: &'static str,
    state: &'static str,
    failure_code: Option<&'static str>,
    workflow: &'static str,
    run_id: String,
    run_manifest_sha256: String,
    mode: &'static str,
    planned_measured_payments: usize,
    planned_warmup_payments: usize,
    initial_wallet_census_verified: bool,
    terminal_wallet_balances_verified: bool,
    measured_genesis_notes_consumed: Option<usize>,
    measured_final_recipient_wallets: Option<usize>,
    timing_scope: &'static str,
    clock: &'static str,
    precheck_started_ns: u64,
    precheck_finished_ns: Option<u64>,
    reference_driver_started_ns: Option<u64>,
    reference_driver_finished_ns: Option<u64>,
    postcheck_started_ns: Option<u64>,
    postcheck_finished_ns: Option<u64>,
    base_trace_sha256: Option<String>,
    source_sha256: BTreeMap<&'static str, String>,
    checks: Vec<Value>,
}
struct AuditWriter {
    path: PathBuf,
}
impl AuditWriter {
    fn new(run: &Run) -> Result<Self> {
        let path = run.plan.output_directory.with_extension("note-shapes");
        require(path != run.plan.output_directory, "NOTE_SHAPE_OUTPUT_ALIAS")?;
        inside(&run.plan.run_directory, &path, false)?;
        for config in run.configs.values() {
            for private in [
                &config.wallet_dir,
                &config.keyring_dir,
                &config.history_cache,
            ] {
                require(
                    !path.starts_with(private) && !private.starts_with(&path),
                    "NOTE_SHAPE_OUTPUT_PRIVATE_OVERLAP",
                )?;
            }
        }
        private_metadata(path.parent().ok_or(Failure("NOTE_SHAPE_OUTPUT"))?, true)?;
        checked(
            fs::DirBuilder::new().mode(0o700).create(&path),
            "NOTE_SHAPE_OUTPUT_MUST_BE_NEW",
        )?;
        Ok(Self { path })
    }
    fn save(&self, audit: &Audit) -> Result<()> {
        let bytes = checked(serde_json::to_vec_pretty(audit), "NOTE_SHAPE_SAFE_ENCODING")?;
        require(bytes.len() <= AUDIT_LIMIT, "NOTE_SHAPE_OUTPUT_LIMIT")?;
        let temporary = self.path.join("result.next");
        let mut file = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary),
            "NOTE_SHAPE_OUTPUT_IO",
        )?;
        checked(file.write_all(&bytes), "NOTE_SHAPE_OUTPUT_IO")?;
        checked(file.sync_all(), "NOTE_SHAPE_OUTPUT_IO")?;
        checked(
            fs::rename(&temporary, self.path.join("result.json")),
            "NOTE_SHAPE_OUTPUT_IO",
        )?;
        checked(
            File::open(&self.path).and_then(|file| file.sync_all()),
            "NOTE_SHAPE_OUTPUT_IO",
        )
    }
}
fn within_budget(origin: Instant) -> Result<()> {
    require(
        origin.elapsed() < Duration::from_secs(OVERALL_SECONDS),
        "NOTE_SHAPE_OBSERVATION_DEADLINE",
    )
}
fn stable_plan(path: &Path, expected: &str) -> Result<()> {
    require(
        sha(&read(path, MAX_PLAN, true)?) == expected,
        "NOTE_SHAPE_PLAN_CHANGED",
    )
}
fn initial(run: &Run, workflow: Workflow, origin: Instant) -> Result<()> {
    let roles = bind_roles(run, workflow)?;
    for (path, expected) in roles.iter().zip(allocations(workflow)) {
        within_budget(origin)?;
        let config = &run.configs[path];
        let mut wallet = checked(
            Wallet::open(&config.wallet_dir, &config.keyring_dir),
            "NOTE_SHAPE_WALLET_OPEN",
        )?;
        checked(
            wallet.initialize_genesis(
                &run.genesis.crypto(),
                run.genesis.ledger(),
                run.genesis.ledger().genesis_hash(),
            ),
            "NOTE_SHAPE_INITIAL_GENESIS",
        )?;
        checked(
            wallet.assert_pristine_note_values(&expected),
            "NOTE_SHAPE_INITIAL_NOTES",
        )?;
    }
    Ok(())
}

fn postcheck(
    run: &Run,
    workflow: Workflow,
    audit: &mut Audit,
    writer: &AuditWriter,
    origin: Instant,
) -> Result<()> {
    let roles = bind_roles(run, workflow)?;
    let steps = recipe(workflow);
    let raw = read(
        &run.plan.output_directory.join("trace.json"),
        MAX_TRACE,
        true,
    )?;
    let trace: Value = checked(serde_json::from_slice(&raw), "NOTE_SHAPE_TRACE_ENCODING")?;
    require(
        trace["schema"] == "cec-wallet-end-to-end-trace-v1"
            && trace["state"] == "PASS"
            && trace["run_id"] == run.plan.run_id
            && trace["run_manifest_sha256"] == run.plan.run_manifest_sha256
            && trace["mode"] == mode_name(run.genesis.ledger().descriptor().mode()),
        "NOTE_SHAPE_TRACE_CONTEXT",
    )?;
    let actions = trace["actions"]
        .as_array()
        .ok_or(Failure("NOTE_SHAPE_TRACE_ACTIONS"))?;
    require(
        actions.len() == steps.len() && actions.iter().all(|action| action["outcome"] == "PASS"),
        "NOTE_SHAPE_REFERENCE_INCOMPLETE",
    )?;
    let transactions: Vec<Id> = actions
        .iter()
        .map(|action| ident(field(action, "tx_id_hex")?))
        .collect::<Result<_>>()?;
    require(
        transactions.iter().collect::<BTreeSet<_>>().len() == steps.len(),
        "NOTE_SHAPE_REUSED_TRANSACTION",
    )?;
    audit.base_trace_sha256 = Some(sha(&raw));
    writer.save(audit)?;

    // Synchronize one cache after all reference steps, then scan both parties
    // of every audit against this SAME independently verified native history.
    // No private CLI result, amount, request, address or note leaves this scope.
    let last = run
        .plan
        .actions
        .last()
        .ok_or(Failure("NOTE_SHAPE_FIXED_RECIPE"))?;
    let config = &run.configs[&last.recipient_config];
    within_budget(origin)?;
    let mut timings = CommandTimings::new(origin);
    let scanned = checked(
        cli::run_with_timings(
            &args("scan", &last.recipient_config, None, None)?,
            &mut timings,
        ),
        "NOTE_SHAPE_FINAL_SCAN",
    )?;
    within_budget(origin)?;
    let (verified, _history_lock) = history(config, &run.genesis, height(&scanned)?)?;
    require(
        matches!(&verified, History::Checkpoints(_)),
        "NOTE_SHAPE_NATIVE_HISTORY_REQUIRED",
    )?;
    let mut genesis_notes_consumed = 0;
    for (index, step) in steps.iter().enumerate() {
        within_budget(origin)?;
        let sender_config = &run.configs[&roles[step.sender]];
        let recipient_config = &run.configs[&roles[step.recipient]];
        let mut sender = checked(
            Wallet::open(&sender_config.wallet_dir, &sender_config.keyring_dir),
            "NOTE_SHAPE_WALLET_OPEN",
        )?;
        let mut recipient = checked(
            Wallet::open(&recipient_config.wallet_dir, &recipient_config.keyring_dir),
            "NOTE_SHAPE_WALLET_OPEN",
        )?;
        verified.scan(&mut sender, &run.genesis)?;
        verified.scan(&mut recipient, &run.genesis)?;
        let inputs: Vec<_> = step
            .inputs
            .iter()
            .map(|(value, source)| ExpectedInput {
                value: *value,
                origin: match source {
                    Source::Genesis => InputOrigin::Genesis,
                    Source::Recipient(prior) => InputOrigin::Recipient(transactions[*prior]),
                    Source::Change(prior) => InputOrigin::Change(transactions[*prior]),
                },
            })
            .collect();
        let facts = checked(
            sender.assert_committed_note_shape(
                &run.genesis.crypto(),
                &recipient,
                &transactions[index],
                &run.requests[index],
                &inputs,
                step.change,
            ),
            "NOTE_SHAPE_NATIVE_ASSERTION",
        )?;
        if index > 0 {
            genesis_notes_consumed += facts.real_input_notes - facts.prior_checkpoint_input_notes;
        }
        audit.checks.push(json!({"action_index":index,
            "sample":if index == 0 { "warmup" } else { "measured" }, "facts":facts}));
        writer.save(audit)?;
    }
    let mut final_recipients = 0;
    for (role, (path, expected)) in roles.iter().zip(terminal_balances(workflow)).enumerate() {
        within_budget(origin)?;
        let config = &run.configs[path];
        let mut wallet = checked(
            Wallet::open(&config.wallet_dir, &config.keyring_dir),
            "NOTE_SHAPE_WALLET_OPEN",
        )?;
        verified.scan(&mut wallet, &run.genesis)?;
        let balances = checked(wallet.balances(), "NOTE_SHAPE_TERMINAL_BALANCE")?;
        require(
            balances.spendable == expected
                && balances.pending == 0
                && balances.final_not_yet_spendable == 0
                && balances.guarded == 0,
            "NOTE_SHAPE_TERMINAL_BALANCE",
        )?;
        let terminal_recipient = match workflow {
            Workflow::Basic => role == 4,
            Workflow::Economic => role >= 5,
        };
        if terminal_recipient && balances.spendable > 0 {
            final_recipients += 1;
        }
    }
    audit.terminal_wallet_balances_verified = true;
    audit.measured_genesis_notes_consumed = Some(genesis_notes_consumed);
    audit.measured_final_recipient_wallets = Some(final_recipients);
    Ok(())
}

fn execute_workflow(path: &Path, workflow: Workflow, origin: Instant) -> Result<bool> {
    let plan_sha256 = sha(&read(path, MAX_PLAN, true)?);
    let run = Run::load(path)?;
    stable_plan(path, &plan_sha256)?;
    bind_roles(&run, workflow)?;
    let writer = AuditWriter::new(&run)?;
    let mut audit = Audit {
        schema: "cec-wallet-note-shape-audit-v1",
        state: "PRECHECK",
        failure_code: None,
        workflow: workflow.name(),
        run_id: run.plan.run_id.clone(),
        run_manifest_sha256: run.plan.run_manifest_sha256.clone(),
        mode: mode_name(run.genesis.ledger().descriptor().mode()),
        planned_measured_payments: recipe(workflow).len() - 1,
        planned_warmup_payments: 1,
        initial_wallet_census_verified: false,
        terminal_wallet_balances_verified: false,
        measured_genesis_notes_consumed: None,
        measured_final_recipient_wallets: None,
        timing_scope: "Reference execute path unchanged; additional private precheck and native postcheck excluded from payment latency samples. Whole-wrapper resource costs include these checks.",
        clock: "single-process-Instant-origin-nanoseconds",
        precheck_started_ns: ns(origin),
        precheck_finished_ns: None,
        reference_driver_started_ns: None,
        reference_driver_finished_ns: None,
        postcheck_started_ns: None,
        postcheck_finished_ns: None,
        base_trace_sha256: None,
        source_sha256: [
            ("note_shapes/mod.rs", include_bytes!("mod.rs").as_slice()),
            (
                "note_shapes.rs",
                include_bytes!("../note_shapes.rs").as_slice(),
            ),
            (
                "note_shapes_economic.rs",
                include_bytes!("../note_shapes_economic.rs").as_slice(),
            ),
            (
                "cec-wallet/src/note_shapes.rs",
                include_bytes!("../../src/note_shapes.rs").as_slice(),
            ),
            (
                "cec-wallet/src/lib.rs",
                include_bytes!("../../src/lib.rs").as_slice(),
            ),
            (
                "end_to_end.rs",
                include_bytes!("../end_to_end.rs").as_slice(),
            ),
        ]
        .into_iter()
        .map(|(name, bytes)| (name, sha(bytes)))
        .collect(),
        checks: Vec::new(),
    };
    writer.save(&audit)?;
    let outcome: Result<()> = (|| {
        initial(&run, workflow, origin)?;
        within_budget(origin)?;
        audit.initial_wallet_census_verified = true;
        audit.precheck_finished_ns = Some(ns(origin));
        audit.reference_driver_started_ns = Some(ns(origin));
        audit.state = "REFERENCE_DRIVER";
        writer.save(&audit)?;
        // Release only the inner wallet-benchmark lock before execute reloads
        // its unchanged plan. The external supervisor owns the run operation
        // lease and all node/engine lifetimes throughout this wrapper.
        drop(run);
        stable_plan(path, &plan_sha256)?;
        let reference = super::execute(path, origin);
        audit.reference_driver_finished_ns = Some(ns(origin));
        writer.save(&audit)?;
        require(reference?, "NOTE_SHAPE_REFERENCE_INCOMPLETE")?;
        within_budget(origin)?;
        stable_plan(path, &plan_sha256)?;
        let run = Run::load(path)?;
        stable_plan(path, &plan_sha256)?;
        audit.state = "POSTCHECK";
        audit.postcheck_started_ns = Some(ns(origin));
        writer.save(&audit)?;
        postcheck(&run, workflow, &mut audit, &writer, origin)?;
        within_budget(origin)?;
        audit.postcheck_finished_ns = Some(ns(origin));
        Ok(())
    })();
    match outcome {
        Ok(()) => audit.state = "PASS",
        Err(error) => {
            audit.state = "FAIL";
            audit.failure_code = Some(error.0);
        }
    }
    writer.save(&audit)?;
    Ok(audit.state == "PASS")
}

pub(super) fn main_entry(economic: bool) -> ExitCode {
    let origin = Instant::now();
    std::panic::set_hook(Box::new(|_| eprintln!("NOTE_SHAPE_DRIVER_PANIC_REDACTED")));
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.len() != 2 || arguments[0] != "--plan" {
        eprintln!("NOTE_SHAPE_PRIVATE_PLAN_REQUIRED");
        return ExitCode::FAILURE;
    }
    let workflow = if economic {
        Workflow::Economic
    } else {
        Workflow::Basic
    };
    match execute_workflow(Path::new(&arguments[1]), workflow, origin) {
        Ok(true) => {
            println!("NOTE_SHAPE_PASS");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("NOTE_SHAPE_FAILED_EVIDENCE_RETAINED");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("NOTE_SHAPE_{}", error.0);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_recipes_conserve_value_and_have_only_supported_shapes() {
        for workflow in [Workflow::Basic, Workflow::Economic] {
            let steps = recipe(workflow);
            for (index, step) in steps.iter().enumerate() {
                assert_ne!(step.sender, step.recipient);
                assert!((1..=2).contains(&step.inputs.len()));
                assert_eq!(
                    step.inputs.iter().map(|(value, _)| value).sum::<u64>(),
                    step.amount + step.change + 1
                );
                for (_, source) in &step.inputs {
                    if let Source::Recipient(prior) | Source::Change(prior) = source {
                        assert!(*prior < index);
                    }
                }
                if let Some(prior) = step.depends_on {
                    assert_eq!(steps[prior].recipient, step.sender);
                    assert!(step.amount < steps[prior].amount);
                }
            }
            assert_eq!(
                allocations(workflow).iter().flatten().copied().sum::<u64>() as u128,
                terminal_balances(workflow).iter().sum::<u128>() + steps.len() as u128
            );
        }
    }

    #[test]
    fn basic_and_larger_economic_workflows_are_separate() {
        assert_eq!(recipe(Workflow::Basic).len(), 3);
        assert_eq!(recipe(Workflow::Economic).len(), 7);
        assert_eq!(allocations(Workflow::Basic)[2], [5, 6]);
        assert_eq!(allocations(Workflow::Economic)[2], [5, 6, 7]);
        assert_eq!(&terminal_balances(Workflow::Economic)[5..], [4, 4, 4]);
    }

    fn plan(workflow: Workflow) -> Plan {
        Plan {
            schema: "cec-wallet-end-to-end-plan-v1".into(),
            run_directory: "/public-synthetic/run".into(),
            run_id: "a".repeat(32),
            run_manifest_sha256: "b".repeat(64),
            output_directory: "/public-synthetic/run/evidence/trace".into(),
            poll_interval_ms: 250,
            max_polls_per_action: 120,
            artifact_timeout_ms: 2000,
            max_exact_retries: 1,
            drain_seconds: None,
            serial_completion_seconds: None,
            actions: recipe(workflow)
                .iter()
                .enumerate()
                .map(|(index, step)| Action {
                    sample: if index == 0 {
                        Sample::Warmup
                    } else {
                        Sample::Measured
                    },
                    sender_config: format!("/public-synthetic/run/w{}.json", step.sender).into(),
                    recipient_config: format!("/public-synthetic/run/w{}.json", step.recipient)
                        .into(),
                    request_file: format!("/public-synthetic/run/r{index}.json").into(),
                    deadline_seconds: 120,
                    depends_on: step.depends_on,
                })
                .collect(),
        }
    }

    #[test]
    fn recipe_binding_rejects_changed_amount_fee_dependency_and_warmup() {
        let workflow = Workflow::Basic;
        let amounts = [2, 10, 4];
        assert!(recipe_roles(&plan(workflow), &amounts, 1, workflow).is_ok());
        assert!(recipe_roles(&plan(workflow), &[2, 9, 4], 1, workflow).is_err());
        assert!(recipe_roles(&plan(workflow), &amounts, 2, workflow).is_err());
        let mut changed = plan(workflow);
        changed.actions[2].depends_on = None;
        assert!(recipe_roles(&changed, &amounts, 1, workflow).is_err());
        changed = plan(workflow);
        changed.actions[0].sample = Sample::Measured;
        assert!(recipe_roles(&changed, &amounts, 1, workflow).is_err());
    }

    #[test]
    fn both_note_shape_adapters_reject_valid_sequential_v2_plan() {
        for workflow in [Workflow::Basic, Workflow::Economic] {
            let amounts: Vec<_> = recipe(workflow).iter().map(|step| step.amount).collect();
            let mut reference = plan(workflow);
            assert!(reference.shape().is_ok());
            assert!(recipe_roles(&reference, &amounts, 1, workflow).is_ok());
            reference.schema = "cec-wallet-end-to-end-plan-v2".into();
            reference.drain_seconds = Some(30);
            assert!(reference.shape().is_ok());
            assert!(matches!(
                recipe_roles(&reference, &amounts, 1, workflow),
                Err(Failure("NOTE_SHAPE_FIXED_RECIPE"))
            ));
        }
    }

    #[test]
    fn distinct_roles_and_multi_receipt_join_do_not_relax_parent_dependency() {
        let workflow = Workflow::Economic;
        let amounts: Vec<_> = recipe(workflow).iter().map(|step| step.amount).collect();
        let mut changed = plan(workflow);
        assert!(recipe_roles(&changed, &amounts, 1, workflow).is_ok());
        changed.actions[3].depends_on = Some(1);
        assert!(recipe_roles(&changed, &amounts, 1, workflow).is_err());
        changed = plan(workflow);
        changed.actions[0].recipient_config = changed.actions[0].sender_config.clone();
        assert!(recipe_roles(&changed, &amounts, 1, workflow).is_err());
        assert!(recipe_roles(&plan(Workflow::Basic), &[2, 10, 4], 1, workflow).is_err());
    }
}
