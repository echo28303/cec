//! Owner-private proof composition for the exact fresh P5 native experiment.
//! This holds synthetic witnesses, not wallet actors, delivery or signing authority.
use super::*;
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_nam::{
    dpos::{self, Action, Claim, Witness},
    note::{self, Opening},
    operation::{Body, Candidate, Kind},
    proof::{NoteTree, Prover, SpendWitness, TransferKind},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    root: PathBuf,
    blocks_directory: PathBuf,
    height: u64,
    #[serde(default)]
    prior_fixture: Option<PathBuf>,
    #[serde(default)]
    label: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    label: String,
    owner: String,
    transaction_hex: String,
    candidate_b64: String,
    claims_b64: Vec<String>,
    openings_b64: Vec<String>,
    output_amounts_atomic: Vec<u64>,
    input_amount_atomic: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: String,
    height: u64,
    state_hash_hex: String,
    candidates: Vec<Row>,
}
fn scoped(root: &Path, path: &Path) -> Check<()> {
    need(
        path.is_absolute() && path != root && path.starts_with(root),
        "DPOS_P5_FIXTURE_PATH",
    )?;
    ck(
        setup::private_directory(path.parent().ok_or("DPOS_P5_FIXTURE_PATH")?),
        "DPOS_P5_FIXTURE_PARENT",
    )
}
fn owner_secret(root: &Path, owner: &str) -> Check<FieldBytes> {
    need(
        ["p", "q", "r", "s"].contains(&owner),
        "DPOS_P5_FIXTURE_OWNER",
    )?;
    let master = ck(
        setup::read(&root.join("w").join(owner).join("setup-secrets"), 224),
        "DPOS_P5_FIXTURE_SECRET",
    )?;
    need(master.len() == 224, "DPOS_P5_FIXTURE_SECRET")?;
    let seed = ck(master[..32].try_into(), "DPOS_P5_FIXTURE_SECRET")?;
    ck(crate::nam_spending_secret(seed), "DPOS_P5_FIXTURE_SECRET")
}
fn owner(root: &Path, name: &str) -> Check<FieldBytes> {
    Ok(FieldBytes::from_field(ck(
        note::owner(owner_secret(root, name)?.field()),
        "DPOS_P5_FIXTURE_OWNER",
    )?))
}
fn load(root: &Path) -> Check<ApplicationGenesis> {
    let native = root.join("native");
    let manifest: Value = read(&native.join("manifest.json"))?;
    let generated: Value = read(&native.join("generated-public.json"))?;
    need(
        generated["dpos_p5"] == true
            && manifest["pndr_local_authorization"] == "pndr-local-authorization.json",
        "DPOS_P5_FIXTURE_PROFILE",
    )?;
    let profile = ck(
        NamProfileFiles::load(&native.join("profile")),
        "DPOS_P5_FIXTURE_PROFILE",
    )?;
    let authorization = ck(
        setup::read(&native.join("pndr-local-authorization.json"), 262144),
        "DPOS_P5_FIXTURE_PERMIT",
    )?;
    need(
        manifest["immutable_files_sha256"]["pndr-local-authorization.json"].as_str()
            == Some(hex::encode(Sha256::digest(&authorization)).as_str()),
        "DPOS_P5_FIXTURE_PERMIT_PIN",
    )?;
    ck(
        ApplicationGenesis::load_dpos_p5_local(
            &native.join("bin/cec-engine-observer"),
            &native.join("engine-genesis.json"),
            id(manifest["engine_genesis_sha256"]
                .as_str()
                .ok_or("DPOS_P5_FIXTURE_MANIFEST")?)?,
            id(generated["config_hash_hex"]
                .as_str()
                .ok_or("DPOS_P5_FIXTURE_MANIFEST")?)?,
            profile.artifacts(),
            profile.trust(),
            &authorization,
        ),
        "DPOS_P5_FIXTURE_GENESIS",
    )
}
fn candidate(
    ledger: &cec_ledger::Ledger,
    genesis: &ApplicationGenesis,
    witness: &Witness,
) -> Check<Vec<u8>> {
    let evidence = ck(
        ck(dpos::Artifacts::shared(), "DPOS_P5_FIXTURE_RELATION")?.prove(witness),
        "DPOS_P5_FIXTURE_PROOF",
    )?;
    let statement = &evidence.statement;
    let bytes = ck(
        Candidate {
            body: Body {
                context: ledger.descriptor().nam_context().clone(),
                root: ck(FieldBytes::new(ledger.root()), "DPOS_P5_FIXTURE_ROOT")?,
                nullifiers: statement.nullifiers.clone(),
                outputs: statement.payout_commitment.into_iter().collect(),
                fee: 0,
                kind: Kind::DposClaim {
                    statement: ck(statement.encode(), "DPOS_P5_FIXTURE_STATEMENT")?,
                },
            },
            proof: evidence.proof,
            signature: None,
        }
        .encode(),
        "DPOS_P5_FIXTURE_CANDIDATE",
    )?;
    ck(
        ledger.validate_retained_payment(&genesis.crypto(), &bytes),
        "DPOS_P5_FIXTURE_ELIGIBILITY",
    )?;
    Ok(bytes)
}
fn row(
    label: &str,
    owner: &str,
    bytes: Vec<u8>,
    witness: Option<&Witness>,
    openings: &[Opening],
    input_amount_atomic: Option<u64>,
) -> Check<Row> {
    let candidate = ck(Candidate::decode(&bytes), "DPOS_P5_FIXTURE_CANDIDATE")?;
    Ok(Row {
        label: label.into(),
        owner: owner.into(),
        transaction_hex: hex::encode(ck(candidate.identity(), "DPOS_P5_FIXTURE_ID")?),
        candidate_b64: cec_api::encode(&bytes),
        claims_b64: witness
            .map(|w| w.output_claims())
            .unwrap_or(&[])
            .iter()
            .map(|c| Ok(cec_api::encode(&ck(c.encode(), "DPOS_P5_FIXTURE_CLAIM")?)))
            .collect::<Check<_>>()?,
        output_amounts_atomic: openings.iter().map(|o| o.amount).collect(),
        input_amount_atomic,
        openings_b64: openings
            .iter()
            .map(|o| Ok(cec_api::encode(&ck(o.encode(), "DPOS_P5_FIXTURE_OPENING")?)))
            .collect::<Check<_>>()?,
    })
}
fn adopt(
    root: &Path,
    ledger: &cec_ledger::Ledger,
    genesis: &ApplicationGenesis,
    selected: &str,
) -> Check<Vec<Row>> {
    let state = ledger.staking().ok_or("DPOS_P5_FIXTURE_STAKING")?;
    let mut rows = Vec::new();
    for (label, name) in [("A", "p"), ("C", "r"), ("D", "s")] {
        if label != selected {
            continue;
        }
        let secret = owner_secret(root, name)?;
        let owned = owner(root, name)?;
        let entitlements = ledger
            .descriptor()
            .nam_genesis()
            .partition()
            .entitlements()
            .iter()
            .filter(|e| e.owner == owned && e.role == gp::Role::Delegation)
            .collect::<Vec<_>>();
        need(entitlements.len() == 1, "DPOS_P5_FIXTURE_ENTITLEMENT")?;
        let entitlement = entitlements[0];
        let witness = ck(
            Witness::adoption(
                state.binding(),
                state.checkpoint(),
                entitlement.identity,
                secret.field(),
                ck(
                    state.initial_metadata(entitlement.identity),
                    "DPOS_P5_FIXTURE_METADATA",
                )?,
                ledger.descriptor().nam_context().identity(),
                ck(FieldBytes::new(ledger.root()), "DPOS_P5_FIXTURE_ROOT")?,
            ),
            "DPOS_P5_FIXTURE_ADOPT",
        )?;
        rows.push(row(
            label,
            name,
            candidate(ledger, genesis, &witness)?,
            Some(&witness),
            &[],
            None,
        )?);
    }
    Ok(rows)
}
fn request(
    root: &Path,
    ledger: &cec_ledger::Ledger,
    genesis: &ApplicationGenesis,
    prior: &Path,
    selected: &str,
) -> Check<Vec<Row>> {
    scoped(root, prior)?;
    let prior: Fixture = read(prior)?;
    need(
        prior.schema == "cec-dpos-s05-p5-adopt-v1"
            && prior.height <= ledger.height()
            && prior.candidates.len() == 1,
        "DPOS_P5_FIXTURE_PRIOR",
    )?;
    let state = ledger.staking().ok_or("DPOS_P5_FIXTURE_STAKING")?;
    let tree = ck(
        NoteTree::new(state.commitments()),
        "DPOS_P5_FIXTURE_CLAIM_TREE",
    )?;
    let mut rows = Vec::new();
    let (label, name) = [("A", "p"), ("C", "r"), ("D", "s")]
        .into_iter()
        .find(|(label, _)| *label == selected)
        .ok_or("DPOS_P5_FIXTURE_LABEL")?;
    for retained in &prior.candidates {
        need(
            retained.label == label
                && retained.owner == name
                && retained.claims_b64.len() == 1
                && ledger
                    .applied()
                    .contains_key(&id(&retained.transaction_hex)?),
            "DPOS_P5_FIXTURE_ADOPT_INCLUSION",
        )?;
        let bytes = ck(
            cec_api::decode(&retained.candidate_b64, cec_nam::operation::MAX_CANDIDATE),
            "DPOS_P5_FIXTURE_PRIOR_CANDIDATE",
        )?;
        let original = ck(Candidate::decode(&bytes), "DPOS_P5_FIXTURE_PRIOR_CANDIDATE")?;
        need(
            ck(original.identity(), "DPOS_P5_FIXTURE_ID")? == id(&retained.transaction_hex)?,
            "DPOS_P5_FIXTURE_PRIOR_ID",
        )?;
        let claim = ck(
            Claim::decode(&ck(
                cec_api::decode(&retained.claims_b64[0], 367),
                "DPOS_P5_FIXTURE_CLAIM",
            )?),
            "DPOS_P5_FIXTURE_CLAIM",
        )?;
        let cm = ck(
            claim.commitment(state.binding(), dpos::Artifacts::profile()),
            "DPOS_P5_FIXTURE_CLAIM",
        )?;
        let secret = owner_secret(root, name)?;
        let nf = ck(
            claim.nullifier(state.binding(), dpos::Artifacts::profile(), secret.field()),
            "DPOS_P5_FIXTURE_CLAIM",
        )?;
        let position = state
            .commitments()
            .iter()
            .position(|c| *c == cm)
            .ok_or("DPOS_P5_FIXTURE_CLAIM_INCLUSION")?;
        let metadata = ck(
            state.requested_metadata(&claim.metadata, claim.metadata.units, nf.bytes()),
            "DPOS_P5_FIXTURE_METADATA",
        )?;
        let witness = ck(
            Witness::continuation(
                state.binding(),
                state.checkpoint(),
                ck(state.root(), "DPOS_P5_FIXTURE_ROOT")?,
                &[claim],
                vec![ck(
                    tree.membership(position as u32),
                    "DPOS_P5_FIXTURE_MEMBERSHIP",
                )?],
                secret.field(),
                metadata,
                Action::RequestExit,
                None,
                ledger.descriptor().nam_context().identity(),
                ck(FieldBytes::new(ledger.root()), "DPOS_P5_FIXTURE_ROOT")?,
            ),
            "DPOS_P5_FIXTURE_REQUEST",
        )?;
        rows.push(row(
            label,
            name,
            candidate(ledger, genesis, &witness)?,
            Some(&witness),
            &[],
            None,
        )?);
    }
    Ok(rows)
}
fn payments(
    root: &Path,
    ledger: &cec_ledger::Ledger,
    genesis: &ApplicationGenesis,
) -> Check<Vec<Row>> {
    let initial = ledger.descriptor().nam_genesis();
    let allocations = initial.partition().liquid_allocations();
    let position = allocations
        .iter()
        .position(|a| a.asset == NATIVE && a.ordinal == 5 && a.amount == 1000)
        .ok_or("DPOS_P5_FIXTURE_INPUT")?;
    let input = ck(initial.opening(position), "DPOS_P5_FIXTURE_INPUT")?;
    need(
        input.owner == owner(root, "p")?,
        "DPOS_P5_FIXTURE_INPUT_OWNER",
    )?;
    let commitments = ledger
        .commitments()
        .iter()
        .map(|cm| ck(FieldBytes::new(*cm), "DPOS_P5_FIXTURE_TREE"))
        .collect::<Check<Vec<_>>>()?;
    let cm = ck(input.commitment(), "DPOS_P5_FIXTURE_INPUT")?;
    let current_position = commitments
        .iter()
        .position(|c| *c == cm)
        .ok_or("DPOS_P5_FIXTURE_INPUT")?;
    let tree = ck(NoteTree::new(&commitments), "DPOS_P5_FIXTURE_TREE")?;
    need(
        tree.root().bytes() == ledger.root(),
        "DPOS_P5_FIXTURE_TREE_ROOT",
    )?;
    let prover = ck(
        Prover::new(ledger.descriptor().nam_artifacts()),
        "DPOS_P5_FIXTURE_RELATION",
    )?;
    let mut rows = Vec::new();
    for (label, recipient) in [("T", "q"), ("U", "r")] {
        // Two independent real proofs for exactly the same unspent selected note.
        let input = ck(initial.opening(position), "DPOS_P5_FIXTURE_INPUT")?;
        let input_amount_atomic = input.amount;
        let spend = ck(
            SpendWitness::new(
                input,
                owner_secret(root, "p")?.field(),
                ck(
                    tree.membership(current_position as u32),
                    "DPOS_P5_FIXTURE_MEMBERSHIP",
                )?,
            ),
            "DPOS_P5_FIXTURE_SPEND",
        )?;
        let outputs = [
            ck(
                Opening::new(NATIVE, 100, owner(root, recipient)?),
                "DPOS_P5_FIXTURE_OUTPUT",
            )?,
            ck(
                Opening::new(NATIVE, 893, owner(root, "p")?),
                "DPOS_P5_FIXTURE_OUTPUT",
            )?,
        ];
        let bytes = ck(
            prover.build(
                ledger.descriptor().nam_context(),
                TransferKind::Payment,
                vec![spend],
                &outputs,
                7,
            ),
            "DPOS_P5_FIXTURE_PROOF",
        )?;
        ck(
            ledger.validate_retained_payment(&genesis.crypto(), &bytes),
            "DPOS_P5_FIXTURE_ELIGIBILITY",
        )?;
        rows.push(row(
            label,
            "p",
            bytes,
            None,
            &outputs,
            Some(input_amount_atomic),
        )?);
    }
    Ok(rows)
}
pub(super) fn run(stage: &str, root: &Path, input: &Path, output: &Path) -> Check<Value> {
    scoped(root, input)?;
    scoped(root, output)?;
    need(!output.exists(), "DPOS_P5_FIXTURE_OUTPUT_EXISTS")?;
    let request: Request = read(input)?;
    need(
        request.schema == "cec-dpos-s05-p5-fixture-v1"
            && request.root == root
            && request.height > 0
            && request.height <= 4096
            && request.blocks_directory.is_absolute()
            && request.blocks_directory.starts_with(root)
            && request
                .blocks_directory
                .canonicalize()
                .map_err(|_| "DPOS_P5_FIXTURE_BLOCKS")?
                == request.blocks_directory,
        "DPOS_P5_FIXTURE_SCOPE",
    )?;
    need(
        (stage == "request") == request.prior_fixture.is_some(),
        "DPOS_P5_FIXTURE_PRIOR_SCOPE",
    )?;
    need(
        if stage == "payments" {
            request.label.is_none()
        } else {
            request
                .label
                .as_deref()
                .is_some_and(|label| ["A", "C", "D"].contains(&label))
        },
        "DPOS_P5_FIXTURE_LABEL",
    )?;
    let genesis = load(root)?;
    let native = root.join("native");
    let replay = ck(
        VerifiedReplay::replay_until(
            &genesis,
            &native.join("bin/cec-engine-observer"),
            &native.join("engine-genesis.json"),
            &request.blocks_directory,
            request.height,
            std::time::Instant::now() + std::time::Duration::from_secs(1800),
        ),
        "DPOS_P5_FIXTURE_REPLAY",
    )?;
    let ledger = replay.ledger();
    let rows = match stage {
        "adopt" => adopt(
            root,
            ledger,
            &genesis,
            request.label.as_deref().ok_or("DPOS_P5_FIXTURE_LABEL")?,
        )?,
        "request" => self::request(
            root,
            ledger,
            &genesis,
            request
                .prior_fixture
                .as_deref()
                .ok_or("DPOS_P5_FIXTURE_PRIOR")?,
            request.label.as_deref().ok_or("DPOS_P5_FIXTURE_LABEL")?,
        )?,
        "payments" => payments(root, ledger, &genesis)?,
        _ => return Err("DPOS_P5_FIXTURE_STAGE".into()),
    };
    let count = rows.len();
    save(
        output,
        &Fixture {
            schema: format!("cec-dpos-s05-p5-{stage}-v1"),
            height: ledger.height(),
            state_hash_hex: hex::encode(ledger.state_hash()),
            candidates: rows,
        },
    )?;
    Ok(
        json!({"status":"GENUINE_PRIVATE_FIXTURE_CREATED", "stage":stage, "height":ledger.height(), "candidates":count}),
    )
}
