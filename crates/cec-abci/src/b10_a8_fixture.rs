//! A8 preparation reuses the A7 launcher fixture. Consensus possession comes
//! from each fresh Engine Guard; the fixture never reads its private key.
use super::*;
use cec_nam::{
    dpos::{self, Class, Exposure, Metadata, Units, Witness},
    note::Opening,
    proof::{Prover, SpendWitness},
};

pub(super) const ORIGINAL_BOND: u64 = 10_000_000_000;
const SELF_BOND: u64 = 30_000_000_000;
pub(super) const ENTRY_ALLOCATION: u64 = SELF_BOND + 100;
const POP: &str = "cec-dpos-b03-live-key-possession-v1";
const POP_RESULT: &str = "cec-dpos-b03-live-key-possession-result-v1";

pub(super) fn operator(root: &Path) -> SigningKey {
    let bytes = if synthetic_candidate(root).is_some() {
        checked_file(&root.join("fixture-custody/member-operator.key"), 32)
            .try_into()
            .unwrap()
    } else {
        random()
    };
    SigningKey::from_bytes(&bytes)
}

pub(super) fn prepare_possession(
    root: &Path,
    ledger: &Ledger,
    roles: &[Value],
    operator: &SigningKey,
) {
    let operator_key = operator.verifying_key().to_bytes();
    let entrant: Id = fixed(&roles[a8::FINANCIAL_SLOT]["native_public_key_hex"]);
    let successor: Id = fixed(&roles[a8::ROLE_COUNT - 1]["native_public_key_hex"]);
    assert_ne!(entrant, successor);
    assert!(
        ledger
            .descriptor()
            .members()
            .iter()
            .all(|r| { r.comet_public_key != entrant && r.comet_public_key != successor })
    );
    let context = ledger
        .descriptor()
        .retirement_context(ledger.staking().unwrap());
    let nam_context = ledger.descriptor().nam_context().identity();
    let pool = gp::stable_pool_id(context.network, operator_key);
    let registration = gp::Registration {
        pool,
        operator: operator_key,
        consensus: entrant,
        financial_owner: owner(bond_secret(root)),
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: MINIMUM,
        metadata: if is_s02(root) {
            "S02 synthetic bonded pool".into()
        } else if is_s01(root) {
            "S01 synthetic bonded pool".into()
        } else {
            "A8 fresh bonded pool".into()
        },
        sequence: 0,
        paused: false,
        retired: false,
    };
    let control = |sequence, action| ControlRequest {
        context,
        nam_context,
        pool,
        request_id: random(),
        sequence,
        action,
    };
    let register = control(
        1,
        ControlAction::Register {
            registration: registration.clone(),
            consensus_pop: [0; 64],
        },
    );
    // Pause while funding the inactive pool. Return then sets the membership
    // cut only after the separately protected original is durably reserved.
    let rotate = control(
        5,
        ControlAction::RotateConsensus {
            old_key: entrant,
            new_key: successor,
            possession: [0; 64],
        },
    );
    let path = root.join("controls");
    directory(&path);
    if synthetic_candidate(root).is_none() {
        put(
            &root.join("fixture-custody/member-operator.key"),
            &operator.to_bytes(),
        );
    }
    let mut next_registration = registration.clone();
    next_registration.consensus = successor;
    for (name, action, statement) in [
        ("register", register, registration),
        ("rotate", rotate, next_registration),
    ] {
        let bytes = action.encode().unwrap();
        put(&path.join(format!("{name}.request")), &bytes);
        let mut pos = request(nam_context, &statement);
        pos["schema"] = json!(POP);
        pos["continuity_hex"] = json!(hex::encode(&bytes[..bytes.len() - 64]));
        save(&path.join(format!("{name}-pop-request.json")), &pos);
    }
}

fn possession(path: &Path, public: Id, context: Id, message: &[u8]) -> [u8; 64] {
    let result = read(path);
    assert_eq!(result["schema"], POP_RESULT);
    assert_eq!(result["public_key_hex"], hex::encode(public));
    assert_eq!(result["context_hex"], hex::encode(context));
    let signature = fixed(&result["signature_hex"]);
    VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify_strict(message, &Signature::from_bytes(&signature))
        .unwrap();
    signature
}

pub(super) fn controls(root: &Path) {
    let genesis = checked_launch_genesis(root);
    let ledger = genesis.ledger();
    let nam = ledger.descriptor().nam_context();
    let context = ledger
        .descriptor()
        .retirement_context(ledger.staking().unwrap());
    let path = root.join("controls");
    let decode = |name| ControlRequest::decode(&checked_file(&path.join(name), 4096)).unwrap();
    let mut register = decode("register.request");
    let mut rotate = decode("rotate.request");
    assert_eq!(register.context, context);
    assert_eq!(rotate.context, context);
    assert_eq!(register.nam_context, nam.identity());
    assert_eq!(rotate.nam_context, nam.identity());
    assert_eq!(rotate.pool, register.pool);
    let message = register.registration_pop_message().unwrap();
    let ControlAction::Register {
        registration,
        consensus_pop,
    } = &mut register.action
    else {
        panic!("A8 registration")
    };
    *consensus_pop = possession(
        &path.join("register-pop-result.json"),
        registration.consensus,
        nam.identity(),
        &message,
    );
    let registration = registration.clone();
    let operator = SigningKey::from_bytes(
        &checked_file(&root.join("fixture-custody/member-operator.key"), 32)
            .try_into()
            .unwrap(),
    );
    assert_eq!(operator.verifying_key().to_bytes(), registration.operator);
    let message = rotate.possession_message().unwrap();
    let ControlAction::RotateConsensus {
        new_key,
        possession: successor_pop,
        ..
    } = &mut rotate.action
    else {
        panic!("A8 rotation")
    };
    let successor = *new_key;
    *successor_pop = possession(
        &path.join("rotate-pop-result.json"),
        successor,
        nam.identity(),
        &message,
    );
    let identity =
        ProvisionedIdentity::open_unbound(&config(root, a8::FINANCIAL_SLOT).identity).unwrap();
    let financial_key = identity.public_key();
    let control = |sequence, action| ControlRequest {
        context,
        nam_context: nam.identity(),
        pool: registration.pool,
        request_id: random(),
        sequence,
        action,
    };
    let mut enroll = control(
        2,
        ControlAction::FinancialEnroll {
            financial_key,
            possession: [0; 64],
        },
    );
    let pop = identity.prove_financial_enrollment(&enroll).unwrap();
    if let ControlAction::FinancialEnroll { possession, .. } = &mut enroll.action {
        *possession = pop;
    }
    let pause = control(3, ControlAction::Pause);
    let return_request = control(4, ControlAction::Return);

    let selected = read(&root.join("fixture-custody/public.json"));
    let roles = selected["nodes"].as_array().unwrap();
    assert_eq!(
        registration.consensus,
        fixed(&roles[a8::FINANCIAL_SLOT]["native_public_key_hex"])
    );
    assert_eq!(
        successor,
        fixed(&roles[a8::ROLE_COUNT - 1]["native_public_key_hex"])
    );
    assert_eq!(
        financial_key,
        fixed(&roles[a8::FINANCIAL_SLOT]["financial_public_key_hex"])
    );
    assert_eq!(
        financial_key,
        fixed(&roles[a8::ROLE_COUNT - 1]["financial_public_key_hex"])
    );
    let mut rows = Vec::new();
    for (name, request) in [
        ("register", register),
        ("enroll", enroll),
        ("pause", pause),
        ("return", return_request),
        ("rotate", rotate),
    ] {
        let candidate = zero_fee_control(nam, &request, &operator);
        request
            .verify_candidate(
                &candidate,
                context,
                (request.sequence > 1).then_some(&registration),
                request.sequence,
            )
            .unwrap();
        let bytes = candidate.encode().unwrap();
        put(&path.join(format!("{name}.candidate")), &bytes);
        rows.push(json!({"name":name, "identity_hex":hex::encode(candidate.identity().unwrap()),
            "request_hex":hex::encode(request.identity().unwrap()), "sha256_hex":hex::encode(Sha256::digest(&bytes))}));
    }
    save(
        &path.join("membership.json"),
        &json!({
            "schema":"cec-b10-a8-membership-fixture-v1",
            "pool_hex":hex::encode(registration.pool), "operator_hex":hex::encode(registration.operator),
            "financial_owner_hex":hex::encode(registration.financial_owner.bytes()),
            "entrant_hex":hex::encode(registration.consensus), "successor_hex":hex::encode(successor),
            "financial_key_hex":hex::encode(financial_key), "slot":a8::FINANCIAL_SLOT,
            "controls":rows
        }),
    );
}

fn bond_secret(root: &Path) -> FieldBytes {
    FieldBytes::new(
        checked_file(&root.join("fixture-custody/member-bond.secret"), 32)
            .try_into()
            .unwrap(),
    )
    .unwrap()
}

pub(super) fn self_bond(root: &Path) {
    let genesis = checked_launch_genesis(root);
    let ledger = genesis.ledger();
    let selected = read(&root.join("controls/membership.json"));
    let pool: Id = fixed(&selected["pool_hex"]);
    let path = root.join("fixture-custody");
    let secret = bond_secret(root);
    let owner = owner(secret);
    assert_eq!(owner.bytes(), fixed::<32>(&selected["financial_owner_hex"]));
    let (position, opening) = (0..ledger.tree_size())
        .find_map(|position| {
            let opening = ledger
                .descriptor()
                .nam_genesis()
                .opening(position as usize)
                .ok()?;
            (opening.asset == NATIVE && opening.owner == owner && opening.amount > SELF_BOND)
                .then_some((position, opening))
        })
        .expect("A8 entrant's independent liquid genesis allocation");
    let available = opening.amount;
    let nullifier = opening.nullifier(secret.field()).unwrap();
    let candidate_path = root.join("controls/bond.candidate");
    let claim_path = path.join("member-bond.claim");
    let inputs = BondInputs {
        pool,
        owner,
        secret,
        nullifier,
        available,
    };
    let retained = match fs::symlink_metadata(&candidate_path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => panic!("opening retained A8 bond candidate: {error}"),
    };
    if retained {
        let bytes = checked_file(&candidate_path, cec_nam::operation::MAX_CANDIDATE);
        let private = checked_file(&claim_path, dpos::MAX_CLAIM_BYTES);
        bond_metadata(root, ledger, inputs, &bytes, &private, None);
        return;
    }
    assert!(
        !claim_path.exists(),
        "A8 incomplete prior proof write requires diagnosis"
    );
    let membership = ledger.nam_witness_checked(position).unwrap();
    assert_eq!(
        membership.root(opening.commitment().unwrap()).bytes(),
        ledger.root()
    );
    let spend = SpendWitness::new(opening, secret.field(), membership).unwrap();
    let source = random();
    let units = Units::from_atoms(SELF_BOND).unwrap();
    let staking = ledger.staking().unwrap();
    let nam = ledger.descriptor().nam_context();
    let witness = Witness::deposit(
        staking.binding(),
        staking.checkpoint(),
        source,
        secret.field(),
        Metadata {
            pool,
            role: Role::SelfBond,
            class: Class::PendingEntry,
            units: units.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: source,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(source, units)],
        },
        nam.identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    // No claim or monetary operation before the self-bond changes either
    // genesis note or claim anchor. Live validation still checks the actual
    // registered pool, funder and current anchor before reserve/publication.
    let started = Instant::now();
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let candidate = Prover::new(profile.artifacts())
        .unwrap()
        .fund_claim_with_admission(
            nam,
            &dpos::Artifacts::derive().unwrap(),
            &witness,
            vec![spend],
            &[Opening::new(NATIVE, available - SELF_BOND, owner).unwrap()],
            0,
            AdmissionPolicy::NoExpiration,
        )
        .unwrap();
    let proof_ms = u64::try_from(started.elapsed().as_millis()).unwrap();
    let bytes = candidate.encode().unwrap();
    let private = witness.output_claims()[0].encode().unwrap();
    put(&claim_path, &private);
    put(&candidate_path, &bytes);
    bond_metadata(root, ledger, inputs, &bytes, &private, Some(proof_ms));
}

struct BondInputs {
    pool: Id,
    owner: FieldBytes,
    secret: FieldBytes,
    nullifier: FieldBytes,
    available: u64,
}

fn bond_metadata(
    root: &Path,
    ledger: &Ledger,
    inputs: BondInputs,
    bytes: &[u8],
    private: &[u8],
    proof_ms: Option<u64>,
) {
    let candidate = Candidate::decode(bytes).unwrap();
    assert_eq!(candidate.encode().unwrap(), bytes);
    let Kind::DposClaim { statement } = &candidate.body.kind else {
        panic!("expected retained A8 Deposit");
    };
    let statement = dpos::Statement::decode(statement).unwrap();
    let claim = dpos::Claim::decode(private).unwrap();
    assert!(claim.encode().unwrap().as_slice() == private);
    let staking = ledger.staking().unwrap();
    assert!(candidate.body.context == *ledger.descriptor().nam_context());
    assert_eq!(candidate.body.admission, AdmissionPolicy::NoExpiration);
    assert_eq!(candidate.body.fee, 0);
    assert!(candidate.body.nullifiers == [inputs.nullifier]);
    assert_eq!(candidate.body.outputs.len(), 1);
    assert!(
        statement.action == dpos::Action::Deposit
            && statement.nam_context == ledger.descriptor().nam_context().identity()
            && statement.native_root.bytes() == ledger.root()
            && statement.checkpoint == staking.checkpoint()
            && statement.binding == staking.binding()
            && statement.genesis_owner == inputs.owner
            && statement.payout_atoms == 0
            && statement.outputs.len() == 1
            && statement.outputs[0].1 == claim.metadata
            && claim.metadata.pool == inputs.pool
            && claim.metadata.class == Class::PendingEntry
            && claim.metadata.role == Role::SelfBond
            && claim.metadata.units.units().unwrap() == Units::from_atoms(SELF_BOND).unwrap()
            && claim.metadata.reservation == statement.entitlement
            && claim.origin() == statement.entitlement
    );
    assert!(
        claim
            .commitment(statement.binding, statement.profile)
            .unwrap()
            == statement.outputs[0].0
    );
    claim
        .nullifier(statement.binding, statement.profile, inputs.secret.field())
        .unwrap();
    save(
        &root.join("controls/bond.json"),
        &json!({
            "pool_hex":hex::encode(inputs.pool), "source_hex":hex::encode(statement.entitlement),
            "identity_hex":hex::encode(candidate.identity().unwrap()), "sha256_hex":hex::encode(Sha256::digest(bytes)),
            "principal_atoms":SELF_BOND, "fee_atoms":0, "source_atoms":inputs.available,
            "change_atoms":inputs.available-SELF_BOND, "proof_ms":proof_ms,
            "retained_candidate_reused":proof_ms.is_none(),
        }),
    );
}
