//! Normal-feature protected Send draft consumer with independent cold children.
//! Run in a standalone consumer manifest to avoid the wallet's test-only
//! dependencies. No financial owner, proof, chain or service is constructed.
use cec_crypto::{
    pndr_contacts::{
        BUNDLE_BODY_LEN, ContactIssuer, ContactPublicKey, FixedRequestBody, PayerRule,
        RequestContext,
    },
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_network::{
        AccountRoute, DraftFields, DraftRow, InstalledNetwork, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault, ShareDraftChoice, ShareDraftOutcome,
    },
    native_network_input::SignedInput,
    native_session::NativeWallet,
    native_share::{
        ShareExpectations, ShareReference, encode_complete_fixed_request, resolve_supplied,
        verify_complete,
    },
    pndr_api::PaymentLeg,
    protected_setup::{Credential, ProtectedSetup, Protection},
    receiving_package::ReceivingPackage,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

type Id = [u8; 32];
const SLOT: [u8; 16] = [0x10; 16];
const PASSWORD: &[u8] = b"S01 disposable protected offline share intake";
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}
fn random() -> Id {
    random_package_id().unwrap()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn binding(tag: u8) -> AccountBinding {
    let context = AccountContext {
        network: [tag; 32],
        configuration: [tag + 1; 32],
        profile: [tag + 2; 32],
        genesis: [tag + 3; 32],
    };
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [tag + 4; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    }
}
fn configuration() -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: [1; 32],
                label: "S01 A".into(),
                context: binding(10).context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [2; 32],
                label: "S01 B".into(),
                context: binding(20).context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: [1; 32] },
    )
    .unwrap()
}
fn delivery() -> Context {
    delivery_for(binding(10).context)
}
fn delivery_for(c: AccountContext) -> Context {
    Context::new(
        c.network,
        c.configuration,
        c.profile,
        c.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap()
}
fn destination() -> Id {
    cec_wallet::nam_owner_from_seed(&[0x51; 32]).unwrap()
}
fn signed_receiving(issuer: &ContactIssuer, issued: u64, until: u64) -> Vec<u8> {
    signed_receiving_for(issuer, binding(10).context, issued, until)
}
fn signed_receiving_for(
    issuer: &ContactIssuer,
    c: AccountContext,
    issued: u64,
    until: u64,
) -> Vec<u8> {
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for id in [c.network, c.configuration, c.profile, c.genesis] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(issued.to_be_bytes());
    body.extend(until.to_be_bytes());
    body.push(4);
    body.extend(destination());
    body.extend(1u64.to_be_bytes());
    // Public package DATA only; this fixture does not claim KEM custody or
    // ReadyToReceive. The entire public body has a genuine fresh contact signature.
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for n in [0x647au16, 1, 3] {
        body.extend(n.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    body
}
fn fixed(
    issuer: &ContactIssuer,
    receiving: &[u8],
    amount: u64,
    issued: u64,
    until: u64,
    payer_rule: PayerRule,
) -> Vec<u8> {
    let package = ReceivingPackage::verify(
        receiving,
        issuer.public_key(),
        &delivery(),
        destination(),
        issued + 1,
    )
    .unwrap();
    let c = binding(10).context;
    issuer
        .sign_fixed_request(FixedRequestBody {
            context: RequestContext {
                network: c.network,
                config: c.configuration,
                profile: c.profile,
                genesis: c.genesis,
            },
            requester: issuer.public_key(),
            payer_rule,
            receiving_bundle_id: package.bundle_id(),
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [9; 32],
            destination: destination(),
            asset: [0; 32],
            amount,
            memo: b"S01 deliberately exported public request".to_vec(),
            request_id: random(),
            issued_at: issued,
            expires_at: until,
        })
        .unwrap()
        .encode()
        .unwrap()
        .to_vec()
}
fn private_write(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn fresh_root() -> PathBuf {
    let base = PathBuf::from(std::env::var_os("CEC_S01_DRAFT_ROOT").expect("CEC_S01_DRAFT_ROOT"));
    assert!(base.is_absolute() && base.ends_with(".local/w16-w20/s01"));
    assert_eq!(fs::canonicalize(&base).unwrap(), base);
    let metadata = fs::symlink_metadata(&base).unwrap();
    assert!(metadata.is_dir() && metadata.permissions().mode() & 0o777 == 0o700);
    let nonce = random()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let root = base.join(format!("protected-intake-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}

const PRIVATE_NOTE: &str = "S01_ONLY_THIS_INSTALLATION_PRIVATE_ANNOTATION";

#[derive(Serialize, Deserialize)]
struct Cold {
    vault: Id,
    draft: Id,
    revision: Id,
    fields: DraftFields,
    discard: Id,
    immutable: BTreeMap<PathBuf, Id>,
    network_b_id: Id,
    network_b_revision: Id,
    network_b_fields: DraftFields,
    other_vault: Id,
    other_id: Id,
    other_revision: Id,
}

// This fresh fixture is small. Capture the actual immutable custody/catalog
// files once; draft actions may change only the existing network-view owner.
fn immutable_files(directory: &Path) -> BTreeMap<PathBuf, Id> {
    fn visit(base: &Path, path: &Path, found: &mut BTreeMap<PathBuf, Id>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(!metadata.file_type().is_symlink());
            if metadata.is_dir() {
                visit(base, &path, found);
            } else {
                assert!(metadata.is_file());
                let relative = path.strip_prefix(base).unwrap();
                if relative.components().count() == 1
                    && relative.to_str().unwrap().starts_with("network-view-v1")
                {
                    continue;
                }
                found.insert(
                    relative.to_owned(),
                    Sha256::digest(fs::read(path).unwrap()).into(),
                );
            }
        }
    }
    let mut found = BTreeMap::new();
    visit(directory, directory, &mut found);
    found
}

fn assert_immutable(directory: &Path, expected: &BTreeMap<PathBuf, Id>) {
    assert!(
        immutable_files(directory) == *expected,
        "non-draft custody state changed"
    );
    // No operational wallet, transport request directory or financial original
    // was constructed by this selected caller.
    assert!(!directory.join("wallet").exists());
    assert!(!directory.join("runtime-client").exists());
}

fn open(
    root: &Path,
    vault: Id,
) -> (
    NativeNetwork,
    NativeWallet,
    cec_wallet::native_session::Session,
    AccountRoute,
) {
    let directory = root.join("custody");
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let mut network =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    (network, wallet, session, account)
}

fn child(root: &Path, mode: &str, marker: &str) {
    let result = Command::new(std::env::current_exe().unwrap())
        .arg(mode)
        .arg(root)
        .output()
        .unwrap();
    // Runtime stderr stays in the owned private scratch, including failures.
    private_write(&root.join(format!("{mode}.stdout")), &result.stdout);
    private_write(&root.join(format!("{mode}.stderr")), &result.stderr);
    assert!(
        result.status.success(),
        "independent S01 child failed; inspect private receipt"
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains(marker));
}

fn cold(root: &Path, absent: bool) {
    let cold: Cold = serde_json::from_slice(&fs::read(root.join("cold.json")).unwrap()).unwrap();
    let directory = root.join("custody");
    let wrong = Credential::Password {
        slot: SLOT,
        password: b"S01 incorrect disposable password",
    };
    assert!(
        NativeNetwork::open_saved(&directory, cold.vault, wrong, configuration(), None).is_err()
    );
    let (mut network, mut wallet, _session, account) = open(root, cold.vault);
    let token = network.token().unwrap();
    if absent {
        assert!(network.working_draft(&token, &account).unwrap().is_none());
        // Same discard acknowledgement reconciles after a cold process and does
        // not manufacture an absent draft or a replacement financial original.
        network
            .discard_draft(&token, &account, cold.draft, cold.revision, cold.discard)
            .unwrap();
        assert!(
            network
                .working_draft(&network.token().unwrap(), &account)
                .unwrap()
                .is_none()
        );
        assert_immutable(&directory, &cold.immutable);
        wallet.lock().unwrap();
        println!("S01_DRAFT_ABSENT_COLD PASS");
        return;
    }
    let draft = network.working_draft(&token, &account).unwrap().unwrap();
    assert_eq!(draft.id, cold.draft);
    assert_eq!(draft.revision, cold.revision);
    assert!(draft.fields == cold.fields);
    assert_eq!(draft.fields.private_note, PRIVATE_NOTE);
    network.select(random(), [2; 32]).unwrap();
    let custody = ProtectedSetup::open(&directory, cold.vault, credential()).unwrap();
    let network_b = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let b = network
        .working_draft(&network.token().unwrap(), &network_b)
        .unwrap()
        .unwrap();
    assert_eq!(b.id, cold.network_b_id);
    assert_eq!(b.revision, cold.network_b_revision);
    assert!(b.fields == cold.network_b_fields);
    drop(network_b);
    network.select(random(), [1; 32]).unwrap();
    let other_directory = root.join("foreign");
    let custody = ProtectedSetup::open(&other_directory, cold.other_vault, credential()).unwrap();
    let other_account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let mut other_network = NativeNetwork::open_saved(
        &other_directory,
        cold.other_vault,
        credential(),
        configuration(),
        None,
    )
    .unwrap();
    let (mut other_wallet, other_session) =
        NativeWallet::begin_open(&other_directory, cold.other_vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
    other_network
        .attach_native(&other_wallet, &other_session)
        .unwrap();
    let other = other_network
        .working_draft(&other_network.token().unwrap(), &other_account)
        .unwrap()
        .unwrap();
    assert_eq!(other.id, cold.other_id);
    assert_eq!(other.revision, cold.other_revision);
    assert!(other.fields == cold.fields);
    assert!(
        other_network
            .working_draft(&other_network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    let second_source = network
        .working_draft(&network.token().unwrap(), &other_account)
        .unwrap()
        .unwrap();
    assert_eq!(second_source.id, cold.other_id);
    assert_eq!(second_source.revision, cold.other_revision);
    assert!(second_source.fields == cold.fields);
    assert!(
        network
            .draft(&network.token().unwrap(), &other_account, cold.draft)
            .is_err()
    );
    other_wallet.lock().unwrap();
    drop(other_network);
    drop(other_wallet);
    drop(other_account);
    drop(other_session);
    let token = network.token().unwrap();
    assert!(!format!("{draft:?}").contains(PRIVATE_NOTE));
    // The exact expected revision owns this deliberate local-only discard.
    assert!(
        network
            .discard_draft(&token, &account, cold.draft, random(), random())
            .is_err()
    );
    let token = network.token().unwrap();
    network
        .discard_draft(&token, &account, cold.draft, cold.revision, cold.discard)
        .unwrap();
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    assert_immutable(&directory, &cold.immutable);
    wallet.lock().unwrap();
    drop(network);
    drop(wallet);
    drop(account);
    println!("S01_DRAFT_REOPEN_COLD PASS");
}

// Mutation of the owned disposable encrypted selector is restored on unwind.
// No real or historical selected source is modified by these refusal cases.
struct RestoreSource {
    path: PathBuf,
    bytes: Vec<u8>,
}
impl Drop for RestoreSource {
    fn drop(&mut self) {
        fs::write(&self.path, &self.bytes).unwrap();
    }
}
fn source_refusals(root: &Path, vault: Id) {
    let path = root.join("custody/network-view-v1");
    let original = fs::read(&path).unwrap();
    let restore = RestoreSource {
        path: path.clone(),
        bytes: original.clone(),
    };
    let held = root.join("missing-selected.held");
    fs::rename(&path, &held).unwrap();
    let missing = NativeNetwork::open_saved(
        &root.join("custody"),
        vault,
        credential(),
        configuration(),
        None,
    );
    fs::rename(&held, &path).unwrap();
    assert!(missing.is_err());
    let mut corrupt = original.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    fs::write(&path, corrupt).unwrap();
    assert!(
        NativeNetwork::open_saved(
            &root.join("custody"),
            vault,
            credential(),
            configuration(),
            None
        )
        .is_err()
    );
    drop(restore);
    assert!(fs::read(&path).unwrap() == original);
}

fn run() {
    let root = fresh_root();
    let directory = root.join("custody");
    let vault = random();
    private_write(&root.join("selection.json"), &serde_json::to_vec(&serde_json::json!({
        "scope":"S01 fresh protected unapproved drafts only",
        "executable":std::env::current_exe().unwrap(),
        "vault":vault,"directory":directory,"clock":now(),
        "network_context":"explicit offline DATA; no chain/profile enrollment or monetary runtime"
    })).unwrap());
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S01 local protected draft",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let network_b = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    let mut alias = binding(10);
    alias.backend.opaque_id = [99; 32];
    let alias = AccountRoute::authenticate(&custody, &alias).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let immutable = immutable_files(&directory);
    let token = network.token().unwrap();
    assert!(network.working_draft(&token, &account).unwrap().is_none());

    // Deliberate native opening precedes acquiring caller-supplied public bytes.
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let issuer = ContactIssuer::generate().unwrap();
    let payer = ContactIssuer::generate().unwrap();
    let delivery = delivery();
    let expected = ShareExpectations {
        recipient: issuer.public_key(),
        delivery: &delivery,
        destination: destination(),
        payer: payer.public_key(),
    };
    let issued = now() - 1;
    let until = issued + 3600;
    let receiving = signed_receiving(&issuer, issued, until);
    let request = fixed(&issuer, &receiving, 17, issued, until, PayerRule::AnyPayer);
    let complete = encode_complete_fixed_request(&receiving, &request).unwrap();
    let proposal = verify_complete(&complete, &expected, now()).unwrap();
    let reference =
        ShareReference::parse(&proposal.reference("local:s01_request").unwrap().export()).unwrap();
    let proposal = resolve_supplied(
        &reference,
        "local:s01_request",
        Some(&complete),
        &expected,
        now(),
    )
    .unwrap();
    let selected = directory.join("network-view-v1");
    let unopened = fs::read(&selected).unwrap();
    intake
        .publish(&network, &wallet, &session, &account, &proposal, |p| {
            assert_eq!(p.bytes(), complete)
        })
        .unwrap();
    assert!(fs::read(&selected).unwrap() == unopened);
    let revision = random();
    let draft = match network
        .save_share_draft(
            &intake,
            &wallet,
            &session,
            &account,
            &proposal,
            ShareDraftChoice::Create { revision },
        )
        .unwrap()
    {
        ShareDraftOutcome::Saved { id, revision: got } => {
            assert_eq!(got, revision);
            id
        }
        _ => panic!("initial intake did not save"),
    };
    let initial = network
        .working_draft(&network.token().unwrap(), &account)
        .unwrap()
        .unwrap();
    assert_eq!(initial.fields.rows[0].input, complete);
    assert_eq!(initial.fields.rows[0].payment.amount, 17);
    assert_eq!(
        initial.fields.rows[0].payment.root_hex,
        hex::encode(issuer.public_key().contact_exchange_bytes())
    );
    assert_eq!(initial.fields.rows[0].payment.asset_hex, "00".repeat(32));
    // A verified incoming identity has no accepted-recipient or financial
    // capability. The existing preparation path refuses the share envelope.
    let before_preparation = fs::read(&selected).unwrap();
    assert!(
        network
            .prepare_batch(
                &network.token().unwrap(),
                &account,
                draft,
                revision,
                &[SignedInput::Unsupported {
                    bytes: proposal.bytes()
                }],
                now(),
                &wallet,
                &session
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before_preparation);
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert_eq!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &proposal,
                ShareDraftChoice::Create { revision: random() }
            )
            .unwrap(),
        ShareDraftOutcome::Duplicate {
            id: draft,
            revision
        }
    );

    let replacement = encode_complete_fixed_request(
        &receiving,
        &fixed(&issuer, &receiving, 23, issued, until, PayerRule::AnyPayer),
    )
    .unwrap();
    let replacement = verify_complete(&replacement, &expected, now()).unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert_eq!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &replacement,
                ShareDraftChoice::Create { revision: random() }
            )
            .unwrap(),
        ShareDraftOutcome::Existing {
            id: draft,
            revision
        }
    );
    let kept = fs::read(&selected).unwrap();
    assert!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &replacement,
                ShareDraftChoice::Replace {
                    id: draft,
                    parent: random(),
                    revision: random()
                }
            )
            .is_err()
    );
    assert!(fs::read(&selected).unwrap() == kept);
    let replacement_revision = random();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert_eq!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &replacement,
                ShareDraftChoice::Replace {
                    id: draft,
                    parent: revision,
                    revision: replacement_revision
                }
            )
            .unwrap(),
        ShareDraftOutcome::Saved {
            id: draft,
            revision: replacement_revision
        }
    );
    let mut fields = network
        .working_draft(&network.token().unwrap(), &account)
        .unwrap()
        .unwrap()
        .fields;
    fields.private_note = PRIVATE_NOTE.into();
    let note_revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            draft,
            Some(replacement_revision),
            note_revision,
            fields.clone(),
        )
        .unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert_eq!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &replacement,
                ShareDraftChoice::Create { revision: random() }
            )
            .unwrap(),
        ShareDraftOutcome::Duplicate {
            id: draft,
            revision: note_revision
        }
    );
    let encrypted = fs::read(&selected).unwrap();
    assert!(
        !encrypted
            .windows(PRIVATE_NOTE.len())
            .any(|w| w == PRIVATE_NOTE.as_bytes())
    );
    assert!(!format!("{fields:?}").contains(PRIVATE_NOTE));
    assert!(
        !complete
            .windows(PRIVATE_NOTE.len())
            .any(|w| w == PRIVATE_NOTE.as_bytes())
    );

    // A new mutation needs exact CAS; a second ID and a backend alias cannot
    // create a second working draft for this same source account/context.
    assert!(
        network
            .edit_draft(
                &network.token().unwrap(),
                &account,
                random(),
                None,
                random(),
                fields.clone()
            )
            .is_err()
    );
    assert!(
        network
            .edit_draft(
                &network.token().unwrap(),
                &account,
                draft,
                Some(revision),
                random(),
                fields.clone()
            )
            .is_err()
    );
    assert!(
        network
            .edit_draft(
                &network.token().unwrap(),
                &alias,
                random(),
                None,
                random(),
                fields.clone()
            )
            .is_err()
    );
    assert!(
        network
            .working_draft(&network.token().unwrap(), &alias)
            .is_err()
    );
    assert!(
        network
            .working_draft(&network.token().unwrap(), &network_b)
            .is_err()
    );
    assert!(fs::read(&selected).unwrap() == encrypted);

    // Replay an acknowledged original edit after a later current revision; the
    // old fields/revision must never replace the later protected state.
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            draft,
            Some(replacement_revision),
            note_revision,
            fields.clone(),
        )
        .unwrap();
    let mut latest = fields.clone();
    latest.memo = "recipient-visible edited message".into();
    let latest_revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            draft,
            Some(note_revision),
            latest_revision,
            latest.clone(),
        )
        .unwrap();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            draft,
            Some(replacement_revision),
            note_revision,
            fields.clone(),
        )
        .unwrap();
    let kept = network
        .working_draft(&network.token().unwrap(), &account)
        .unwrap()
        .unwrap();
    assert_eq!(kept.revision, latest_revision);
    assert!(kept.fields == latest);

    // Independently authenticated source accounts share this installation's
    // protected selector, with one separate working draft per exact account.
    let foreign_directory = root.join("foreign");
    let foreign_vault = random();
    let mut foreign = ProtectedSetup::create(
        &foreign_directory,
        foreign_vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S01 foreign disposable",
    )
    .unwrap();
    foreign.allocate_initial_catalog(credential()).unwrap();
    let mut foreign_network =
        NativeNetwork::open(&mut foreign, credential(), configuration()).unwrap();
    let foreign_route = AccountRoute::authenticate(&foreign, &binding(10)).unwrap();
    drop(foreign);
    let (mut foreign_wallet, foreign_session) =
        NativeWallet::begin_open(&foreign_directory, foreign_vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
    foreign_network
        .attach_native(&foreign_wallet, &foreign_session)
        .unwrap();
    let other_id = random();
    let other_revision = random();
    foreign_network
        .edit_draft(
            &foreign_network.token().unwrap(),
            &foreign_route,
            other_id,
            None,
            other_revision,
            fields.clone(),
        )
        .unwrap();
    assert_eq!(
        foreign_network
            .working_draft(&foreign_network.token().unwrap(), &foreign_route)
            .unwrap()
            .unwrap()
            .id,
        other_id
    );
    assert!(
        foreign_network
            .working_draft(&foreign_network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    foreign_wallet.lock().unwrap();
    drop(foreign_network);
    drop(foreign_wallet);
    drop(foreign_session);
    let foreign = foreign_route;
    assert!(
        network
            .working_draft(&network.token().unwrap(), &foreign)
            .unwrap()
            .is_none()
    );
    network
        .edit_draft(
            &network.token().unwrap(),
            &foreign,
            other_id,
            None,
            other_revision,
            fields.clone(),
        )
        .unwrap();
    let second_source = network
        .working_draft(&network.token().unwrap(), &foreign)
        .unwrap()
        .unwrap();
    assert_eq!(second_source.id, other_id);
    assert!(second_source.fields == fields);
    assert!(
        network
            .draft(&network.token().unwrap(), &foreign, draft)
            .is_err()
    );
    assert!(
        network
            .edit_draft(
                &network.token().unwrap(),
                &foreign,
                draft,
                Some(latest_revision),
                random(),
                fields.clone()
            )
            .is_err()
    );
    assert!(
        network
            .discard_draft(
                &network.token().unwrap(),
                &foreign,
                draft,
                latest_revision,
                random()
            )
            .is_err()
    );
    assert_eq!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .unwrap()
            .id,
        draft
    );
    drop(foreign);

    network.enable_testnet(random(), true).unwrap();
    let stale = network.token().unwrap();
    let stale_intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    network.select(random(), [2; 32]).unwrap();
    // Independently verified A bytes remain foreign to the native selected B
    // context even under a newly captured B intake.
    let b_intake = network
        .begin_share_intake(&wallet, &session, &network_b)
        .unwrap();
    let before_foreign = fs::read(&selected).unwrap();
    assert!(
        network
            .save_share_draft(
                &b_intake,
                &wallet,
                &session,
                &network_b,
                &proposal,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before_foreign);
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .is_err()
    );
    assert!(
        network
            .working_draft(&network.token().unwrap(), &network_b)
            .unwrap()
            .is_none()
    );
    let b_id = random();
    let b_revision = random();
    let b_fields = DraftFields {
        rows: Vec::<DraftRow>::new(),
        memo: "B separate draft".into(),
        request_id: None,
        fee: 0,
        private_note: "B installation note".into(),
    };
    network
        .edit_draft(
            &network.token().unwrap(),
            &network_b,
            b_id,
            None,
            b_revision,
            b_fields.clone(),
        )
        .unwrap();
    network.select(random(), [1; 32]).unwrap();
    assert!(network.working_draft(&stale, &account).is_err());
    let before_stale = fs::read(&selected).unwrap();
    assert!(
        network
            .save_share_draft(
                &stale_intake,
                &wallet,
                &session,
                &account,
                &proposal,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before_stale);
    assert_eq!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .unwrap()
            .revision,
        latest_revision
    );

    // The same encrypted owner admits one competing current mutation; the stale
    // writer cannot overwrite it even with a still-live native session.
    let mut external =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    external.attach_native(&wallet, &session).unwrap();
    let external_revision = random();
    external
        .edit_draft(
            &external.token().unwrap(),
            &account,
            draft,
            Some(latest_revision),
            external_revision,
            latest.clone(),
        )
        .unwrap();
    assert!(
        network
            .edit_draft(
                &network.token().unwrap(),
                &account,
                draft,
                Some(latest_revision),
                random(),
                fields.clone()
            )
            .is_err()
    );
    drop(network);
    let mut network = external;
    assert_eq!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .unwrap()
            .revision,
        external_revision
    );

    // Invalid signature, foreign independent identity, payer mismatch and expiry
    // refuse without selecting a contact, network or new draft.
    let mut tampered = complete.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(verify_complete(&tampered, &expected, now()).is_err());
    let other = ContactIssuer::generate().unwrap();
    let wrong_expected = ShareExpectations {
        recipient: other.public_key(),
        ..expected
    };
    assert!(verify_complete(&complete, &wrong_expected, now()).is_err());
    let expired_receiving = signed_receiving(&issuer, issued - 200, issued - 1);
    let expired_bytes = encode_complete_fixed_request(
        &expired_receiving,
        &fixed(
            &issuer,
            &expired_receiving,
            17,
            issued - 200,
            issued - 1,
            PayerRule::AnyPayer,
        ),
    )
    .unwrap();
    let expired = verify_complete(&expired_bytes, &expected, issued - 199).unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &expired,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );
    let restricted = encode_complete_fixed_request(
        &receiving,
        &fixed(
            &issuer,
            &receiving,
            17,
            issued,
            until,
            PayerRule::RestrictedPayer(payer.public_key()),
        ),
    )
    .unwrap();
    let wrong_payer = ShareExpectations {
        payer: other.public_key(),
        ..expected
    };
    assert!(verify_complete(&restricted, &wrong_payer, now()).is_err());
    let restricted = verify_complete(&restricted, &expected, now()).unwrap();
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    assert!(
        network
            .save_share_draft(
                &intake,
                &wallet,
                &session,
                &account,
                &restricted,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );

    // Discard is local and exact. An old discard acknowledgement cannot remove
    // a later newly created draft, even after its original was already removed.
    let discard = random();
    network
        .discard_draft(
            &network.token().unwrap(),
            &account,
            draft,
            external_revision,
            discard,
        )
        .unwrap();
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    let new_id = random();
    let new_revision = random();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            new_id,
            None,
            new_revision,
            fields.clone(),
        )
        .unwrap();
    network
        .discard_draft(
            &network.token().unwrap(),
            &account,
            draft,
            external_revision,
            discard,
        )
        .unwrap();
    assert_eq!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .unwrap()
            .id,
        new_id
    );
    assert!(
        network
            .discard_draft(
                &network.token().unwrap(),
                &account,
                draft,
                external_revision,
                random()
            )
            .is_err()
    );
    network.select(random(), [2; 32]).unwrap();
    let b = network
        .working_draft(&network.token().unwrap(), &network_b)
        .unwrap()
        .unwrap();
    assert_eq!(b.id, b_id);
    assert_eq!(b.revision, b_revision);
    assert!(b.fields == b_fields);
    network.select(random(), [1; 32]).unwrap();
    assert_immutable(&directory, &immutable);

    let late = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let token = network.token().unwrap();
    wallet.lock().unwrap();
    assert!(network.working_draft(&token, &account).is_err());
    assert!(
        network
            .edit_draft(
                &token,
                &account,
                new_id,
                Some(new_revision),
                random(),
                fields.clone()
            )
            .is_err()
    );
    assert!(
        network
            .discard_draft(&token, &account, new_id, new_revision, random())
            .is_err()
    );
    assert!(
        network
            .save_share_draft(
                &late,
                &wallet,
                &session,
                &account,
                &proposal,
                ShareDraftChoice::Create { revision: random() }
            )
            .is_err()
    );
    drop(network);
    drop(wallet);
    drop(account);
    drop(network_b);
    drop(alias);
    drop(session);
    source_refusals(&root, vault);
    private_write(
        &root.join("cold.json"),
        &serde_json::to_vec(&Cold {
            vault,
            draft: new_id,
            revision: new_revision,
            fields,
            discard: random(),
            immutable,
            network_b_id: b_id,
            network_b_revision: b_revision,
            network_b_fields: b_fields,
            other_vault: foreign_vault,
            other_id,
            other_revision,
        })
        .unwrap(),
    );
    child(&root, "--cold", "S01_DRAFT_REOPEN_COLD PASS");
    child(&root, "--absent", "S01_DRAFT_ABSENT_COLD PASS");
    println!(
        "S01_PROTECTED_DRAFTS PASS signed-intake exact-edit private-note one-per-account CAS replay network-isolation competing-writer source-account-isolation installation-isolation expiry payer tamper Lock cold-reopen cold-discard zero-financial-store-mutation"
    );
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        None => run(),
        Some("--cold") => cold(Path::new(&std::env::args_os().nth(2).unwrap()), false),
        Some("--absent") => cold(Path::new(&std::env::args_os().nth(2).unwrap()), true),
        _ => panic!("select owned S01 invocation"),
    }
}
