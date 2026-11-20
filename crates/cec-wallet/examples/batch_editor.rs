//! Normal-feature protected S04 caller. A fresh account reads a fresh,
//! authenticated NAM genesis and accepts independent signed recipient offers.
//! No chain, account enrollment, financial owner or service is started.

use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis};
use cec_crypto::{
    pndr_contacts::ContactPublicKey,
    pndr_nd1::{Context, Purpose},
};
use cec_nam::note::{NATIVE, OUTPUTS};
use cec_wallet::{
    native_batch_import::ImportDialect,
    native_network::{
        AccountRoute, BatchCapacity, BatchEditor, BatchRowInput, BatchTerms, DraftView,
        InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind, ReleaseDefault,
        ShareDraftChoice, ShareDraftOutcome,
    },
    native_network_input::SignedInput,
    native_session::{LifecycleEvent, NativeWallet, PersonalRecords, RecipientTrust, Session},
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    personal_records::{BatchTemplateLeg, PersonalAccount, PersonalMutation, PersonalValue},
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use cec_wallet_catalog::{BackendReference, ImportedIdentity};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[path = "support/nam_genesis.rs"]
mod nam_genesis;
#[path = "support/recipient_offer.rs"]
mod recipient_offer;
use recipient_offer::receiving_proposal;

type Id = [u8; 32];
const SLOT: [u8; 16] = [0x24; 16];
const PASSWORD: &[u8] = b"S04 disposable batch editor fixture";
const A: Id = [0xa4; 32];
const B: Id = [0xb4; 32];
const TOKEN: Id = [0x31; 32];
const LABEL: &str = "Shared display label";
const MEMO: &str = "S04 recipient message";
const NOTE: &str = "S04 installation-private annotation";

fn random() -> Id {
    random_package_id().unwrap()
}

fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn selected_path(key: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(key).expect(key));
    assert!(path.is_absolute());
    assert_eq!(fs::canonicalize(&path).unwrap(), path);
    path
}

fn selected_id(key: &str) -> Id {
    hex::decode(std::env::var(key).expect(key))
        .unwrap()
        .try_into()
        .unwrap()
}

fn file_hash(path: &Path) -> Id {
    let mut file = fs::File::open(path).unwrap();
    let mut digest = Sha256::new();
    std::io::copy(&mut file, &mut digest).unwrap();
    digest.finalize().into()
}

fn executable_pin(key: &str) -> (PathBuf, Id) {
    let path = selected_path(key);
    let sha256 = selected_id(&format!("{key}_SHA256"));
    assert_eq!(file_hash(&path), sha256);
    (path, sha256)
}

struct PublicInputs {
    genesis: Arc<ApplicationGenesis>,
    engine: PathBuf,
    observer: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct PublicSelection {
    engine_sha256: Id,
    configuration: Id,
    profile_trust_sha256: Id,
}

fn load_public(root: &Path, cold: bool) -> PublicInputs {
    let directory = root.join("public");
    let profile_root = directory.join("profile");
    let engine = directory.join("engine-genesis.json");
    let selection_path = directory.join("selection.json");
    let (observer, _) = executable_pin("CEC_S04_OBSERVER");
    let genesis = if cold {
        let selected: PublicSelection =
            serde_json::from_slice(&fs::read(selection_path).unwrap()).unwrap();
        assert_eq!(
            file_hash(&profile_root.join("initialization-trust.json")),
            selected.profile_trust_sha256
        );
        let profile = NamProfileFiles::load(&profile_root).unwrap();
        ApplicationGenesis::load_nam(
            &observer,
            &engine,
            selected.engine_sha256,
            selected.configuration,
            profile.artifacts(),
            profile.trust(),
        )
        .unwrap()
    } else {
        mkdir(&directory);
        mkdir(&profile_root);
        // Allocations belong to disposable genesis identities distinct from
        // this source account. The roster produces no signed header.
        let allocation = cec_wallet::nam_owner_from_seed(&random()).unwrap();
        let generated = nam_genesis::generate(allocation, TOKEN);
        nam_genesis::write_profile(&profile_root, &generated, private_write);
        let validators = generated
            .native
            .iter()
            .map(|signer| {
                let key = signer.verifying_key().to_bytes();
                json!({
                    "address": hex::encode_upper(&Sha256::digest(key)[..20]),
                    "pub_key": {"type": "tendermint/PubKeyEd25519", "value": cec_api::encode(&key)},
                    "power": "10",
                    "name": "",
                })
            })
            .collect::<Vec<_>>();
        // Existing native H0 grammar. No validator, transport, or history
        // driver starts. The production observer authenticates this engine.
        let engine_bytes = serde_json::to_vec(&json!({
            "genesis_time":"2026-01-01T00:00:00Z",
            "chain_id": generated.state.chain_id(),
            "initial_height":"1",
            "consensus_params": {
                "block":{"max_bytes":"33554432","max_gas":"-1"},
                "evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},
                "validator":{"pub_key_types":["ed25519"]},
                "version":{"app":"0"},
                "abci":{"vote_extensions_enable_height":"0"},
            },
            "validators": validators,
            "app_hash": hex::encode(generated.ledger.state_hash()),
            "app_state": serde_json::from_slice::<Value>(&generated.state.encode().unwrap()).unwrap(),
        })).unwrap();
        private_write(&engine, &engine_bytes);
        let selected = PublicSelection {
            engine_sha256: Sha256::digest(&engine_bytes).into(),
            configuration: generated.ledger.context().config,
            profile_trust_sha256: file_hash(&profile_root.join("initialization-trust.json")),
        };
        private_write(&selection_path, &serde_json::to_vec(&selected).unwrap());
        ApplicationGenesis::load_nam(
            &observer,
            &engine,
            selected.engine_sha256,
            selected.configuration,
            generated.artifacts,
            &generated.trust,
        )
        .unwrap()
    };
    assert_eq!(genesis.ledger().height(), 0);
    PublicInputs {
        genesis: Arc::new(genesis),
        engine,
        observer,
    }
}

fn foreign_context(mut context: AccountContext) -> AccountContext {
    context.network[0] ^= 0x80;
    context
}

fn configuration(context: AccountContext) -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: A,
                label: "S04 NAM genesis context".into(),
                context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: B,
                label: "S04 other context".into(),
                context: foreign_context(context),
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::PublicTestnet { testnet: A },
    )
    .unwrap()
}

fn begin_open(directory: &Path, vault: Id) -> (NativeWallet, Session) {
    NativeWallet::begin_open(directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap()
}

fn create_source(
    root: &Path,
    public: &PublicInputs,
    vault: Id,
) -> (AccountBinding, PersonalAccount) {
    let directory = root.join("custody");
    let intent = SetupIntent::create(
        random(),
        vault,
        random(),
        random(),
        &directory,
        "S04 disposable native account",
        ProtectionChoice::Password { slot: SLOT },
    )
    .unwrap();
    let mut setup = NativeSetup::begin(&root.join("setup"), intent).unwrap();
    let mut custody = setup
        .create_root(
            Protection::Password {
                slot: SLOT,
                password: PASSWORD,
            },
            credential(),
        )
        .unwrap();
    let allocation = setup.allocate_initial(&mut custody, credential()).unwrap();
    let owner = setup.public_owner(&custody).unwrap();
    let empty_history = root.join("empty-history");
    mkdir(&empty_history);
    let (archive, sha256) = executable_pin("CEC_S04_ARCHIVE_WORKER");
    let env = SetupEnvironment {
        genesis: public.genesis.clone(),
        history_helper: &public.observer,
        engine_genesis: &public.engine,
        history_blocks: &empty_history,
        original_height: 0,
        archive_worker: ArchiveWorkerPin {
            path: archive,
            sha256,
        },
    };
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: BackendReference {
            opaque_id: random(),
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let request = CreateWallet {
        command_id: random()[..16].try_into().unwrap(),
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let initialized = setup
        .initialize(&mut custody, credential(), &binding, &request, &env)
        .unwrap();
    assert_eq!(initialized.verified_height, 0);
    drop(setup);
    drop(custody);

    // Anchor the personal store before pinning the final native configuration.
    let (mut wallet, session) = begin_open(&directory, vault);
    drop(
        wallet
            .open_personal_records(&session, credential())
            .unwrap(),
    );
    wallet.close().unwrap();
    let mut custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    drop(NativeNetwork::open(&mut custody, credential(), configuration(context)).unwrap());

    let personal = PersonalAccount::Derived {
        allocation,
        identity: ImportedIdentity {
            owner,
            network: context.network,
            configuration: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
        },
    };
    (binding, personal)
}

struct Source {
    wallet: NativeWallet,
    session: Session,
    account: AccountRoute,
}

struct Host {
    source: Source,
    network: NativeNetwork,
    reader: RecipientTrust,
    records: PersonalRecords,
}

fn open_host(root: &Path, vault: Id, binding: &AccountBinding) -> Host {
    let directory = root.join("custody");
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, binding).unwrap();
    drop(custody);
    let (mut wallet, session) = begin_open(&directory, vault);
    let records = wallet
        .open_personal_records(&session, credential())
        .unwrap();
    let mut network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(binding.context),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let (worker, digest) = executable_pin("CEC_S04_CONTACT_WORKER");
    let reader = wallet
        .open_recipient_trust(&session, credential(), &worker, digest)
        .unwrap();
    Host {
        source: Source {
            wallet,
            session,
            account,
        },
        network,
        reader,
        records,
    }
}

impl Source {
    fn editor(
        &self,
        network: &mut NativeNetwork,
        reader: &mut RecipientTrust,
        genesis: &ApplicationGenesis,
    ) -> BatchEditor<'_> {
        network
            .begin_batch_editor(&self.wallet, &self.session, &self.account, reader, genesis)
            .unwrap()
    }
}

fn accept_recipient(host: &mut Host, context: AccountContext, kem: &Path) -> (String, Vec<u8>) {
    let (issuer, signed) = receiving_proposal(context, kem);
    let root = hex::encode(issuer.public_key().contact_exchange_bytes());
    let action = host
        .source
        .wallet
        .recipient_contact_preview(
            &host.source.session,
            &mut host.reader,
            &host.network,
            &host.network.token().unwrap(),
            random(),
            &root,
            LABEL,
            &[cec_api::encode(&signed)],
        )
        .unwrap();
    let (_, state) = host
        .source
        .wallet
        .recipient_contact_display(&host.source.session, &host.reader, &host.network, &action)
        .unwrap();
    assert!(state == cec_wallet::pndr_api::ContactAcceptanceState::Unaccepted);
    let grant = host
        .source
        .wallet
        .approve(&host.source.session, action.authorization_preview())
        .unwrap();
    host.source
        .wallet
        .accept_recipient_contact(
            &host.source.session,
            &mut host.reader,
            &host.network,
            &action,
            &grant,
        )
        .unwrap();
    (root, signed)
}

fn leg(recipient_root: &str, asset: Id, amount: &str) -> BatchRowInput {
    BatchRowInput {
        recipient_root: recipient_root.into(),
        asset_id: hex::encode(asset),
        amount: amount.into(),
    }
}

fn table(rows: &[BatchRowInput], delimiter: char, ending: &str) -> String {
    let mut text = format!("recipient_root{delimiter}asset_id{delimiter}amount{ending}");
    for row in rows {
        text.push_str(&format!(
            "{}{delimiter}{}{delimiter}{}{ending}",
            row.recipient_root, row.asset_id, row.amount
        ));
    }
    text
}

fn local_file(root: &Path, name: &str, bytes: &[u8]) -> fs::File {
    let path = root.join(name);
    private_write(&path, bytes);
    fs::File::open(path).unwrap()
}

// This fixture's small actual financial selector and immutable object inventory
// are sampled only after contact acceptance and again when editor work is done.
fn financial_identity(root: &Path) -> (Id, Vec<(PathBuf, u64)>) {
    fn visit(path: &Path, inventory: &mut Vec<(PathBuf, u64)>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                visit(&path, inventory);
            } else {
                assert!(meta.is_file());
                inventory.push((path, meta.len()));
            }
        }
    }
    let directory = root.join("custody/account");
    let mut inventory = Vec::new();
    visit(&directory.join("wallet"), &mut inventory);
    inventory.sort();
    (
        file_hash(&directory.join("keyring/current-head")),
        inventory,
    )
}

fn current(host: &Host) -> DraftView {
    host.network
        .working_draft(&host.network.token().unwrap(), &host.source.account)
        .unwrap()
        .unwrap()
}

#[derive(Serialize, Deserialize)]
struct Cold {
    vault: Id,
    backend: BackendReference,
    draft: Id,
    revision: Id,
    draft_hash: Id,
    template: Id,
    template_revision: Id,
    template_hash: Id,
}

fn json_hash(value: &impl Serialize) -> Id {
    Sha256::digest(serde_json::to_vec(value).unwrap()).into()
}

fn save_template(
    host: &Host,
    record: Id,
    parent: Option<Id>,
    value: Option<PersonalValue>,
) -> (Id, Id) {
    let snapshot = host
        .source
        .wallet
        .mutate_personal_records(
            &host.source.session,
            &host.records,
            &PersonalMutation {
                request_id: random(),
                record_id: record,
                expected_parent: parent,
                value,
            },
        )
        .unwrap();
    let row = snapshot
        .records
        .iter()
        .find(|row| row.id == record)
        .unwrap();
    (row.revision, json_hash(row))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn check_ordinary_handoff(host: &Host, draft: &DraftView) {
    let account = host.source.account.context();
    let context = Context::new(
        account.network,
        account.configuration,
        account.profile,
        account.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let signed: Vec<_> = draft
        .fields
        .rows
        .iter()
        .map(|row| SignedInput::Receiving {
            bytes: &row.input,
            intended_contact: ContactPublicKey::parse(
                hex::decode(&row.payment.root_hex)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap(),
            expected_delivery: &context,
        })
        .collect();
    let prepared = host.network.prepare_batch(
        &host.network.token().unwrap(),
        &host.source.account,
        draft.id,
        draft.revision,
        &signed,
        now(),
        &host.source.wallet,
        &host.source.session,
    );
    assert_eq!(prepared.is_ok(), signed.len() == 1);
}

fn exercise(root: &Path, public: &PublicInputs) -> Cold {
    let began = Instant::now();
    let vault = random();
    let (binding, personal) = create_source(root, public, vault);
    let mut host = open_host(root, vault, &binding);
    let setup_ms = began.elapsed().as_millis();
    let (kem, _) = executable_pin("CEC_S04_ND1_FIXTURE");
    let recipients: Vec<_> = (0..(OUTPUTS + 1).div_ceil(2).max(2))
        .map(|_| accept_recipient(&mut host, binding.context, &kem))
        .collect();
    let [(first, _), (second, _), ..] = recipients.as_slice() else {
        unreachable!()
    };
    assert_ne!(first, second);
    let (unaccepted, _) = receiving_proposal(binding.context, &kem);
    let unaccepted = hex::encode(unaccepted.public_key().contact_exchange_bytes());
    let (foreign, wrong_bundle) = receiving_proposal(foreign_context(binding.context), &kem);
    let foreign = hex::encode(foreign.public_key().contact_exchange_bytes());
    assert!(
        host.source
            .wallet
            .recipient_contact_preview(
                &host.source.session,
                &mut host.reader,
                &host.network,
                &host.network.token().unwrap(),
                random(),
                &foreign,
                LABEL,
                &[cec_api::encode(&wrong_bundle)],
            )
            .is_err()
    );

    let before = financial_identity(root);
    let began = Instant::now();
    let rows = [
        leg(first, NATIVE, "17"),
        leg(first, TOKEN, "1.25"),
        leg(second, NATIVE, "9"),
        leg(second, TOKEN, "2.75"),
    ];
    let initial = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let csv = table(&rows[..1], ',', "\r\n");
    let csv_bytes = csv.len();
    let prefix = "invalid header before the embedded document\n";
    let mut offset = local_file(root, "offset.csv", format!("{prefix}{csv}").as_bytes());
    offset.seek(SeekFrom::Start(prefix.len() as u64)).unwrap();
    assert!(
        initial
            .preview_file(&host.network, &mut host.reader, ImportDialect::Csv, offset,)
            .is_err()
    );
    let csv = local_file(root, "chosen.csv", csv.as_bytes());
    let imported = initial
        .preview_file(&host.network, &mut host.reader, ImportDialect::Csv, csv)
        .unwrap();
    let first_revision = random();
    let ShareDraftOutcome::Saved { id, revision } = initial
        .save(
            &mut host.network,
            &mut host.reader,
            &imported,
            ShareDraftChoice::Create {
                revision: first_revision,
            },
            false,
        )
        .unwrap()
    else {
        panic!("CSV Create did not save");
    };
    assert_eq!(revision, first_revision);
    assert_eq!(current(&host).fields.rows[0].payment.amount, 17);

    let terms = BatchTerms {
        memo: MEMO.into(),
        private_note: NOTE.into(),
        selected_fee: Some(1),
    };
    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let first_only = editor
        .preview(&host.network, &mut host.reader, &rows[..1], terms.clone())
        .unwrap();
    let memo_revision = random();
    assert_eq!(
        editor
            .save(
                &mut host.network,
                &mut host.reader,
                &first_only,
                ShareDraftChoice::Replace {
                    id,
                    parent: first_revision,
                    revision: memo_revision,
                },
                false
            )
            .unwrap(),
        ShareDraftOutcome::Saved {
            id,
            revision: memo_revision
        }
    );
    check_ordinary_handoff(&host, &current(&host));

    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let note_max = u64::MAX.to_string();
    let large = [
        leg(first, NATIVE, &note_max),
        leg(second, NATIVE, &note_max),
    ];
    let wide = editor
        .preview(
            &host.network,
            &mut host.reader,
            &large,
            BatchTerms {
                selected_fee: Some(1),
                ..BatchTerms::default()
            },
        )
        .unwrap();
    editor
        .publish(&host.network, &mut host.reader, &wide, |view| {
            let summary = view.summary.as_ref().unwrap();
            assert_eq!(
                summary.asset_totals[0].amount.atoms.to_string(),
                "36893488147419103230"
            );
            assert_eq!(
                summary.cec_funding.unwrap().to_string(),
                "36893488147419103231"
            );
            assert!(summary.transaction_count.is_none());
        })
        .unwrap();
    let mixed = editor
        .preview(&host.network, &mut host.reader, &rows, terms)
        .unwrap();
    editor
        .publish(&host.network, &mut host.reader, &mixed, |view| {
            assert_eq!(view.added_audience.len(), 1);
            let summary = view.summary.as_ref().unwrap();
            assert_eq!((summary.recipient_count, summary.leg_count), (2, 4));
            assert_eq!(summary.capacity, BatchCapacity::RequiresInputPlanning);
            assert!(summary.transaction_count.is_none());
            assert_eq!(summary.asset_totals.len(), 2);
            assert_eq!(summary.asset_totals[0].asset, NATIVE);
            assert_eq!(summary.asset_totals[0].amount.atoms.to_string(), "26");
            assert_eq!(summary.asset_totals[1].asset, TOKEN);
            assert_eq!(summary.asset_totals[1].amount.atoms.to_string(), "400");
            assert_eq!(summary.asset_totals[1].amount.presentation.copy, "4");
            assert_eq!(summary.selected_fee.as_ref().unwrap().to_string(), "1");
            assert_eq!(summary.cec_funding.as_ref().unwrap().to_string(), "27");
            let roots: Vec<_> = summary
                .recipients
                .iter()
                .map(|group| hex::encode(group.root))
                .collect();
            let mut expected_roots = [first.as_str(), second.as_str()];
            expected_roots.sort_unstable();
            assert_eq!(roots, expected_roots);
            for group in &summary.recipients {
                assert_eq!(
                    group.legs.iter().map(|leg| leg.asset).collect::<Vec<_>>(),
                    [NATIVE, TOKEN],
                );
            }
        })
        .unwrap();
    let mixed_revision = random();
    let mixed_choice = ShareDraftChoice::Replace {
        id,
        parent: memo_revision,
        revision: mixed_revision,
    };
    assert!(
        editor
            .save(
                &mut host.network,
                &mut host.reader,
                &mixed,
                mixed_choice,
                false
            )
            .is_err()
    );
    assert_eq!(current(&host).revision, memo_revision);
    assert_eq!(
        editor
            .save(
                &mut host.network,
                &mut host.reader,
                &mixed,
                mixed_choice,
                true
            )
            .unwrap(),
        ShareDraftOutcome::Saved {
            id,
            revision: mixed_revision
        }
    );
    let saved = current(&host);
    assert_eq!(saved.fields.memo, MEMO);
    assert_eq!(saved.fields.private_note, NOTE);
    assert_eq!(saved.fields.fee, 1);
    assert_eq!(saved.fields.rows.len(), 4);
    for row in &saved.fields.rows {
        let contact = recipients
            .iter()
            .find(|(root, _)| root == &row.payment.root_hex)
            .unwrap();
        assert!(
            contact.1 == row.input,
            "saved signed receiving bytes changed"
        );
    }
    check_ordinary_handoff(&host, &saved);

    let current_editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let invalid_rows = [
        leg(first, NATIVE, "1.1"),
        leg(first, TOKEN, "1.25"),
        leg(first, TOKEN, "2.75"),
        leg(second, TOKEN, "18446744073709551616"),
        leg(&unaccepted, TOKEN, "1"),
        leg(&foreign, TOKEN, "1"),
        leg(second, [0x77; 32], "1"),
        leg(second, NATIVE, "=1+1"),
    ];
    let invalid_csv = table(&invalid_rows, ',', "\n");
    let invalid = current_editor
        .preview_import(
            &host.network,
            &mut host.reader,
            ImportDialect::Csv,
            invalid_csv.as_bytes(),
        )
        .unwrap();
    current_editor
        .publish(&host.network, &mut host.reader, &invalid, |view| {
            assert!(view.summary.is_none());
            assert_eq!(view.rows.len(), invalid_rows.len());
            for (offset, row) in view.rows.iter().enumerate() {
                assert_eq!(row.source_row, Some(offset + 2));
                assert!(
                    !row.errors.is_empty(),
                    "unreported error on row {}",
                    offset + 2
                );
            }
        })
        .unwrap();
    let discarded = ShareDraftChoice::Replace {
        id,
        parent: mixed_revision,
        revision: random(),
    };
    assert!(
        current_editor
            .save(
                &mut host.network,
                &mut host.reader,
                &invalid,
                discarded,
                false
            )
            .is_err()
    );
    assert_eq!(current(&host).revision, mixed_revision);
    assert!(
        current_editor
            .preview_import(
                &host.network,
                &mut host.reader,
                ImportDialect::Tsv,
                b"recipient_root\tasset_id\tamount\ntruncated\n"
            )
            .is_err()
    );

    let too_many: Vec<_> = recipients
        .iter()
        .flat_map(|(root, _)| [leg(root, NATIVE, "1"), leg(root, TOKEN, "0.01")])
        .take(OUTPUTS + 1)
        .collect();
    assert_eq!(too_many.len(), OUTPUTS + 1);
    let oversized = current_editor
        .preview(
            &host.network,
            &mut host.reader,
            &too_many,
            BatchTerms::default(),
        )
        .unwrap();
    current_editor
        .publish(&host.network, &mut host.reader, &oversized, |view| {
            assert_eq!(
                view.summary.as_ref().unwrap().capacity,
                BatchCapacity::ExceedsOutputBound
            );
        })
        .unwrap();

    let mut changed = [
        leg(second, TOKEN, "4"),
        leg(first, TOKEN, "1.25"),
        leg(second, NATIVE, "9"),
        leg(first, NATIVE, "17"),
    ];
    let tsv = table(&changed, '\t', "\n");
    let tsv_bytes = tsv.len();
    let tsv = local_file(root, "chosen.tsv", tsv.as_bytes());
    let tsv_preview = current_editor
        .preview_file(&host.network, &mut host.reader, ImportDialect::Tsv, tsv)
        .unwrap();
    let tsv_revision = random();
    assert_eq!(
        current_editor
            .save(
                &mut host.network,
                &mut host.reader,
                &tsv_preview,
                ShareDraftChoice::Replace {
                    id,
                    parent: mixed_revision,
                    revision: tsv_revision
                },
                true
            )
            .unwrap(),
        ShareDraftOutcome::Saved {
            id,
            revision: tsv_revision
        }
    );
    let retry = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    assert_eq!(
        retry
            .retry(&mut host.network, &mixed, mixed_choice, true)
            .unwrap(),
        Some(ShareDraftOutcome::Duplicate {
            id,
            revision: mixed_revision
        })
    );
    assert_eq!(current(&host).revision, tsv_revision);
    let import_ms = began.elapsed().as_millis();

    let began = Instant::now();
    let template = random();
    let pattern = |optional| PersonalValue::BatchTemplate {
        account: personal.clone(),
        name: "S04 recurring recipients".into(),
        legs: vec![
            BatchTemplateLeg {
                recipient: hex::decode(first).unwrap().try_into().unwrap(),
                asset: NATIVE,
                amount: Some(17),
            },
            BatchTemplateLeg {
                recipient: hex::decode(second).unwrap().try_into().unwrap(),
                asset: TOKEN,
                amount: optional,
            },
        ],
    };
    let (incomplete_revision, _) = save_template(&host, template, None, Some(pattern(None)));
    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let incomplete = editor
        .preview_template(
            &host.network,
            &mut host.reader,
            &host.records,
            template,
            incomplete_revision,
        )
        .unwrap();
    editor
        .publish(&host.network, &mut host.reader, &incomplete, |view| {
            assert_eq!(view.rows.len(), 2);
            assert!(view.summary.is_none());
        })
        .unwrap();
    let (template_revision, template_hash) = save_template(
        &host,
        template,
        Some(incomplete_revision),
        Some(pattern(Some(275))),
    );
    assert!(
        editor
            .publish(&host.network, &mut host.reader, &incomplete, |_| ())
            .is_err()
    );
    let removed = random();
    let (removed_parent, _) = save_template(&host, removed, None, Some(pattern(Some(275))));
    let (tombstone, _) = save_template(&host, removed, Some(removed_parent), None);
    for revision in [removed_parent, tombstone] {
        assert!(
            editor
                .preview_template(
                    &host.network,
                    &mut host.reader,
                    &host.records,
                    removed,
                    revision,
                )
                .is_err()
        );
    }
    let preview = editor
        .preview_template(
            &host.network,
            &mut host.reader,
            &host.records,
            template,
            template_revision,
        )
        .unwrap();
    let from_template_revision = random();
    assert_eq!(
        editor
            .save(
                &mut host.network,
                &mut host.reader,
                &preview,
                ShareDraftChoice::Replace {
                    id,
                    parent: tsv_revision,
                    revision: from_template_revision
                },
                false
            )
            .unwrap(),
        ShareDraftOutcome::Saved {
            id,
            revision: from_template_revision
        }
    );
    let applied = current(&host);
    assert!(applied.fields.memo.is_empty() && applied.fields.private_note.is_empty());
    assert_eq!(applied.fields.rows.len(), 2);
    assert_eq!(applied.selected_fee, None);

    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    changed[0].amount = "2.75".into();
    let proposed = editor
        .preview(
            &host.network,
            &mut host.reader,
            &changed,
            BatchTerms {
                memo: MEMO.into(),
                private_note: NOTE.into(),
                selected_fee: Some(1),
            },
        )
        .unwrap();
    let revision = random();
    let stale = ShareDraftChoice::Replace {
        id,
        parent: tsv_revision,
        revision,
    };
    assert!(
        editor
            .save(&mut host.network, &mut host.reader, &proposed, stale, true)
            .is_err()
    );
    assert_eq!(
        editor
            .save(
                &mut host.network,
                &mut host.reader,
                &proposed,
                ShareDraftChoice::Replace {
                    id,
                    parent: from_template_revision,
                    revision
                },
                true
            )
            .unwrap(),
        ShareDraftOutcome::Saved { id, revision }
    );
    let final_draft = current(&host);
    let final_hash = json_hash(&final_draft.fields);

    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let pending = editor
        .reopen(&host.network, &mut host.reader)
        .unwrap()
        .unwrap();
    let mut later = NativeNetwork::open_saved(
        &root.join("custody"),
        vault,
        credential(),
        configuration(binding.context),
        None,
    )
    .unwrap();
    later
        .attach_native(&host.source.wallet, &host.source.session)
        .unwrap();
    later.set_hide_amounts(random(), true).unwrap();
    assert!(
        editor
            .publish(&host.network, &mut host.reader, &pending, |_| ())
            .is_err()
    );
    host.network = later;
    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let pending = editor
        .reopen(&host.network, &mut host.reader)
        .unwrap()
        .unwrap();
    host.network.select(random(), B).unwrap();
    assert!(
        host.network
            .begin_batch_editor(
                &host.source.wallet,
                &host.source.session,
                &host.source.account,
                &mut host.reader,
                &public.genesis,
            )
            .is_err()
    );
    host.network.select(random(), A).unwrap();
    assert!(
        editor
            .publish(&host.network, &mut host.reader, &pending, |_| ())
            .is_err()
    );
    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let pending = editor
        .reopen(&host.network, &mut host.reader)
        .unwrap()
        .unwrap();
    assert!(
        host.source
            .wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(
        editor
            .publish(&host.network, &mut host.reader, &pending, |_| ())
            .is_err()
    );
    assert!(
        editor
            .save(
                &mut host.network,
                &mut host.reader,
                &pending,
                ShareDraftChoice::Replace {
                    id,
                    parent: revision,
                    revision: random()
                },
                false
            )
            .is_err()
    );
    assert_eq!(financial_identity(root), before);
    drop(host);
    println!(
        "S04_NATIVE_BATCH PASS setup_ms={setup_ms} editor_import_ms={import_ms} template_revocation_ms={} csv_bytes={} tsv_bytes={} recipient_acceptances={} signed_headers=0 financial_runtime=0 financial_state_changed=0",
        began.elapsed().as_millis(),
        csv_bytes,
        tsv_bytes,
        recipients.len()
    );
    Cold {
        vault,
        backend: binding.backend,
        draft: id,
        revision,
        draft_hash: final_hash,
        template,
        template_revision,
        template_hash,
    }
}

fn cold(root: &Path, public: &PublicInputs) {
    let started = Instant::now();
    let expected: Cold =
        serde_json::from_slice(&fs::read(root.join("expected.json")).unwrap()).unwrap();
    let directory = root.join("custody");
    assert!(
        NativeWallet::begin_open(&directory, expected.vault)
            .unwrap()
            .open_methods(Credential::Password {
                slot: SLOT,
                password: b"incorrect S04 fixture credential"
            })
            .is_err()
    );
    let context = public.genesis.ledger().context();
    let binding = AccountBinding {
        backend: expected.backend,
        context: AccountContext {
            network: context.network,
            configuration: context.config,
            profile: context.profile,
            genesis: public.genesis.ledger().genesis_hash(),
        },
    };
    let mut host = open_host(root, expected.vault, &binding);
    let draft = current(&host);
    assert_eq!(
        (draft.id, draft.revision),
        (expected.draft, expected.revision)
    );
    assert_eq!(json_hash(&draft.fields), expected.draft_hash);
    let personal = host
        .source
        .wallet
        .personal_records(&host.source.session, &host.records)
        .unwrap();
    let row = personal
        .records
        .iter()
        .find(|row| row.id == expected.template)
        .unwrap();
    assert_eq!(row.revision, expected.template_revision);
    assert_eq!(json_hash(row), expected.template_hash);
    let editor = host
        .source
        .editor(&mut host.network, &mut host.reader, &public.genesis);
    let draft = editor
        .reopen(&host.network, &mut host.reader)
        .unwrap()
        .unwrap();
    editor
        .publish(&host.network, &mut host.reader, &draft, |view| {
            let summary = view.summary.as_ref().unwrap();
            assert_eq!((summary.recipient_count, summary.leg_count), (2, 4));
            assert!(summary.transaction_count.is_none());
        })
        .unwrap();
    let template = editor
        .preview_template(
            &host.network,
            &mut host.reader,
            &host.records,
            expected.template,
            expected.template_revision,
        )
        .unwrap();
    editor
        .publish(&host.network, &mut host.reader, &template, |view| {
            let summary = view.summary.as_ref().unwrap();
            assert_eq!((summary.recipient_count, summary.leg_count), (2, 2));
        })
        .unwrap();
    assert!(host.source.wallet.lock().unwrap().is_none());
    println!(
        "S04_INDEPENDENT_COLD PASS fresh_authentication=1 draft=1 template=1 reopen_ms={}",
        started.elapsed().as_millis()
    );
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let root = PathBuf::from(std::env::var_os("CEC_S04_ROOT").expect("CEC_S04_ROOT"));
    let parent = root.parent().unwrap();
    assert!(root.is_absolute());
    assert_eq!(fs::canonicalize(parent).unwrap(), parent);
    assert_eq!(
        fs::metadata(parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    if args == ["--cold"] {
        assert_eq!(fs::canonicalize(&root).unwrap(), root);
        cold(&root, &load_public(&root, true));
    } else {
        assert!(args.is_empty());
        mkdir(&root);
        let setup_start = Instant::now();
        let public = load_public(&root, false);
        println!(
            "S04_NATIVE_H0 PASS authenticated_genesis=1 signed_headers=0 setup_ms={}",
            setup_start.elapsed().as_millis()
        );
        let expected = exercise(&root, &public);
        private_write(
            &root.join("expected.json"),
            &serde_json::to_vec(&expected).unwrap(),
        );
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("--cold")
            .output()
            .unwrap();
        private_write(&root.join("cold.stdout"), &output.stdout);
        private_write(&root.join("cold.stderr"), &output.stderr);
        assert!(
            output.status.success(),
            "independent S04 cold process failed, see private receipt"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("S04_INDEPENDENT_COLD PASS"));
        print!("{stdout}");
    }
}
