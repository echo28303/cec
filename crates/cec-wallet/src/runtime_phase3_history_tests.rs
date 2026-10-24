//! Fresh owned prospective recovery with real archive/native verification.
//! Provider responses are genuine signed component fixtures, not a durable
//! provider campaign. Only the real verifier performs authorized guarded copies.
use super::*;
use cec_abci::{
    incremental,
    joint_head::OpenedHistoryRecovery,
    pndr_archive::Verifier,
    pndr_publication::{
        self as publication, Authority, Floor, Observation, Publication, Transport,
    },
};
use cec_core::pndr_publication as wire;
use std::sync::Mutex;

struct Published {
    binding: wire::NativeBinding,
    id: Id,
    publication: Publication,
    archive: Zeroizing<Vec<u8>>,
    descriptor: Vec<u8>,
}
struct ProviderState {
    current: Option<Published>,
    logs: [Vec<Vec<u8>>; 2],
    publications: usize,
}
struct SignedProviders {
    pair: wire::Pair,
    keys: [SigningKey; 2],
    session: Id,
    state: Mutex<ProviderState>,
    fail_before_local: AtomicBool,
}
fn random_id() -> Id {
    use rand_core::RngCore;
    let mut value = [0; 32];
    rand_core::OsRng.fill_bytes(&mut value);
    assert_ne!(value, [0; 32]);
    value
}
fn copy_publication(p: &Publication) -> Publication {
    Publication {
        statement: p.statement.clone(),
        records: p.records.clone(),
    }
}
impl SignedProviders {
    fn new(original: [u8; 160]) -> Self {
        let keys = [0, 1].map(|_| SigningKey::from_bytes(&random_id()));
        Self {
            pair: wire::Pair {
                capacity: wire::Capacity::Legacy,
                original,
                domains: [0, 1].map(|i| wire::Domain {
                    service: random_id(),
                    key: keys[i].verifying_key().to_bytes(),
                    enrollment: random_id(),
                }),
            },
            keys,
            session: random_id(),
            state: Mutex::new(ProviderState {
                current: None,
                logs: [vec![], vec![]],
                publications: 0,
            }),
            fail_before_local: AtomicBool::new(false),
        }
    }
}
impl Transport for SignedProviders {
    fn observe(&self, challenge: Id, floors: [Floor; 2]) -> [publication::Result<Observation>; 2] {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return [
                    Err(publication::Error::Guarded),
                    Err(publication::Error::Guarded),
                ];
            }
        };
        [0, 1].map(|i| {
            let current = state
                .current
                .as_ref()
                .ok_or(publication::Error::Unavailable)?;
            let pair = self
                .pair
                .identity()
                .map_err(|_| publication::Error::Protocol)?;
            let log = &state.logs[i];
            let n = usize::try_from(floors[i].revision).map_err(|_| publication::Error::Fork)?;
            if n > log.len()
                || floors[i].cut
                    != if n == 0 {
                        pair
                    } else {
                        wire::digest(&log[n - 1])
                    }
            {
                return Err(publication::Error::Fork);
            }
            let fields = wire::SnapshotFields {
                pair,
                challenge,
                generation: 1,
                session: self.session,
                head: current.binding.head,
                publication: current.id,
                revision: log.len() as u64,
                cut: log.last().map_or(pair, |r| wire::digest(r)),
                pending: [0; 32],
                ready: true,
                domain: i as u8,
            };
            let mut snapshot = fields.body().map_err(|_| publication::Error::Protocol)?;
            snapshot.extend(
                self.keys[i]
                    .sign(&wire::signature_message(&snapshot))
                    .to_bytes(),
            );
            Ok(Observation {
                snapshot,
                suffix: log[n..].to_vec(),
            })
        })
    }
    fn current_publication(&self) -> publication::Result<Publication> {
        let state = self.state.lock().map_err(|_| publication::Error::Guarded)?;
        Ok(copy_publication(
            &state
                .current
                .as_ref()
                .ok_or(publication::Error::Unavailable)?
                .publication,
        ))
    }
    fn publish(
        &self,
        candidate: &wire::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> publication::Result<Publication> {
        if archive.len() as u64 != candidate.archive_length
            || <Id>::from(Sha256::digest(archive)) != candidate.archive_digest
            || descriptor.is_empty()
        {
            return Err(publication::Error::Protocol);
        }
        let mut state = self.state.lock().map_err(|_| publication::Error::Guarded)?;
        if let Some(old) = &state.current {
            if old.binding == *candidate {
                if old.archive.as_slice() != archive || old.descriptor != descriptor {
                    return Err(publication::Error::Protocol);
                }
                return Ok(copy_publication(&old.publication));
            }
            if candidate.parent != old.binding.head || candidate.command_kind == 3 {
                return Err(publication::Error::Protocol);
            }
        } else if candidate.command_kind != 3 || candidate.parent != [0; 32] {
            return Err(publication::Error::Protocol);
        }
        let pair = self
            .pair
            .identity()
            .map_err(|_| publication::Error::Protocol)?;
        // Component providers retain the exact encrypted archive and descriptor.
        // Associations bind those actual bytes, each original domain and command.
        let members = [0, 1].map(|i| {
            let mut member = [0; wire::MEMBER_BYTES];
            member[..32].copy_from_slice(&self.pair.domains[i].enrollment);
            member[32..64].copy_from_slice(&candidate.archive_digest);
            member[64..96].copy_from_slice(&wire::digest(descriptor));
            member[96..128].copy_from_slice(&candidate.command);
            member[128..136].copy_from_slice(&candidate.archive_length.to_be_bytes());
            member[136..].copy_from_slice(&(i as u32).to_be_bytes());
            member
        });
        let statement = wire::Statement {
            capacity: self.pair.capacity,
            pair,
            request: random_id(),
            kind: wire::PUBLISH,
            generation: 1,
            session: self.session,
            native: candidate.clone(),
            intents: members,
            closure: [0, 1].map(|i| {
                let mut set = [0; 64];
                set[..32].copy_from_slice(&self.pair.domains[i].service);
                set[32..].copy_from_slice(&candidate.archive_digest);
                wire::Closure {
                    root: members[i],
                    members: vec![members[i]],
                    sets: vec![set],
                }
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let id = statement
            .identity()
            .map_err(|_| publication::Error::Protocol)?;
        let mut records = Vec::<Vec<u8>>::new();
        for (phase, domain) in [
            (wire::PREPARED_A, 0usize),
            (wire::PREPARED_B, 1),
            (wire::COMMIT, 0),
            (wire::RESOLVED_COMMIT, 1),
            (wire::SETTLED_COMMIT, 0),
        ] {
            let log = &mut state.logs[domain];
            let fields = wire::RecordFields {
                pair,
                request: statement.request,
                statement: id,
                revision: log.len() as u64 + 1,
                previous: log.last().map_or(pair, |r| wire::digest(r)),
                peer_record: records.last().map_or([0; 32], |r| wire::digest(r)),
                phase,
                domain: domain as u8,
            };
            let mut record = fields.body().map_err(|_| publication::Error::Protocol)?;
            record.extend(
                self.keys[domain]
                    .sign(&wire::signature_message(&record))
                    .to_bytes(),
            );
            log.push(record.clone());
            records.push(record);
        }
        let p = Publication {
            statement: statement
                .encode()
                .map_err(|_| publication::Error::Protocol)?,
            records: records
                .try_into()
                .map_err(|_| publication::Error::Protocol)?,
        };
        let result = copy_publication(&p);
        state.current = Some(Published {
            binding: candidate.clone(),
            id,
            publication: p,
            archive: Zeroizing::new(archive.to_vec()),
            descriptor: descriptor.to_vec(),
        });
        state.publications += 1;
        Ok(result)
    }
    fn before_materialize(&self, candidate: &wire::NativeBinding) -> publication::Result<()> {
        if candidate.command_kind == 2 && self.fail_before_local.swap(false, Ordering::SeqCst) {
            return Err(publication::Error::Unavailable);
        }
        Ok(())
    }
}

fn archive_verifier(root: &Path) -> Arc<Verifier> {
    private_dir(root);
    let executable = PathBuf::from(
        std::env::var_os("CEC_PHASE3_ARCHIVE_VERIFIER").expect("P3_ARCHIVE_VERIFIER_PIN"),
    );
    let hash: Id = hex::decode(
        std::env::var("CEC_PHASE3_ARCHIVE_VERIFIER_SHA256").expect("P3_ARCHIVE_VERIFIER_SHA"),
    )
    .unwrap()
    .try_into()
    .unwrap();
    Arc::new(Verifier::pin(&executable, hash, root, 120).unwrap())
}

// All signer seeds are fresh RAM DATA. The helper only authors signed native
// fixture bytes; ApplicationGenesis and common replay independently verify them.
fn pndr_helper(
    plan: &Plan,
    root: &Path,
    name: &str,
    role: &str,
    request: serde_json::Value,
    seeds: Option<&[u8]>,
) {
    use std::{
        io::Write,
        os::unix::{fs::OpenOptionsExt, process::CommandExt},
    };
    let path = root.join(format!("{name}-request.json"));
    let raw = serde_json::to_vec(&request).unwrap();
    write600(&path, &raw);
    plan.read(&plan.wrapper_binary, 128 * 1024 * 1024);
    plan.read(&plan.wrapper_source, 4 * 1024 * 1024);
    let log = |suffix| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(root.join(format!("{name}.{suffix}")))
            .unwrap()
    };
    let child = std::process::Command::new(&plan.wrapper_binary.path)
        .arg(format!("-test.run=^{role}$"))
        .arg("-test.timeout=300s")
        .env_clear()
        .env("GOMAXPROCS", "2")
        .env("CEC_PHASE3_PNDR_REQUEST", &path)
        .env("CEC_PHASE3_PNDR_REQUEST_SHA256", sha(&raw))
        .env("CEC_PHASE3_PNDR_SOURCE_SHA256", &plan.wrapper_source.sha256)
        .stdin(if seeds.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(log("stdout"))
        .stderr(log("stderr"))
        .process_group(0)
        .spawn()
        .unwrap();
    let mut owned = OwnedWrapperChild {
        child,
        terminal: false,
    };
    if let Some(seeds) = seeds {
        assert_eq!(seeds.len(), 128);
        owned.child.stdin.take().unwrap().write_all(seeds).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if let Some(status) = owned.child.try_wait().unwrap() {
            owned.terminal = true;
            assert!(status.success(), "P3_PNDR_HELPER_FAILED");
            break;
        }
        assert!(Instant::now() < deadline, "P3_PNDR_HELPER_TIMEOUT");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(read_bounded(&path, 8 * 1024 * 1024), raw);
    plan.read(&plan.wrapper_binary, 128 * 1024 * 1024);
    plan.read(&plan.wrapper_source, 4 * 1024 * 1024);
}

fn pndr_fixture(root: &Path, plan: &Plan) -> Fixture {
    private_dir(root);
    let (raw, public, native, cec) = fresh_descriptor();
    let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    value["schema_version"] = serde_json::json!("cec-network-descriptor-pndr-public-v1");
    value.as_object_mut().unwrap().remove("recovery_contract");
    value["profile_id_hex"] =
        serde_json::json!(hex::encode(cec_crypto::pndr_public::descriptor_id()));
    value["base_profile_id_hex"] =
        serde_json::json!(hex::encode(cec_crypto::reference_profile_id()));
    value["consensus_limits"]["max_transaction_bytes"] =
        serde_json::json!(cec_crypto::pndr_public::T_LEN);
    let raw = cec_core::cj::encode(&value).unwrap();
    let descriptor = cec_ledger::NetworkDescriptor::parse_pndr_evaluation(&raw).unwrap();
    let wallet = root.join("wallet");
    let keyring = root.join("keyring");
    let setup = WalletSetup::create(
        &wallet,
        &keyring,
        descriptor.network_id(),
        descriptor.profile_id(),
    )
    .unwrap();
    let address = setup.receiver().unwrap();
    let receiver = crate::address::decode_address(&address, &descriptor.network_id()).unwrap();
    let crypto = plan.crypto();
    let generated = cec_ledger::generate_genesis(
        &crypto,
        &descriptor,
        &[
            cec_crypto::PaymentOutput::new(receiver, 101),
            cec_crypto::PaymentOutput::new(receiver, 101),
        ],
    )
    .unwrap();
    let ledger = cec_ledger::Ledger::initialize_pndr_evaluation(
        &crypto,
        &raw,
        &generated.metadata,
        &generated.bundles,
    )
    .unwrap();
    let wrapper = cec_abci::genesis::EngineAppState {
        network_descriptor: raw,
        crypto_profile_descriptor: plan.read(&plan.profile, 1024 * 1024),
        genesis_metadata: generated.metadata,
        genesis_bundles: generated.bundles,
        config_hash: ledger.context().config,
    };
    let engine = root.join("engine-genesis.json");
    let app: serde_json::Value = serde_json::from_slice(&wrapper.encode().unwrap()).unwrap();
    pndr_helper(
        plan,
        root,
        "genesis",
        "TestPhase3PndrGenesisWrapper",
        serde_json::json!({
            "schema":"cec-phase3-pndr-genesis-wrapper-v1", "output":engine,
            "chain_id":ledger.chain_id(),"app_hash_hex":hex::encode(ledger.state_hash()),
            "app_state":app,"native_public_keys_hex":public,
        }),
        None,
    );
    let cache = root.join("blocks");
    let pages = root.join("public-pages");
    private_dir(&cache);
    private_dir(&pages);
    let mut value: serde_json::Value =
        serde_json::from_slice(&plan.read(&plan.template_config, 65536)).unwrap();
    value["wallet_dir"] = serde_json::json!(wallet);
    value["keyring_dir"] = serde_json::json!(keyring);
    value["engine_genesis_file"] = serde_json::json!(engine);
    value["expected_engine_sha256"] =
        serde_json::json!(sha(&read_bounded(&engine, 8 * 1024 * 1024)));
    value["expected_config_hash"] = serde_json::json!(hex::encode(ledger.context().config));
    value["history_cache"] = serde_json::json!(cache);
    value["public_pages_v2"] = serde_json::json!(pages);
    value["proof_threads"] = serde_json::json!(2);
    let config_path = root.join("config.json");
    write600(&config_path, &serde_json::to_vec(&value).unwrap());
    let config = Config::read(&config_path).unwrap();
    let profile = plan.read(&plan.profile, 1024 * 1024);
    let lock = plan.read(&plan.lock, 1024 * 1024);
    let vk = plan.read(&plan.vk, 1024 * 1024);
    let cargo = plan.read(&plan.cargo, 4 * 1024 * 1024);
    let genesis = Arc::new(
        ApplicationGenesis::load_pndr_evaluation_with_cancel(
            &plan.observer.path,
            &engine,
            cec_api::id(&config.expected_engine_sha256).unwrap(),
            ledger.context().config,
            cec_crypto::ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&lock),
                verification_key: Some(&vk),
                cargo_lock: Some(&cargo),
            },
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(300),
        )
        .unwrap(),
    );
    assert!(genesis.ledger().descriptor().is_pndr_public_candidate());
    assert!(!genesis.ledger().descriptor().recovery_enabled());
    assert_eq!(genesis.ledger().state_hash(), ledger.state_hash());
    assert_eq!(
        (
            ledger.height(),
            ledger.issued(),
            ledger.burned(),
            ledger.tree_size()
        ),
        (0, 202, 0, 2)
    );
    assert_eq!(config.native_observer, plan.observer.path);
    drop(setup);
    Fixture {
        config,
        genesis,
        address,
        signers: Some(FixtureSigners {
            native,
            cec,
            public,
        }),
    }
}

fn pndr_entry(f: &Fixture, payment: &[u8]) -> Vec<u8> {
    let ledger = f.genesis.ledger();
    let tx = ledger.descriptor().payment_id(payment).unwrap();
    let certificate = |phase| {
        let votes = (0..ledger.descriptor().roster().quorum())
            .map(|i| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: signing_key(&f.signers.as_ref().unwrap().cec, i)
                    .sign(&ledger.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .unwrap()
    };
    let mut out = Vec::new();
    cec_core::wire::put_bytes(
        &mut out,
        &Receipt::encode(
            payment,
            &certificate(Phase::Reserve),
            &certificate(Phase::Publish),
        )
        .unwrap(),
    )
    .unwrap();
    out
}
fn publish_pndr(schedule: &Schedule, f: &mut Fixture, plan: &Plan, name: &str) {
    let root = f.config.engine_genesis_file.parent().unwrap();
    let output = root.join(name);
    let mut rows = schedule.rows.clone();
    for row in &mut rows {
        row["schema"] = serde_json::json!("cec-phase3-pndr-signed-schedule-row-v1");
    }
    let signers = f.signers.as_ref().unwrap();
    pndr_helper(
        plan,
        root,
        name,
        "TestPhase3PndrSignedReplayFixture",
        serde_json::json!({
            "schema":"cec-phase3-pndr-signed-prefix-request-v1", "engine_genesis_file":f.config.engine_genesis_file,
            "engine_genesis_sha256":sha(&read_bounded(&f.config.engine_genesis_file,8*1024*1024)),
            "output_directory":output,"native_public_keys_hex":signers.public,"rows":rows,
        }),
        Some(&signers.native),
    );
    f.config.history_cache = output;
}

fn pndr_initial(f: &Fixture, binary: bool) -> WalletV2 {
    let (setup, identity) = crate::pndr_import_history::preflight_native_initial(
        &f.config.wallet_dir,
        &f.config.keyring_dir,
        &f.genesis,
    )
    .unwrap();
    private_dir(&f.objects());
    private_dir(&f.objects().join("objects"));
    let head = OpenedJointHead::create_fresh(
        &f.config.keyring_dir,
        &f.objects().join("objects"),
        f.context(),
        identity,
    )
    .unwrap();
    let bootstrap = if binary {
        incremental::bootstrap
    } else {
        incremental::qualification_bootstrap_legacy
    };
    let completed = bootstrap(
        &f.genesis,
        &head,
        &f.pages(),
        &f.config.native_observer,
        &f.config.engine_genesis_file,
        &f.config.history_cache,
        1,
    )
    .unwrap();
    let engine = IndexedStore::stage_joint_fresh(&f.objects(), head).unwrap();
    let store =
        WalletStore::stage_fresh(engine, setup.seed, &f.genesis, setup.next_receiver).unwrap();
    crate::pndr_import_history::qualification_initialize_pndr(
        store,
        &f.genesis,
        completed,
        &f.pages(),
    )
    .unwrap()
}

// This is the same genuine public proof construction used by the maintained
// efficiency_02_fixture example; randomness and spend keys are fresh RAM only.
fn public_payment(
    ledger: &cec_ledger::Ledger,
    input: cec_crypto::SpendInput,
    output: cec_crypto::PaymentOutput,
) -> Vec<u8> {
    use cec_crypto::pndr_public as public;
    use orchard::{
        builder::{Builder, BundleType},
        circuit::ProvingKey,
        keys::SpendAuthorizingKey,
    };
    use rand_core_10::UnwrapErr;
    let mut rng = UnwrapErr(rand_10::rngs::SysRng);
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(2),
        },
        cec_crypto::VERSION,
        cec_crypto::PAYMENT_FLAGS,
        ledger.tree().root(),
    )
    .unwrap();
    builder
        .add_spend(
            cec_crypto::FullViewingKey::from(&input.spending_key),
            input.note,
            input.path,
        )
        .unwrap();
    builder
        .add_output(
            None,
            output.address,
            orchard::value::NoteValue::from_raw(output.value),
            output.memo,
        )
        .unwrap();
    let (unsigned, _) = builder.build::<i64>(&mut rng).unwrap().unwrap();
    let effects = public::Effects {
        native_version: 3,
        header: ledger.payment_context().header_bytes().unwrap(),
        genesis: ledger.genesis_hash(),
        flags: unsigned.flag_byte(),
        count: 2,
        balance: *unsigned.value_balance(),
        anchor: unsigned.anchor().to_bytes(),
        actions: std::array::from_fn(|i| {
            let a = &unsigned.actions()[i];
            public::Action {
                cv: a.cv_net().to_bytes(),
                nf: a.nullifier().to_bytes(),
                rk: a.rk().into(),
                cmx: a.cmx().to_bytes(),
            }
        }),
    };
    let pk = ProvingKey::build(cec_crypto::VERSION.circuit_version());
    let proven = unsigned.create_proof(&pk, &mut rng).unwrap();
    let keys = [SpendAuthorizingKey::from(&input.spending_key)];
    let preview = proven
        .clone()
        .apply_signatures(&mut rng, [0; 32], &keys)
        .unwrap();
    let digest = public::authorization_digest(&effects, preview.authorization().proof().as_ref());
    let signed = proven.apply_signatures(&mut rng, digest, &keys).unwrap();
    public::Candidate {
        effects,
        proof: signed.authorization().proof().as_ref().try_into().unwrap(),
        signatures: std::array::from_fn(|i| signed.actions()[i].authorization().into()),
        binding: signed.authorization().binding_signature().into(),
    }
    .encode()
}
fn external_payment_pair(f: &Fixture) -> Vec<Vec<u8>> {
    let setup = WalletSetup::read_data(&f.config.wallet_dir, &f.config.keyring_dir).unwrap();
    let sk =
        cec_crypto::SpendingKey::from_zip32_seed(&setup.seed, 1, zip32::AccountId::ZERO).unwrap();
    let fvk = crate::retained_viewing_key(&sk);
    let recipient =
        cec_crypto::SpendingKey::from_zip32_seed(&random_id(), 1, zip32::AccountId::ZERO).unwrap();
    let address =
        crate::retained_viewing_key(&recipient).address_at(0u32, cec_crypto::Scope::External);
    assert!(address != fvk.address_at(0u32, cec_crypto::Scope::External));
    let ledger = f.genesis.ledger();
    let notes = ledger.genesis_entries()[0].trial_decrypt(&fvk.to_ivk(cec_crypto::Scope::External));
    assert_eq!(notes.len(), 2);
    let payments = notes
        .iter()
        .map(|note| {
            public_payment(
                ledger,
                cec_crypto::SpendInput {
                    spending_key: cec_crypto::SpendingKey::from_bytes(*sk.to_bytes()).unwrap(),
                    note: note.note.clone(),
                    path: ledger.tree().witness(note.action_index as u64).unwrap(),
                },
                cec_crypto::PaymentOutput::new(address, 100),
            )
        })
        .collect();
    payments
}

#[test]
#[ignore = "fresh pinned owned fixtures; authorized real verifier scratch copies"]
fn genuine_archived_legacy_and_mixed_prospective_recovery() {
    let plan = Plan::load();
    plan.verify();
    let base = plan.fixture_root.join("phase3-history-layouts");
    private_dir(&base);
    let mut results = Vec::new();
    for (label, binary_parent, legacy_target) in [
        ("archived-legacy", false, true),
        ("archived-mixed", false, false),
        ("archived-binary-parent", true, false),
    ] {
        let root = base.join(label);
        let mut f = pndr_fixture(&root, &plan);
        let payments = external_payment_pair(&f);
        let mut schedule = Schedule::new(&f);
        let first = pndr_entry(&f, &payments[0]);
        schedule.append(
            &f.genesis.crypto(),
            timestamp(1_700_000_000, 0, 1),
            vec![first],
        );
        publish_pndr(&schedule, &mut f, &plan, "height1");
        let first_cache = f.config.history_cache.clone();
        let mut wallet = pndr_initial(&f, binary_parent);
        let original =
            crate::wallet_store::pndr_recovery::joint_enrollment(&mut wallet.store).unwrap();
        let wallet_id: Id = original.0[128..].try_into().unwrap();
        let providers = Arc::new(SignedProviders::new(original.0));
        let verifier_root = root.join("archive-verifier");
        let verifier = archive_verifier(&verifier_root);
        let floor = Floor::genesis(&providers.pair).unwrap();
        let authority = Arc::new(
            Authority::connect(
                providers.pair.clone(),
                1,
                providers.session,
                [floor; 2],
                providers.clone(),
                verifier,
            )
            .unwrap(),
        );
        let bootstrap_archive = root.join("bootstrap.native");
        crate::wallet_store::pndr_recovery::export_joint(
            &mut wallet.store,
            &original,
            &bootstrap_archive,
        )
        .unwrap();
        wallet
            .store
            .bootstrap_pndr_publication(
                authority.clone(),
                read_bounded(&bootstrap_archive, 64 * 1024 * 1024),
            )
            .unwrap();
        let parent = Zeroizing::new(
            wallet
                .store
                .joint_head()
                .unwrap()
                .selected_head_bytes()
                .unwrap(),
        );
        let parent_descriptor = wallet
            .store
            .joint_head()
            .unwrap()
            .selected_backup_objects()
            .unwrap()
            .into_iter()
            .find_map(|(_, raw)| PagedStateDescriptor::decode(&raw).ok().map(|_| raw))
            .unwrap();
        assert_eq!(
            PagedStateDescriptor::decode(&parent_descriptor)
                .unwrap()
                .payment_binary_from(),
            if binary_parent { Some(0) } else { None }
        );
        assert_eq!(wallet.store.metadata().unwrap().public_scan_count, 1);
        let second = pndr_entry(&f, &payments[1]);
        schedule.append(
            &f.genesis.crypto(),
            timestamp(1_700_000_000, 1, 2),
            vec![second],
        );
        publish_pndr(&schedule, &mut f, &plan, "height2");
        exact_prefix(&first_cache, &f.config.history_cache, 1);
        assert_eq!(schedule.ledger.committed_payments().len(), 2);
        let start = if legacy_target {
            incremental::qualification_legacy_suffix(
                &f.genesis,
                wallet.store.joint_head().unwrap(),
                &f.pages(),
            )
            .unwrap()
        } else {
            wallet.begin_runtime_suffix(&f.genesis, &f.pages()).unwrap()
        };
        let completed = start
            .replay_with_cancel(
                &f.genesis,
                &f.pages(),
                &f.config.native_observer,
                &f.config.engine_genesis_file,
                &f.config.history_cache,
                2,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap();
        providers.fail_before_local.store(true, Ordering::SeqCst);
        assert!(
            crate::pndr_import_history::advance_completed(
                &mut wallet,
                &f.genesis,
                completed,
                &f.pages()
            )
            .is_err()
        );
        assert!(!providers.fail_before_local.load(Ordering::SeqCst));
        assert!(
            read_bounded(&f.config.keyring_dir.join("current-head"), 4096) == parent.as_slice()
        );
        assert_eq!(providers.state.lock().unwrap().publications, 2);
        drop(wallet);
        let recovery = OpenedHistoryRecovery::open(
            &f.config.keyring_dir,
            &f.objects().join("objects"),
            f.context(),
            wallet_id,
            authority.clone(),
        )
        .unwrap();
        let target = recovery.target_snapshot().unwrap();
        assert_eq!(target.height, 2);
        assert!(recovery.parent_snapshot().unwrap().selected_head == parent.as_slice());
        let target_descriptor = target
            .metadata_objects
            .iter()
            .find_map(|(_, raw)| PagedStateDescriptor::decode(raw).ok())
            .unwrap();
        assert_eq!(
            target_descriptor.payment_binary_from(),
            if legacy_target {
                None
            } else if binary_parent {
                Some(0)
            } else {
                Some(1)
            }
        );
        drop(recovery);
        let pages = f.pages();
        let paths = crate::pndr_import_history::HistoryPaths {
            helper: &f.config.native_observer,
            engine_genesis: &f.config.engine_genesis_file,
            blocks: &f.config.history_cache,
            pages: &pages,
        };
        use incremental::QualificationHistoryLayout as BadLayout;
        let negatives = if legacy_target {
            vec![(BadLayout::ParentDefault, false)]
        } else if binary_parent {
            vec![(BadLayout::Legacy, true), (BadLayout::MovedCutoff, true)]
        } else {
            vec![
                (BadLayout::Legacy, false),
                (BadLayout::EarlierCutoff, true),
                (BadLayout::MovedCutoff, false),
            ]
        };
        let negative_count = negatives.len();
        for (layout, before_replay) in negatives {
            crate::pndr_import_history::qualification_history_layout_refused(
                &f.objects(),
                &f.config.keyring_dir,
                wallet_id,
                &f.genesis,
                &paths,
                authority.clone(),
                layout,
                before_replay,
            )
            .unwrap();
            assert!(
                read_bounded(&f.config.keyring_dir.join("current-head"), 4096) == parent.as_slice()
            );
            assert_eq!(providers.state.lock().unwrap().publications, 2);
        }
        let (mut wallet, mut view) =
            crate::pndr_import_history::reopen_publication_with_history_until(
                &f.objects(),
                &f.config.keyring_dir,
                wallet_id,
                &f.genesis,
                &paths,
                authority.clone(),
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap();
        assert_eq!(view.height(), 2);
        assert_eq!(view.state_hash(), schedule.ledger.state_hash());
        let selected = wallet.store.joint_head().unwrap();
        assert!(selected.selected_head_bytes().unwrap() == target.selected_head);
        let mut actual = selected.selected_backup_objects().unwrap();
        let mut expected = target.metadata_objects;
        actual.sort_by_key(|x| x.0);
        expected.sort_by_key(|x| x.0);
        assert!(actual == expected);
        assert_eq!(wallet.store.metadata().unwrap().public_scan_count, 2);
        for (i, payment) in payments.iter().enumerate() {
            let row = view.payment(i as u64).unwrap();
            assert!(row.payment == *payment);
            assert_eq!(
                (row.height, row.index, row.first_position),
                (i as u64 + 1, 0, 2 + 2 * i as u64)
            );
        }
        assert_eq!(
            providers.state.lock().unwrap().publications,
            2,
            "exact same retained publication must not append another certificate"
        );
        drop(view);
        drop(wallet);
        drop(authority);
        drop(providers);
        results.push(serde_json::json!({"scenario":label,"status":"PASS","native_heights":2,"payments":2,"parent_cursor":1,"target_cursor":2,"cutoff":target_descriptor.payment_binary_from(),"actual_historical_reopen":true,"exact_target_head_and_metadata":true,"negative_layout_cases":negative_count,"owned_receive_outputs":0,"provider_publications":2,"provider_scope":"signed in-memory component; not durable provider qualification","verifier_root":verifier_root}));
    }
    plan.verify();
    write600(
        &base.join("results.json"),
        &serde_json::to_vec_pretty(&results).unwrap(),
    );
    println!(
        "P3_ARCHIVED_HISTORY_PASS scenarios=3 payments=6 negatives=6 exact_historical_targets=true"
    );
}
