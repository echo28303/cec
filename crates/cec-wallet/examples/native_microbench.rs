//! Isolated, genuine-native measurements; never a network-finality benchmark.
//! Run only with an explicitly allocated local resource slot. All private fixtures
//! remain in ignored .local storage, encrypted with age and separate local identities.
use age::{secrecy::ExposeSecret, x25519};
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    ACTIONS, BODY_BYTES, BUNDLE_SELECTOR, FullViewingKey, GENESIS_FLAGS, NativeCrypto,
    PAYMENT_BYTES, PAYMENT_FLAGS, PROFILE_NAME, PaymentOutput, Scope, SpendInput, SpendingKey,
    VERSION, reference_profile_id, transaction_id, wallet_digest,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_wallet::{PaymentRequest, Wallet, address::decode_address};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use orchard::{
    Action, Bundle,
    builder::{Builder, BundleType},
    bundle::Authorized,
    circuit::{ProvingKey, VerifyingKey},
    keys::SpendAuthorizingKey,
    note::ExtractedNoteCommitment,
    value::NoteValue,
};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    hint::black_box,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const WARMUP: usize = 1;
const MEASURED: usize = 5;
const TOTAL: usize = WARMUP + MEASURED;
const VALUE: u64 = 100;

struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;

fn stage<T, E>(result: std::result::Result<T, E>, name: &'static str) -> Result<T> {
    result.map_err(|_| Failure(name))
}
fn require(condition: bool, name: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Failure(name))
    }
}
fn nanos(start: Instant) -> Result<u64> {
    stage(u64::try_from(start.elapsed().as_nanos()), "timer overflow")
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn file_sha(path: &Path) -> Result<String> {
    let mut file = stage(File::open(path), "open executing binary")?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = stage(file.read(&mut buffer), "hash executing binary")?;
        if count == 0 {
            return Ok(hex::encode(hash.finalize()));
        }
        hash.update(&buffer[..count]);
    }
}
fn private_dir(path: &Path) -> Result<()> {
    stage(
        fs::DirBuilder::new().mode(0o700).create(path),
        "create private directory",
    )
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = stage(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path),
        "create artifact",
    )?;
    stage(f.write_all(bytes), "write artifact")?;
    stage(f.sync_all(), "sync artifact")?;
    stage(
        File::open(path.parent().ok_or(Failure("artifact parent"))?).and_then(|f| f.sync_all()),
        "sync artifact directory",
    )
}
fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_new(
        path,
        &stage(
            serde_json::to_vec_pretty(value),
            "serialize public artifact",
        )?,
    )
}

/// This type deliberately has no Debug implementation. Plaintext serialization is
/// zeroized after established age encryption; the wrapping identity is owner-only.
#[derive(Serialize)]
struct FixtureSecrets {
    source_seeds: Vec<[u8; 32]>,
    validator_seeds: Vec<[u8; 32]>,
}
impl Drop for FixtureSecrets {
    fn drop(&mut self) {
        self.source_seeds.zeroize();
        self.validator_seeds.zeroize();
    }
}
impl FixtureSecrets {
    fn fresh() -> Self {
        let seeds = |count| {
            (0..count)
                .map(|_| {
                    let mut bytes = [0; 32];
                    OsRng.fill_bytes(&mut bytes);
                    bytes
                })
                .collect()
        };
        Self {
            source_seeds: seeds(TOTAL),
            validator_seeds: seeds(4),
        }
    }
    fn persist(&self, root: &Path) -> Result<()> {
        let dir = root.join("fixture-secrets");
        let keyring = root.join("fixture-keyring");
        private_dir(&dir)?;
        private_dir(&keyring)?;
        let identity = x25519::Identity::generate();
        let encoded = identity.to_string();
        write_new(
            &keyring.join("identity.txt"),
            encoded.expose_secret().as_bytes(),
        )?;
        let plaintext =
            Zeroizing::new(stage(serde_json::to_vec(self), "serialize secret fixture")?);
        let encrypted = stage(
            age::encrypt(&identity.to_public(), &plaintext),
            "encrypt secret fixture",
        )?;
        write_new(&dir.join("seeds.age"), &encrypted)
    }
    fn public_bytes_are_clean(&self, bytes: &[u8]) -> bool {
        self.source_seeds
            .iter()
            .chain(&self.validator_seeds)
            .all(|seed| {
                // These fresh canaries cover this driver's source and certificate seeds.
                // Recipient secrets are encapsulated by the production encrypted Wallet.
                let encoded = Zeroizing::new(hex::encode(seed));
                !bytes.windows(seed.len()).any(|w| w == seed)
                    && !bytes
                        .windows(encoded.len())
                        .any(|w| w == encoded.as_bytes())
            })
    }
}

struct PublicArtifacts<'a> {
    root: PathBuf,
    secrets: &'a FixtureSecrets,
    hashes: BTreeMap<String, String>,
}
impl PublicArtifacts<'_> {
    fn write(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        require(
            self.secrets.public_bytes_are_clean(bytes),
            "secret canary in public artifact",
        )?;
        write_new(&self.root.join(name), bytes)?;
        self.hashes.insert(name.to_owned(), sha(bytes));
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize)]
struct Usage {
    user_seconds: f64,
    system_seconds: f64,
    process_peak_rss_bytes: u64,
}
fn usage() -> Result<Usage> {
    let mut raw = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage writes this correctly sized buffer on success; we do not
    // read it on failure. RUSAGE_SELF includes CPU time of this process's threads.
    require(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, raw.as_mut_ptr()) } == 0,
        "getrusage",
    )?;
    let raw = unsafe { raw.assume_init() };
    let seconds = |v: libc::timeval| v.tv_sec as f64 + v.tv_usec as f64 / 1_000_000.0;
    Ok(Usage {
        user_seconds: seconds(raw.ru_utime),
        system_seconds: seconds(raw.ru_stime),
        process_peak_rss_bytes: stage(u64::try_from(raw.ru_maxrss), "RSS range")?
            .checked_mul(1024)
            .ok_or(Failure("RSS overflow"))?,
    })
}

#[derive(Serialize)]
struct Sample {
    index: usize,
    warmup: bool,
    tx_id_hex: String,
    monotonic_ns: BTreeMap<&'static str, u64>,
    sizes_bytes: BTreeMap<&'static str, usize>,
    tree_leaves_before: u64,
    tree_leaves_after: u64,
}

fn descriptor(keys: &[SigningKey]) -> Result<Vec<u8>> {
    let members = keys.iter().map(|key| {
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(seed.as_mut());
        json!({
            "cec_public_key_hex": hex::encode(key.verifying_key().to_bytes()),
            "comet_public_key_hex": hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()),
            "transport_peer_id": Keypair::generate_ed25519().public().to_peer_id().to_string(),
        })
    }).collect::<Vec<_>>();
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    stage(
        cj::encode(&json!({
            "schema_version": "cec-network-descriptor-v0", "protocol_version": 0, "epoch": 0,
            "network_nonce_hex": hex::encode(nonce), "mode": "cec",
            "profile_id_hex": hex::encode(reference_profile_id()), "roster": members,
            "fixed_fee_atomic": "1", "consensus_limits": {
                "max_transaction_bytes": 10000, "max_frame_bytes": 65536,
                "max_checkpoint_bytes": 1048576, "max_checkpoint_transactions": 64,
            },
        })),
        "descriptor encoding",
    )
}

fn certificate(
    ledger: &Ledger,
    tx: [u8; 32],
    phase: Phase,
    keys: &[SigningKey],
    indices: &[usize],
) -> Result<Certificate> {
    let votes = indices
        .iter()
        .map(|&i| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: keys[i]
                .sign(&ledger.context().statement(phase, tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    stage(
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        ),
        "honest fixture certificate",
    )
}

// Example-only CEC encoding permits timing the native proof call directly without
// exposing runtime internals. Every result is subsequently parsed and completely
// verified by the production NativeCrypto and Ledger paths.
fn encode_action<A>(out: &mut Vec<u8>, action: &Action<A>) {
    out.extend_from_slice(&action.cv_net().to_bytes());
    out.extend_from_slice(&action.nullifier().to_bytes());
    out.extend_from_slice(&<[u8; 32]>::from(action.rk()));
    out.extend_from_slice(&action.cmx().to_bytes());
    let c = action.encrypted_note();
    out.extend_from_slice(&c.epk_bytes);
    out.extend_from_slice(&c.enc_ciphertext.0);
    out.extend_from_slice(&c.out_ciphertext);
}
fn encode_body(bundle: &Bundle<Authorized, i64>) -> Vec<u8> {
    let mut body = Vec::with_capacity(BODY_BYTES);
    body.push(bundle.flag_byte());
    body.extend_from_slice(&bundle.value_balance().to_le_bytes());
    body.extend_from_slice(&bundle.anchor().to_bytes());
    body.push(ACTIONS as u8);
    for action in bundle.actions() {
        encode_action(&mut body, action);
    }
    let proof = bundle.authorization().proof().as_ref();
    body.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    body.extend_from_slice(proof);
    body
}
fn append_auth(bytes: &mut Vec<u8>, bundle: &Bundle<Authorized, i64>) {
    for action in bundle.actions() {
        bytes.extend_from_slice(&<[u8; 64]>::from(action.authorization()));
    }
    bytes.extend_from_slice(&<[u8; 64]>::from(
        bundle.authorization().binding_signature(),
    ));
}

struct Measurement<'a> {
    crypto: &'a NativeCrypto,
    proving_key: &'a ProvingKey,
    verifying_key: &'a VerifyingKey,
    ledger: &'a Ledger,
    validators: &'a [SigningKey],
}
impl Measurement<'_> {
    fn sample(
        &self,
        index: usize,
        input: &SpendInput,
        wallet: &mut Wallet,
        request: &PaymentRequest,
        public: &mut PublicArtifacts<'_>,
    ) -> Result<Sample> {
        let mut ns = BTreeMap::new();
        let payment_context = self.ledger.payment_context();
        let anchor = self.ledger.tree().root();
        let header = stage(payment_context.header_bytes(), "payment header")?;
        let mut rng = rand_core_10::UnwrapErr(rand_10::rngs::SysRng);

        let start = Instant::now();
        let mut builder = stage(
            Builder::new(
                BundleType::Transactional {
                    bundle_required: true,
                    pad_to_minimum: Some(ACTIONS as u8),
                },
                VERSION,
                PAYMENT_FLAGS,
                anchor,
            ),
            "native builder",
        )?;
        stage(
            builder.add_spend(
                FullViewingKey::from(&input.spending_key),
                input.note,
                input.path.clone(),
            ),
            "native spend",
        )?;
        stage(
            builder.add_output(
                None,
                *request.receiver(),
                NoteValue::from_raw(request.amount()),
                [0; 512],
            ),
            "native output",
        )?;
        let asks = [SpendAuthorizingKey::from(&input.spending_key)];
        let (unsigned, metadata) = stage(builder.build::<i64>(&mut rng), "native unsigned build")?
            .ok_or(Failure("empty native bundle"))?;
        let output_index = metadata
            .output_action_index(0)
            .ok_or(Failure("recipient output action"))?;
        require(
            unsigned.actions().len() == ACTIONS
                && unsigned.circuit_version() == VERSION.circuit_version(),
            "fixed circuit shape",
        )?;
        ns.insert("unsigned_builder", nanos(start)?);

        let start = Instant::now();
        let proven = stage(
            unsigned.create_proof(self.proving_key, &mut rng),
            "native proof creation",
        )?;
        ns.insert("proof_generation", nanos(start)?);

        // Same preview-signature step as the production adapter: the public
        // upstream InProgress API does not expose proof bytes before authorization.
        let start = Instant::now();
        let preview = stage(
            proven.clone().apply_signatures(rng, [0; 32], &asks),
            "preview authorization",
        )?;
        let body = encode_body(&preview);
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&body);
        let digest = wallet_digest(&bytes);
        let bundle = stage(
            proven.apply_signatures(rng, digest, &asks),
            "native authorization",
        )?;
        append_auth(&mut bytes, &bundle);
        ns.insert(
            "cec_authorization_including_preview_and_encoding",
            nanos(start)?,
        );
        require(
            bytes.len() == PAYMENT_BYTES && body.len() == BODY_BYTES,
            "CEC encoded lengths",
        )?;

        let start = Instant::now();
        stage(
            bundle.verify_proof(self.verifying_key),
            "native proof verification",
        )?;
        ns.insert("proof_verification_only", nanos(start)?);

        let start = Instant::now();
        let verified = stage(
            self.crypto
                .verify_payment(&bytes, &payment_context, self.ledger.accepted_roots()),
            "production complete payment verification",
        )?;
        ns.insert(
            "production_payment_decode_proof_all_authorization",
            nanos(start)?,
        );
        let tx = transaction_id(&bytes);
        require(*verified.tx_id() == tx, "transaction identity")?;

        // Honest local signing fixtures are deliberately outside measured strict
        // verification. They are not live validator votes or durable reservations.
        let reserve = certificate(self.ledger, tx, Phase::Reserve, self.validators, &[0, 1, 2])?;
        let publish = certificate(self.ledger, tx, Phase::Publish, self.validators, &[1, 2, 3])?;
        let reserve_bytes = stage(reserve.encode(), "reservation certificate encoding")?;
        let publish_bytes = stage(publish.encode(), "publication certificate encoding")?;
        let receipt = stage(
            Receipt::encode(&bytes, &reserve, &publish),
            "receipt encoding",
        )?;
        let mut entry = Vec::new();
        stage(put_bytes(&mut entry, &receipt), "checkpoint entry framing")?;

        let start = Instant::now();
        let decoded = stage(
            Certificate::decode(&reserve_bytes, self.ledger.descriptor().roster()),
            "certificate decoding",
        )?;
        black_box(stage(
            decoded.verify(&self.ledger.context(), self.ledger.descriptor().roster()),
            "strict Ed25519 certificate verification",
        )?);
        ns.insert("strict_certificate_decode_and_verify_q3", nanos(start)?);

        let start = Instant::now();
        let validated = stage(
            self.ledger.validate_entry(self.crypto, &entry),
            "production full receipt verification",
        )?;
        ns.insert("production_full_receipt_validation", nanos(start)?);
        require(validated.bytes() == bytes, "receipt exact payment bytes")?;

        let start = Instant::now();
        let received = stage(
            wallet.receive_final(self.crypto, &receipt, Some(request)),
            "production recipient verification and durable encrypted persistence",
        )?;
        ns.insert(
            "recipient_verify_decrypt_request_and_encrypted_sync",
            nanos(start)?,
        );
        require(received == tx, "recipient transaction identity")?;
        let balances = stage(wallet.balances(), "recipient balance classification")?;
        require(
            balances.final_not_yet_spendable == u128::from(request.amount())
                && balances.spendable == 0,
            "recipient is final but uncheckpointed",
        )?;

        // Each clone starts at the same actual genesis, not at an invented anchor.
        // The reference tree rebuilds roots/paths from full history; append alone
        // only validates native fields and appends leaves, so report both stages.
        let mut tree = self.ledger.tree().clone();
        let before = tree.len();
        let start = Instant::now();
        stage(tree.append(verified.commitments()), "native tree append")?;
        ns.insert("tree_append_two_native_commitments", nanos(start)?);
        let start = Instant::now();
        let root = tree.root();
        ns.insert("tree_root_rebuild", nanos(start)?);
        let start = Instant::now();
        let path = stage(
            tree.witness(before + output_index as u64),
            "native tree witness",
        )?;
        ns.insert("tree_witness_rebuild_depth32", nanos(start)?);
        let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(
            &verified.commitments()[output_index],
        ))
        .ok_or(Failure("verified native commitment"))?;
        require(path.root(cmx) == root, "witness root correspondence")?;

        let sizes = BTreeMap::from([
            ("proof", bundle.authorization().proof().as_ref().len()),
            ("payment", bytes.len()),
            ("reservation_certificate", reserve_bytes.len()),
            ("publication_certificate", publish_bytes.len()),
            ("receipt", receipt.len()),
        ]);
        for (kind, raw) in [
            ("payment", bytes.as_slice()),
            ("rc", &reserve_bytes),
            ("pc", &publish_bytes),
            ("receipt", &receipt),
        ] {
            public.write(&format!("sample-{index}-{kind}.bin"), raw)?;
        }
        Ok(Sample {
            index,
            warmup: index < WARMUP,
            tx_id_hex: hex::encode(tx),
            monotonic_ns: ns,
            sizes_bytes: sizes,
            tree_leaves_before: before,
            tree_leaves_after: tree.len(),
        })
    }
}

fn summary(samples: &[Sample], metric: &str) -> Value {
    let mut values = samples
        .iter()
        .filter(|s| !s.warmup)
        .map(|s| s.monotonic_ns[metric])
        .collect::<Vec<_>>();
    values.sort_unstable();
    let rank =
        |percent: usize| values[(values.len() * percent).div_ceil(100) - 1] as f64 / 1_000_000.0;
    json!({"samples": values.len(), "median_ms": rank(50), "p95_ms": rank(95), "p99_ms": rank(99)})
}
fn sources() -> BTreeMap<&'static str, String> {
    [
        (
            "Cargo.lock",
            include_bytes!("../../../Cargo.lock").as_slice(),
        ),
        (
            "Cargo.toml",
            include_bytes!("../../../Cargo.toml").as_slice(),
        ),
        (
            "crates/cec-wallet/Cargo.toml",
            include_bytes!("../Cargo.toml").as_slice(),
        ),
        (
            "crates/cec-wallet/examples/native_microbench.rs",
            include_bytes!("native_microbench.rs").as_slice(),
        ),
        (
            "crates/cec-wallet/src/lib.rs",
            include_bytes!("../src/lib.rs").as_slice(),
        ),
        (
            "crates/cec-wallet/src/secret_store.rs",
            include_bytes!("../src/secret_store.rs").as_slice(),
        ),
        (
            "crates/cec-wallet/src/address.rs",
            include_bytes!("../src/address.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/lib.rs",
            include_bytes!("../../cec-crypto/src/lib.rs").as_slice(),
        ),
        (
            "crates/cec-core/src/certificate.rs",
            include_bytes!("../../cec-core/src/certificate.rs").as_slice(),
        ),
        (
            "crates/cec-core/src/wire.rs",
            include_bytes!("../../cec-core/src/wire.rs").as_slice(),
        ),
        (
            "crates/cec-ledger/src/lib.rs",
            include_bytes!("../../cec-ledger/src/lib.rs").as_slice(),
        ),
        (
            "crates/cec-ledger/src/descriptor.rs",
            include_bytes!("../../cec-ledger/src/descriptor.rs").as_slice(),
        ),
        (
            "artifacts/crypto-profile.json",
            include_bytes!("../../../artifacts/crypto-profile.json").as_slice(),
        ),
        (
            "artifacts/crypto-lock.json",
            include_bytes!("../../../artifacts/crypto-lock.json").as_slice(),
        ),
    ]
    .into_iter()
    .map(|(name, bytes)| (name, sha(bytes)))
    .collect()
}

fn run() -> Result<()> {
    require(
        std::env::args().skip(1).collect::<Vec<_>>() == ["--run"],
        "usage: native_microbench --run",
    )?;
    let threads = stage(
        std::env::var("RAYON_NUM_THREADS")
            .unwrap_or_else(|_| "2".into())
            .parse::<usize>(),
        "proof thread count",
    )?;
    require((1..=4).contains(&threads), "proof thread budget 1..4")?;
    stage(
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global(),
        "bounded native thread pool",
    )?;
    let process_start = Instant::now();
    let started_unix_ms =
        stage(SystemTime::now().duration_since(UNIX_EPOCH), "wall clock")?.as_millis();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut random = [0; 16];
    OsRng.fill_bytes(&mut random);
    let run_id = format!("native-{started_unix_ms}-{}", hex::encode(random));
    let private_parent = workspace.join(".local/native-microbench");
    stage(
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&private_parent),
        "private run parent",
    )?;
    let private = private_parent.join(&run_id);
    private_dir(&private)?;
    write_new(
        &private.join("CEC_NATIVE_MICROBENCH_RUN"),
        run_id.as_bytes(),
    )?;
    let public_parent = workspace.join("../cec-support/evidence/p6-microbench/runs");
    stage(fs::create_dir_all(&public_parent), "public run parent")?;
    let public_root = public_parent.join(&run_id);
    private_dir(&public_root)?;
    let secrets = FixtureSecrets::fresh();
    secrets.persist(&private)?;
    let mut public = PublicArtifacts {
        root: public_root.clone(),
        secrets: &secrets,
        hashes: BTreeMap::new(),
    };
    let sources = sources();
    let executable_hash = file_sha(Path::new("/proc/self/exe"))?;
    let commit = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&workspace)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned());
    let planned = json!({
        "schema": "cec-native-microbench-plan-v1", "run_id": run_id, "status": "RUNNING",
        "warmup_samples": WARMUP, "measured_samples": MEASURED,
        "percentiles": "nearest rank; with five samples p95 and p99 are the maximum, not stable tail estimates",
        "profile_name": PROFILE_NAME, "native_circuit": format!("{:?}", VERSION.circuit_version()),
        "bundle_version": BUNDLE_SELECTOR, "native_actions": ACTIONS,
        "value_pool": format!("{:?}", VERSION.value_pool()),
        "protocol_version": format!("{:?}", VERSION.protocol_version()),
        "note_version": format!("{:?}", VERSION.note_version()),
        "payment_flags": PAYMENT_FLAGS.to_byte(VERSION).ok_or(Failure("fixed payment flags"))?,
        "genesis_flags": GENESIS_FLAGS.to_byte(VERSION).ok_or(Failure("fixed genesis flags"))?,
        "rayon_threads": threads, "executable_sha256": executable_hash, "embedded_source_sha256": sources,
        "private_runtime_directory": private, "public_evidence_directory": public_root,
    });
    public.write(
        "plan.json",
        &stage(serde_json::to_vec_pretty(&planned), "plan JSON")?,
    )?;

    let mut setup = BTreeMap::new();
    let start = Instant::now();
    let crypto = stage(
        NativeCrypto::checked_new(),
        "production native profile and known-answer startup",
    )?;
    setup.insert("production_checked_startup", nanos(start)?);
    let start = Instant::now();
    let circuit = VERSION.circuit_version();
    let proving_key = ProvingKey::build(circuit);
    let verifying_key = VerifyingKey::build(circuit);
    require(
        proving_key.circuit_version() == circuit && verifying_key.circuit_version() == circuit,
        "microbenchmark fixed key versions",
    )?;
    setup.insert(
        "separate_public_native_proving_and_verifying_keys",
        nanos(start)?,
    );
    let start = Instant::now();
    let validators = secrets
        .validator_seeds
        .iter()
        .map(SigningKey::from_bytes)
        .collect::<Vec<_>>();
    let descriptor_raw = descriptor(&validators)?;
    let descriptor = stage(
        NetworkDescriptor::parse(&descriptor_raw),
        "descriptor parsing",
    )?;
    let spending_keys = secrets
        .source_seeds
        .iter()
        .map(|seed| {
            stage(
                SpendingKey::from_zip32_seed(seed, 1, zip32::AccountId::ZERO),
                "source ZIP32 derivation",
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let outputs = spending_keys
        .iter()
        .map(|key| {
            PaymentOutput::new(
                FullViewingKey::from(key).address_at(0u32, Scope::External),
                VALUE,
            )
        })
        .collect::<Vec<_>>();
    let genesis = stage(
        generate_genesis(&crypto, &descriptor, &outputs),
        "genuine output-only genesis generation",
    )?;
    let ledger = stage(
        Ledger::initialize(
            &crypto,
            &descriptor_raw,
            &genesis.metadata,
            &genesis.bundles,
        ),
        "production genesis replay",
    )?;
    public.write("network-descriptor.json", &descriptor_raw)?;
    public.write("genesis.json", &genesis.metadata)?;
    public.write("genesis-bundles.bin", &genesis.bundles)?;
    setup.insert("fresh_roster_native_genesis_and_replay", nanos(start)?);

    let start = Instant::now();
    let mut inputs = Vec::new();
    let mut real_nullifiers = BTreeSet::new();
    let mut receivers = Vec::new();
    for (i, key) in spending_keys.into_iter().enumerate() {
        let fvk = FullViewingKey::from(&key);
        let ivk = fvk.to_ivk(Scope::External);
        let mut found = Vec::new();
        let mut first_position = 0;
        for entry in ledger.genesis_entries() {
            for note in entry.trial_decrypt(&ivk) {
                require(
                    note.note.value().inner() == VALUE,
                    "decrypted genesis amount",
                )?;
                found.push((note.note, first_position + note.action_index as u64));
            }
            first_position += ACTIONS as u64;
        }
        require(found.len() == 1, "one distinct source note per sample")?;
        let (note, position) = found.pop().ok_or(Failure("source note"))?;
        require(
            real_nullifiers.insert(note.nullifier(&fvk).to_bytes()),
            "distinct source nullifiers",
        )?;
        let path = stage(ledger.tree().witness(position), "committed source witness")?;
        inputs.push(SpendInput {
            spending_key: key,
            note,
            path,
        });
        let mut wallet = stage(
            Wallet::create(
                &private.join(format!("receiver-{i}")),
                &private.join(format!("receiver-{i}-keyring")),
                descriptor.network_id(),
                descriptor.profile_id(),
            ),
            "fresh encrypted recipient wallet",
        )?;
        let address = stage(wallet.receiver(), "fresh recipient address")?;
        let request = stage(
            PaymentRequest::from_address(
                &address,
                &descriptor.network_id(),
                VALUE - ledger.payment_context().fee,
            ),
            "recipient payment request",
        )?;
        require(
            *request.receiver()
                == stage(
                    decode_address(&address, &descriptor.network_id()),
                    "receiver address decode",
                )?,
            "receiver address correspondence",
        )?;
        stage(
            wallet.initialize_genesis(&crypto, &ledger, ledger.genesis_hash()),
            "recipient trusted genesis",
        )?;
        stage(
            wallet.export_seed(&private.join(format!("receiver-{i}-seed.age"))),
            "encrypted recipient seed archive",
        )?;
        receivers.push((wallet, request));
    }
    setup.insert(
        "source_decryption_witnesses_and_encrypted_recipients",
        nanos(start)?,
    );

    let mut samples = Vec::new();
    let measurement = Measurement {
        crypto: &crypto,
        proving_key: &proving_key,
        verifying_key: &verifying_key,
        ledger: &ledger,
        validators: &validators,
    };
    let mut measured_start = None;
    let mut measured_usage_start = None;
    for (index, (input, (wallet, request))) in inputs.iter().zip(&mut receivers).enumerate() {
        if index == WARMUP {
            measured_start = Some(Instant::now());
            measured_usage_start = Some(usage()?);
        }
        let sample = measurement.sample(index, input, wallet, request, &mut public)?;
        public.write(
            &format!("sample-{index}.json"),
            &stage(serde_json::to_vec_pretty(&sample), "sample JSON")?,
        )?;
        println!("sample={} warmup={} status=PASS", index, index < WARMUP);
        samples.push(sample);
    }
    let measured_seconds = measured_start
        .ok_or(Failure("measurement start"))?
        .elapsed()
        .as_secs_f64();
    let usage_end = usage()?;
    let usage_start = measured_usage_start.ok_or(Failure("measurement CPU start"))?;
    let cpu_seconds = usage_end.user_seconds + usage_end.system_seconds
        - usage_start.user_seconds
        - usage_start.system_seconds;
    let summaries = samples[0]
        .monotonic_ns
        .keys()
        .map(|metric| (*metric, summary(&samples, metric)))
        .collect::<BTreeMap<_, _>>();
    let limitations = vec![
        "Isolated single-process microbenchmarks, not complete payment latency, useful network throughput, native engine finality, or a matched BFT comparison.",
        "One warmup and five measured independent funded notes in one run. Nearest-rank p95/p99 both equal the observed maximum; no stable tail inference or confidence interval.",
        "Locally generated honest n=4/q=3 certificate signatures have no live validator reservation history, transport, durable vote writer, or consensus timing.",
        "Proof generation uses the exact fixed V2 public native API. Example serialization is independently accepted by production complete payment and receipt verification.",
        "Authorization includes the production-compatible preview-signature workaround, encoding, and digest; it is not pure signature timing.",
        "The recipient metric includes complete receipt/native verification, decryption, amount/ownership/commitment checks, and age-encrypted synchronous persistence.",
        "Tree operations use the actual small genesis history, append two commitments, and reconstruct a depth-32 root/path; no large-history scalability claim.",
        "No database durable-batch metric, wire traffic, compaction, disk-write volume, retained database size, network checkpoint, or recipient re-spend readiness is measured here.",
        "CPU covers the five-sample interval including fixture certificate generation and public evidence IO; peak RSS is process lifetime including setup and duplicate native key construction.",
        "Private fresh seeds and wallet journals remain under ignored owner-only .local, encrypted with age; separate owner-only plaintext wrapping identities on the same host do not protect against host compromise or copying both locations.",
        "Proof randomness comes from OS entropy. Fresh source/signing seeds and produced public proof bytes are retained; fresh reruns are not byte-deterministic.",
    ];
    let details = json!({
        "schema": "cec-native-microbench-details-v1", "status": "PASS", "run_id": run_id,
        "started_unix_ms": started_unix_ms, "code_commit": commit, "executable_sha256": executable_hash,
        "embedded_source_sha256": sources, "profile_id_hex": hex::encode(reference_profile_id()),
        "config_hash_hex": hex::encode(ledger.context().config), "network_id_hex": hex::encode(descriptor.network_id()),
        "genesis_hash_hex": hex::encode(ledger.genesis_hash()), "genesis_leaves": ledger.tree().len(),
        "distinct_funded_sources": real_nullifiers.len(), "warmup_samples": WARMUP, "measured_samples": MEASURED,
        "rayon_threads": threads, "setup_monotonic_ns": setup, "measurement_seconds": measured_seconds,
        "process_elapsed_seconds": process_start.elapsed().as_secs_f64(), "measured_cpu_seconds": cpu_seconds,
        "process_peak_rss_bytes": usage_end.process_peak_rss_bytes, "summaries": summaries,
        "samples": samples, "public_artifact_sha256": public.hashes, "limitations": limitations,
    });
    public.write(
        "details.json",
        &stage(serde_json::to_vec_pretty(&details), "details JSON")?,
    )?;
    let unmeasured = json!({"samples": 0, "median_ms": null, "p95_ms": null, "p99_ms": null});
    let schema_result = json!({
        "schema_version": "cec-benchmark-result-v0", "status": "PASS", "run_id": run_id,
        "mode": "cec", "config_hash_hex": hex::encode(ledger.context().config), "code_commit": commit,
        "measurement_seconds": measured_seconds,
        "counts": {"attempted": null, "admitted": null, "reserved": null, "final": null,
            "receiver_verified": MEASURED, "checkpointed": null, "respendable": null,
            "rejected": null, "stalled": null, "timed_out": null},
        "latencies": {"proof": summary(&samples, "proof_generation"), "reservation": unmeasured,
            "publication": unmeasured, "receiver_verification": summary(&samples, "recipient_verify_decrypt_request_and_encrypted_sync"),
            "checkpoint_lag": unmeasured, "dependent_respend": unmeasured},
        "resources": {"cpu_seconds": cpu_seconds, "peak_rss_bytes": usage_end.process_peak_rss_bytes,
            "wire_bytes": null, "logical_retained_bytes": null, "physical_storage_bytes": null},
        "limitations": limitations, "evidence_paths": ["plan.json", "details.json"],
    });
    public.write(
        "benchmark-result.json",
        &stage(
            serde_json::to_vec_pretty(&schema_result),
            "schema result JSON",
        )?,
    )?;
    write_json(
        &private.join("PUBLIC_EVIDENCE.json"),
        &json!({"run_id": run_id, "path": public_root, "sha256": public.hashes}),
    )?;
    println!(
        "{}",
        json!({"status": "PASS", "run_id": run_id, "evidence": public_root, "measured_samples": MEASURED, "warmup_samples": WARMUP})
    );
    Ok(())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("native_microbench: PANIC (details suppressed to protect fresh private fixtures)")
    }));
    if let Err(Failure(name)) = run() {
        eprintln!("native_microbench: FAIL stage={name}");
        std::process::exit(1);
    }
}
