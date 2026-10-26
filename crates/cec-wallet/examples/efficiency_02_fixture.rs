//! Generate reusable public-only Efficiency02 fixtures; no services or retained signer stores.
use cec_core::{
    block_context::BlockContext,
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, Scope, SpendInput, SpendingKey,
    generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};
struct Fixture {
    descriptor: Vec<u8>,
    metadata: Vec<u8>,
    bundles: Vec<u8>,
    entries: Vec<Vec<u8>>,
    alternate: Vec<u8>,
    pndr: bool,
}

fn receipt(ledger: &Ledger, payment: &[u8], alternate: bool) -> Vec<u8> {
    let tx = ledger.descriptor().payment_id(payment).unwrap();
    let cert = |phase| {
        let indices: &[u8] = if alternate { &[1, 2, 3] } else { &[0, 1, 2] };
        let votes = indices
            .iter()
            .map(|&i| Vote {
                phase,
                tx,
                signer: u32::from(i),
                signature: SigningKey::from_bytes(&[i + 1; 32])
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
    let mut entry = Vec::new();
    put_bytes(
        &mut entry,
        &Receipt::encode(payment, &cert(Phase::Reserve), &cert(Phase::Publish)).unwrap(),
    )
    .unwrap();
    entry
}

fn initialize(
    crypto: &NativeCrypto,
    raw: &[u8],
    metadata: &[u8],
    bundles: &[u8],
    pndr: bool,
) -> Ledger {
    if pndr {
        #[cfg(feature = "pndr-ledger-candidate")]
        {
            return Ledger::initialize_pndr_evaluation(crypto, raw, metadata, bundles).unwrap();
        }
        #[cfg(not(feature = "pndr-ledger-candidate"))]
        panic!("pndr-ledger-candidate feature required");
    }
    Ledger::initialize(crypto, raw, metadata, bundles).unwrap()
}
#[cfg(feature = "pndr-ledger-candidate")]
fn public_payment(ledger: &Ledger, input: SpendInput, output: PaymentOutput) -> Vec<u8> {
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
            FullViewingKey::from(&input.spending_key),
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

impl Fixture {
    fn generate(
        crypto: &NativeCrypto,
        pndr: bool,
        count: Option<usize>,
        bytes: Option<usize>,
    ) -> Self {
        let started = Instant::now();
        let mut descriptor: Value = serde_json::from_slice(include_bytes!(
            "../../../artifacts/ledger-vectors/network-descriptor.json"
        ))
        .unwrap();
        if pndr {
            #[cfg(feature = "pndr-ledger-candidate")]
            {
                descriptor["schema_version"] = json!("cec-network-descriptor-pndr-public-v1");
                descriptor["profile_id_hex"] =
                    json!(hex::encode(cec_crypto::pndr_public::descriptor_id()));
                descriptor["base_profile_id_hex"] =
                    json!(hex::encode(cec_crypto::reference_profile_id()));
                descriptor["consensus_limits"]["max_transaction_bytes"] =
                    json!(cec_crypto::pndr_public::T_LEN);
            }
        }
        if let Some(count) = count {
            descriptor["consensus_limits"]["max_checkpoint_transactions"] = json!(count);
        }
        if let Some(bytes) = bytes {
            descriptor["consensus_limits"]["max_checkpoint_bytes"] = json!(bytes);
        }
        let descriptor = cj::encode(&descriptor).unwrap();
        let parsed = if pndr {
            #[cfg(feature = "pndr-ledger-candidate")]
            {
                NetworkDescriptor::parse_pndr_evaluation(&descriptor).unwrap()
            }
            #[cfg(not(feature = "pndr-ledger-candidate"))]
            panic!("PNDR feature required")
        } else {
            NetworkDescriptor::parse(&descriptor).unwrap()
        };
        let key = generate_spending_key();
        let view = FullViewingKey::from(&key);
        let outputs =
            [0u32, 1].map(|i| PaymentOutput::new(view.address_at(i, Scope::External), 100));
        let genesis = generate_genesis(crypto, &parsed, &outputs).unwrap();
        let ledger = initialize(
            crypto,
            &descriptor,
            &genesis.metadata,
            &genesis.bundles,
            pndr,
        );
        let notes = ledger.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
        assert_eq!(notes.len(), 2);
        let mut entries = Vec::new();
        let mut alternate = Vec::new();
        for (i, note) in notes.iter().enumerate() {
            let input = SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                note: note.note,
                path: ledger.tree().witness(note.action_index as u64).unwrap(),
            };
            let output = PaymentOutput::new(view.address_at(i as u32 + 10, Scope::Internal), 99);
            let payment = if pndr {
                #[cfg(feature = "pndr-ledger-candidate")]
                {
                    public_payment(&ledger, input, output)
                }
                #[cfg(not(feature = "pndr-ledger-candidate"))]
                panic!("PNDR feature required")
            } else {
                crypto
                    .build_payment(
                        &ledger.payment_context(),
                        &[input],
                        &[output],
                        ledger.tree().root(),
                    )
                    .unwrap()
            };
            let entry = receipt(&ledger, &payment, false);
            ledger
                .validate_checkpoint_entry_with_context(
                    crypto,
                    BlockContext {
                        engine_hash: None,
                        height: 1,
                        time: None,
                    },
                    &entry,
                )
                .unwrap();
            if i == 0 {
                alternate = receipt(&ledger, &payment, true);
            }
            entries.push(entry);
        }
        assert_ne!(
            ledger.entry_id(&entries[0]).unwrap(),
            ledger.entry_id(&entries[1]).unwrap()
        );
        eprintln!(
            "EFFICIENCY02_FIXTURE {}",
            json!({"profile":if pndr {"PndrPublic"} else {"Legacy"}, "distinct_valid_payments":entries.len(), "setup_ns":started.elapsed().as_nanos().to_string(), "native_fixture_randomness":"generated once, exact bytes reused across all matched arms", "network_services":false})
        );
        Self {
            descriptor,
            metadata: genesis.metadata,
            bundles: genesis.bundles,
            entries,
            alternate,
            pndr,
        }
    }
}

fn write_fixture(root: &Path, fixture: Fixture) {
    let directory = root.join(if fixture.pndr {
        "pndr-public"
    } else {
        "legacy"
    });
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let files = [
        ("descriptor.json", fixture.descriptor),
        ("genesis-metadata.json", fixture.metadata),
        ("genesis-bundles.bin", fixture.bundles),
        ("checkpoint-entry-0.bin", fixture.entries[0].clone()),
        ("checkpoint-entry-1.bin", fixture.entries[1].clone()),
        ("checkpoint-alternate.bin", fixture.alternate),
    ];
    let mut hashes = serde_json::Map::new();
    let write = |name: &str, bytes: &[u8]| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(name))
            .unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    };
    for (name, bytes) in files {
        hashes.insert(name.into(), json!(hex::encode(Sha256::digest(&bytes))));
        write(name, &bytes);
    }
    let manifest = json!({"schema":"cec-efficiency-02-public-fixture-v1","profile":if fixture.pndr {"PndrPublic"}else{"Legacy"},"distinct_valid_payments":2,"files_sha256":hashes,"generator_sha256":hex::encode(Sha256::digest(include_bytes!("efficiency_02_fixture.rs"))),"private_material_exported":false,"network_services":false});
    write(
        "manifest.json",
        &serde_json::to_vec_pretty(&manifest).unwrap(),
    );
    fs::File::open(&directory).unwrap().sync_all().unwrap();
    println!("EFFICIENCY02_PUBLIC_FIXTURE {}", directory.display());
}
fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let boundaries = args.first().is_some_and(|v| v == "--boundaries");
    assert_eq!(args.len(), if boundaries { 3 } else { 1 });
    let root = std::path::PathBuf::from(&args[if boundaries { 2 } else { 0 }]);
    assert!(root.is_absolute());
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    if boundaries {
        let base = std::path::PathBuf::from(&args[1]);
        assert!(base.is_absolute());
        for name in ["count1", "bytes-exact2", "bytes-under2"] {
            let variant = root.join(name);
            fs::DirBuilder::new().mode(0o700).create(&variant).unwrap();
            for pndr in [false, true] {
                let exact = baseline_entry_bytes(&base, pndr);
                let (count, bytes) = match name {
                    "count1" => (Some(1), None),
                    "bytes-exact2" => (None, Some(exact)),
                    "bytes-under2" => (None, Some(exact - 1)),
                    _ => unreachable!(),
                };
                let fixture = Fixture::generate(&crypto, pndr, count, bytes);
                assert_eq!(fixture.entries.iter().map(Vec::len).sum::<usize>(), exact);
                write_fixture(&variant, fixture);
            }
            fs::File::open(&variant).unwrap().sync_all().unwrap();
        }
    } else {
        for pndr in [false, true] {
            write_fixture(&root, Fixture::generate(&crypto, pndr, None, None));
        }
    }
    fs::File::open(&root).unwrap().sync_all().unwrap();
}

fn baseline_entry_bytes(base: &Path, pndr: bool) -> usize {
    let root = base.join(if pndr { "pndr-public" } else { "legacy" });
    let read = |name: &str| {
        let path = root.join(name);
        let m = fs::symlink_metadata(&path).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink() && m.len() <= 64 * 1024);
        fs::read(path).unwrap()
    };
    let manifest: Value = serde_json::from_slice(&read("manifest.json")).unwrap();
    assert_eq!(manifest["schema"], "cec-efficiency-02-public-fixture-v1");
    assert_eq!(
        manifest["profile"],
        if pndr { "PndrPublic" } else { "Legacy" }
    );
    let lengths = ["checkpoint-entry-0.bin", "checkpoint-entry-1.bin"].map(|name| {
        let bytes = read(name);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            manifest["files_sha256"][name].as_str().unwrap()
        );
        bytes.len()
    });
    assert_eq!(lengths[0], lengths[1]);
    lengths.into_iter().sum()
}
