//! Finite S15 OFFLINE integration fixture. All variable data stays in an
//! owner-private invocation directory. Stdout has only fixed case/stage labels.
use cec_abci::{
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentContext, PaymentOutput, ProfileArtifacts, Scope,
    SpendInput, generate_spending_key, pndr_public as public,
};
use cec_ledger::{
    Ledger, NetworkDescriptor, generate_genesis, paged_state::PagedLedger, state_view::StateView,
};
use cec_store::{ArtifactKind, DurableWriter, ProvisionedIdentity, WriterConfig};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use orchard::{
    Bundle,
    builder::{Builder, BundleType},
    bundle::{Authorization, Authorized},
    circuit::ProvingKey,
    keys::SpendAuthorizingKey,
};
use rand_core::{OsRng, RngCore};
use rand_core_10::UnwrapErr;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Check<T = ()> = Result<T, &'static str>;
fn need(ok: bool, class: &'static str) -> Check {
    if ok { Ok(()) } else { Err(class) }
}
fn case<T>(name: &'static str, f: impl FnOnce() -> Check<T>) -> Check<T> {
    println!("S15_CASE {name} START");
    match f() {
        Ok(v) => {
            println!("S15_CASE {name} PASS");
            Ok(v)
        }
        Err(e) => {
            println!("S15_CASE {name} FAIL {e}");
            Err(e)
        }
    }
}
fn write_new(path: &Path, bytes: &[u8]) -> Check {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "FIXTURE_WRITE")?;
    f.write_all(bytes).map_err(|_| "FIXTURE_WRITE")?;
    f.sync_all().map_err(|_| "FIXTURE_SYNC")
}
fn json_new(path: &Path, value: &Value) -> Check {
    write_new(
        path,
        &serde_json::to_vec(value).map_err(|_| "FIXTURE_JSON")?,
    )
}
fn id(v: &Value) -> Check<[u8; 32]> {
    hex::decode(v.as_str().ok_or("FIXTURE_ID")?)
        .map_err(|_| "FIXTURE_ID")?
        .try_into()
        .map_err(|_| "FIXTURE_ID")
}
fn read_json(path: &Path) -> Check<Value> {
    serde_json::from_slice(&fs::read(path).map_err(|_| "FIXTURE_READ")?).map_err(|_| "FIXTURE_JSON")
}
fn directory(path: &Path) -> Check {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "FIXTURE_DIRECTORY")
}
fn private_directory(path: &Path) -> Check {
    let m = fs::symlink_metadata(path).map_err(|_| "FIXTURE_DIRECTORY")?;
    need(
        m.is_dir() && !m.file_type().is_symlink() && m.permissions().mode() & 0o077 == 0,
        "FIXTURE_PERMISSIONS",
    )
}
fn copy_tree(source: &Path, dest: &Path) -> Check {
    directory(dest)?;
    for entry in fs::read_dir(source).map_err(|_| "FIXTURE_COPY")? {
        let entry = entry.map_err(|_| "FIXTURE_COPY")?;
        let metadata = entry.file_type().map_err(|_| "FIXTURE_COPY")?;
        if metadata.is_dir() {
            copy_tree(&entry.path(), &dest.join(entry.file_name()))?;
        } else {
            need(metadata.is_file(), "FIXTURE_SYMLINK")?;
            write_new(
                &dest.join(entry.file_name()),
                &fs::read(entry.path()).map_err(|_| "FIXTURE_COPY")?,
            )?;
        }
    }
    Ok(())
}
fn effect<A: Authorization>(
    bundle: &Bundle<A, i64>,
    context: &PaymentContext,
    genesis: [u8; 32],
) -> Check<public::Effects> {
    need(bundle.actions().len() == 2, "NATIVE_ACTION_COUNT")?;
    Ok(public::Effects {
        native_version: 3,
        header: context.header_bytes().map_err(|_| "NATIVE_HEADER")?,
        genesis,
        flags: bundle.flag_byte(),
        count: 2,
        balance: *bundle.value_balance(),
        anchor: bundle.anchor().to_bytes(),
        actions: std::array::from_fn(|i| {
            let a = &bundle.actions()[i];
            public::Action {
                cv: a.cv_net().to_bytes(),
                nf: a.nullifier().to_bytes(),
                rk: a.rk().into(),
                cmx: a.cmx().to_bytes(),
            }
        }),
    })
}
fn candidate(bundle: &Bundle<Authorized, i64>, effects: public::Effects) -> Check<Vec<u8>> {
    Ok(public::Candidate {
        effects,
        proof: bundle
            .authorization()
            .proof()
            .as_ref()
            .try_into()
            .map_err(|_| "NATIVE_PROOF_SIZE")?,
        signatures: std::array::from_fn(|i| bundle.actions()[i].authorization().into()),
        binding: bundle.authorization().binding_signature().into(),
    }
    .encode())
}
struct Built {
    bytes: Vec<u8>,
    resigned: Vec<u8>,
    note: Option<cec_crypto::Note>,
    slot: usize,
    effects: public::Effects,
}
/// Actual native Orchard builder/prover/signatures. The captured note is only
/// proving material; no caller-provided accepted root enters common evaluation.
fn build(
    pk: &ProvingKey,
    ledger: &Ledger,
    input: SpendInput,
    owner: &FullViewingKey,
    amount: u64,
) -> Check<Built> {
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
    .map_err(|_| "NATIVE_BUILDER")?;
    builder
        .add_spend(
            FullViewingKey::from(&input.spending_key),
            input.note,
            input.path,
        )
        .map_err(|_| "NATIVE_SPEND")?;
    builder
        .add_output(
            None,
            owner.address_at(0_u32, Scope::External),
            orchard::value::NoteValue::from_raw(amount),
            [0x53; 512],
        )
        .map_err(|_| "NATIVE_OUTPUT")?;
    let (unsigned, metadata) = builder
        .build::<i64>(&mut rng)
        .map_err(|_| "NATIVE_BUILD")?
        .ok_or("NATIVE_EMPTY")?;
    let slot = metadata
        .output_action_index(0)
        .ok_or("NATIVE_OUTPUT_SLOT")?;
    let (note, _, _) = unsigned
        .decrypt_output_with_key(slot, &owner.to_ivk(Scope::External))
        .ok_or("NATIVE_FIXTURE_OPENING")?;
    let effects = effect(&unsigned, &ledger.payment_context(), ledger.genesis_hash())?;
    need(
        effects.balance == 1 && note.value().inner() == amount,
        "NATIVE_VALUE",
    )?;
    println!("S15_OPERATION PROOF START");
    let proven = unsigned
        .create_proof(pk, &mut rng)
        .map_err(|_| "NATIVE_PROOF")?;
    println!("S15_OPERATION PROOF PASS");
    let keys = [SpendAuthorizingKey::from(&input.spending_key)];
    let preview = proven
        .clone()
        .apply_signatures(rng, [0; 32], &keys)
        .map_err(|_| "NATIVE_PREVIEW")?;
    let digest = public::authorization_digest(&effects, preview.authorization().proof().as_ref());
    let signed = proven
        .clone()
        .apply_signatures(rng, digest, &keys)
        .map_err(|_| "NATIVE_SIGNATURE")?;
    let resigned = proven
        .apply_signatures(rng, digest, &keys)
        .map_err(|_| "NATIVE_RESIGNATURE")?;
    Ok(Built {
        bytes: candidate(&signed, effects.clone())?,
        resigned: candidate(&resigned, effects.clone())?,
        note: Some(note),
        slot,
        effects,
    })
}
fn cert(
    ledger: &Ledger,
    keys: &[SigningKey],
    phase: Phase,
    tx: [u8; 32],
    indices: &[usize],
) -> Check<Certificate> {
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
    Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        phase,
        tx,
        &votes,
    )
    .map_err(|_| "CERTIFICATE_BUILD")
}
fn receipt(ledger: &Ledger, keys: &[SigningKey], payment: &[u8]) -> Check<Vec<u8>> {
    let tx = public::transaction_id(payment);
    Receipt::encode(
        payment,
        &cert(ledger, keys, Phase::Reserve, tx, &[0, 1, 2])?,
        &cert(ledger, keys, Phase::Publish, tx, &[0, 2, 3])?,
    )
    .map_err(|_| "RECEIPT_BUILD")
}
fn entry(receipt: &[u8]) -> Check<Vec<u8>> {
    let mut e = Vec::new();
    put_bytes(&mut e, receipt).map_err(|_| "ENTRY_BUILD")?;
    Ok(e)
}
fn decode_receipt<'a>(ledger: &Ledger, bytes: &'a [u8]) -> Check<Receipt<'a>> {
    Receipt::decode_selected(
        bytes,
        &ledger.context(),
        ledger.descriptor().roster(),
        public::T_LEN,
        ledger.descriptor().receipt_profile(),
    )
    .map_err(|_| "RECEIPT_VERIFY")
}
fn unchanged(ledger: &Ledger, hash: [u8; 32], collected_fees: u128) -> Check {
    need(
        ledger.state_hash() == hash && ledger.collected_fees() == collected_fees,
        "PARTIAL_MUTATION",
    )
}
fn compare(paged: &mut PagedLedger, memory: &Ledger) -> Check {
    let s = paged.summary();
    need(
        paged.state_hash() == memory.state_hash()
            && paged.root() == memory.root()
            && s.issued == memory.issued()
            && s.fees == memory.collected_fees()
            && s.history == memory.history()
            && s.spent_count == memory.spends().len() as u64
            && s.applied_count == memory.applied().len() as u64
            && s.root_count == memory.accepted_roots().len() as u64,
        "PAGED_SUMMARY",
    )?;
    for (i, cm) in memory.commitments().iter().enumerate() {
        need(
            paged.commitment(i as u64).map_err(|_| "PAGED_COMMITMENT")? == *cm,
            "PAGED_COMMITMENT",
        )?;
    }
    for (nf, tx) in memory.spends() {
        need(
            paged.spend(nf).map_err(|_| "PAGED_SPEND")? == Some(*tx),
            "PAGED_SPEND",
        )?;
    }
    for (tx, pos) in memory.applied() {
        need(
            paged.applied(tx).map_err(|_| "PAGED_APPLIED")? == Some(*pos),
            "PAGED_APPLIED",
        )?;
    }
    for (i, root) in memory.accepted_roots().iter().enumerate() {
        need(
            paged.root_at(i as u64).map_err(|_| "PAGED_HISTORY")? == *root,
            "PAGED_HISTORY",
        )?;
    }
    Ok(())
}
fn legacy(crypto: &NativeCrypto) -> Check<Ledger> {
    let mut ledger = Ledger::initialize(
        crypto,
        include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
    )
    .map_err(|_| "LEGACY_GENESIS")?;
    let frozen: Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/ledger-vectors/checkpoint-state.json"
    ))
    .map_err(|_| "LEGACY_EXPECTATION")?;
    need(
        ledger.state_hash() == id(&frozen["genesis"]["state_hash_hex"])?
            && ledger.genesis_hash() == id(&frozen["genesis_hash_hex"])?
            && ledger.context().config == id(&frozen["config_hash_hex"])?,
        "LEGACY_INITIAL",
    )?;
    let p = ledger
        .prepare(
            crypto,
            1,
            &[include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin").to_vec()],
        )
        .map_err(|_| "LEGACY_CHECKPOINT")?;
    ledger.activate(&p).map_err(|_| "LEGACY_ACTIVATE")?;
    need(
        ledger.state_hash() == id(&frozen["height_one"]["state_hash_hex"])?
            && ledger.root() == id(&frozen["height_one"]["root_hex"])?
            && ledger.history() == id(&frozen["height_one"]["history_hex"])?
            && ledger.issued() == 200
            && ledger.collected_fees() == 1,
        "LEGACY_FROZEN",
    )?;
    Ok(ledger)
}
/// This verification worker's complete interface is public: an already checked
/// public genesis, exact public checkpoint entries and the checked base engine.
/// It cannot access construction notes, spending keys, output mappings or stores.
fn replay_public(crypto: &NativeCrypto, baseline: &Ledger, schedule: &[Value]) -> Check<Ledger> {
    let mut replay = baseline.clone();
    for row in schedule {
        let entries = row["entries_hex"]
            .as_array()
            .ok_or("SCHEDULE_ENTRY")?
            .iter()
            .map(|v| hex::decode(v.as_str().ok_or("SCHEDULE_ENTRY")?).map_err(|_| "SCHEDULE_ENTRY"))
            .collect::<Check<Vec<_>>>()?;
        let p = replay
            .prepare(
                crypto,
                row["height"].as_u64().ok_or("SCHEDULE_HEIGHT")?,
                &entries,
            )
            .map_err(|_| "PUBLIC_ONLY_REPLAY")?;
        replay.activate(&p).map_err(|_| "PUBLIC_ONLY_ACTIVATE")?;
    }
    Ok(replay)
}
fn generate(roster_path: &Path, out: &Path) -> Check {
    private_directory(out)?;
    let roster = read_json(roster_path)?;
    need(
        roster["schema"] == "cec-llwr-native-roster-v1"
            && roster["equal_power"] == 10
            && roster["fixture_only"] == true,
        "NATIVE_ROSTER",
    )?;
    let native_keys = roster["public_keys_hex"]
        .as_array()
        .filter(|v| v.len() == 4)
        .ok_or("NATIVE_ROSTER")?;
    for k in native_keys {
        let _ = id(k)?;
    }
    let mut identities = Vec::new();
    let mut keys = Vec::new();
    let mut members = Vec::new();
    for (i, native_key) in native_keys.iter().enumerate() {
        let identity = ProvisionedIdentity::provision(&out.join(format!("cec-identity-{i}")))
            .map_err(|_| "CEC_IDENTITY")?;
        let seed = Zeroizing::new(
            fs::read(identity.directory().join("cec-signing-key.bin"))
                .map_err(|_| "CEC_FIXTURE_KEY")?,
        );
        let key =
            SigningKey::from_bytes(&seed.as_slice().try_into().map_err(|_| "CEC_FIXTURE_KEY")?);
        let mut transport_seed = [0; 32];
        OsRng.fill_bytes(&mut transport_seed);
        let peer = Keypair::ed25519_from_bytes(transport_seed)
            .map_err(|_| "TRANSPORT_IDENTITY")?
            .public()
            .to_peer_id();
        members.push(json!({"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":native_key,"transport_peer_id":peer.to_string()}));
        identities.push(identity);
        keys.push(key);
    }
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    let descriptor_value = json!({"schema_version":"cec-network-descriptor-pndr-public-v1","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(public::descriptor_id()),
        "base_profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":public::T_LEN,"max_frame_bytes":65536,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}});
    let raw = cj::encode(&descriptor_value).map_err(|_| "DESCRIPTOR_CANONICAL")?;
    let descriptor =
        NetworkDescriptor::parse_pndr_evaluation(&raw).map_err(|_| "DESCRIPTOR_EVALUATION")?;
    let crypto = NativeCrypto::checked_new().map_err(|_| "CHECKED_BASE_STARTUP")?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let successor = generate_spending_key();
    let sender_fvk = FullViewingKey::from(&sender);
    let recipient_fvk = FullViewingKey::from(&recipient);
    let successor_fvk = FullViewingKey::from(&successor);
    let genesis = generate_genesis(
        &crypto,
        &descriptor,
        &[PaymentOutput::new(
            sender_fvk.address_at(0_u32, Scope::External),
            1000,
        )],
    )
    .map_err(|_| "GENESIS_NATIVE")?;
    let baseline = case("T01.checked_descriptor", || {
        need(
            NetworkDescriptor::parse(&raw).is_err()
                && descriptor.is_pndr_public_candidate()
                && !descriptor.network_admission_allowed()
                && descriptor.base_profile_id() == cec_crypto::reference_profile_id()
                && descriptor.payment_bytes() == cec_core::pndr_public_framing::TRANSACTION_BYTES,
            "DESCRIPTOR_GATE",
        )?;
        for field in ["profile_id_hex", "base_profile_id_hex"] {
            let mut wrong = descriptor_value.clone();
            wrong[field] = json!(hex::encode([0; 32]));
            need(
                NetworkDescriptor::parse_pndr_evaluation(
                    &cj::encode(&wrong).map_err(|_| "DESCRIPTOR_CANONICAL")?,
                )
                .is_err(),
                "DESCRIPTOR_BINDING",
            )?;
        }
        for field in ["profile_id_hex", "base_profile_id_hex"] {
            let mut missing = descriptor_value.clone();
            missing
                .as_object_mut()
                .ok_or("DESCRIPTOR_CANONICAL")?
                .remove(field);
            need(
                NetworkDescriptor::parse_pndr_evaluation(
                    &cj::encode(&missing).map_err(|_| "DESCRIPTOR_CANONICAL")?,
                )
                .is_err(),
                "DESCRIPTOR_BINDING",
            )?;
        }
        let ledger =
            Ledger::initialize_pndr_evaluation(&crypto, &raw, &genesis.metadata, &genesis.bundles)
                .map_err(|_| "LEDGER_INITIALIZE")?;
        let expected_genesis =
            cec_core::wire::hash("GENESIS", &[&genesis.metadata, &genesis.bundles])
                .map_err(|_| "GENESIS_HASH")?;
        need(
            ledger.genesis_hash() == expected_genesis
                && ledger.context().network == descriptor.network_id()
                && ledger.context().profile == descriptor.profile_id()
                && ledger.context().config
                    == cec_core::wire::hash("CONFIG", &[&descriptor.boot_id(), &expected_genesis])
                        .map_err(|_| "CONFIG_HASH")?,
            "INITIAL_CONTEXT_DERIVATION",
        )?;
        Ok(ledger)
    })?;
    let genesis_note = baseline
        .genesis_entries()
        .iter()
        .flat_map(|g| g.trial_decrypt(&sender_fvk.to_ivk(Scope::External)))
        .next()
        .ok_or("GENESIS_OWNED_NOTE")?;
    let pk = ProvingKey::build(cec_crypto::VERSION.circuit_version());
    let mut parent = build(
        &pk,
        &baseline,
        SpendInput {
            spending_key: sender,
            note: genesis_note.note,
            path: baseline
                .tree()
                .witness(genesis_note.action_index as u64)
                .map_err(|_| "GENESIS_WITNESS")?,
        },
        &recipient_fvk,
        999,
    )?;
    let parent_receipt = receipt(&baseline, &keys, &parent.bytes)?;
    let parent_entry = entry(&parent_receipt)?;
    case("T01.receipt_roundtrip", || {
        let r = decode_receipt(&baseline, &parent_receipt)?;
        need(
            r.payment == parent.bytes
                && r.reserve.tx_id() == public::transaction_id(&parent.bytes)
                && Receipt::encode(r.payment, r.reserve.certificate(), r.publish.certificate())
                    .map_err(|_| "RECEIPT_REENCODE")?
                    == parent_receipt,
            "RECEIPT_EXACT",
        )
    })?;
    case("T01.certificate_context_and_phases", || {
        let tx = public::transaction_id(&parent.bytes);
        let rc = cert(&baseline, &keys, Phase::Reserve, tx, &[0, 1, 2])?;
        let pc = cert(&baseline, &keys, Phase::Publish, tx, &[0, 2, 3])?;
        let wrong_rc = cert(
            &baseline,
            &keys,
            Phase::Reserve,
            public::transaction_id(&parent.resigned),
            &[0, 1, 2],
        )?;
        need(
            decode_receipt(
                &baseline,
                &Receipt::encode(&parent.bytes, &wrong_rc, &pc).map_err(|_| "RECEIPT_BUILD")?,
            )
            .is_err(),
            "CERTIFICATE_TX",
        )?;
        let mut wrong = baseline.context();
        wrong.config[0] ^= 1;
        need(
            Receipt::decode_selected(
                &parent_receipt,
                &wrong,
                descriptor.roster(),
                public::T_LEN,
                descriptor.receipt_profile(),
            )
            .is_err(),
            "CERTIFICATE_CONTEXT",
        )?;
        need(
            decode_receipt(
                &baseline,
                &Receipt::encode(&parent.bytes, &pc, &rc).map_err(|_| "RECEIPT_BUILD")?,
            )
            .is_err(),
            "CERTIFICATE_PHASE",
        )?;
        let votes = (0..2)
            .map(|i| Vote {
                phase: Phase::Reserve,
                tx,
                signer: i as u32,
                signature: keys[i]
                    .sign(&baseline.context().statement(Phase::Reserve, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        need(
            Certificate::collect(
                &baseline.context(),
                descriptor.roster(),
                Phase::Reserve,
                tx,
                &votes,
            )
            .is_err(),
            "CERTIFICATE_QUORUM",
        )?;
        let mut invalid = parent_receipt.clone();
        let n = invalid.len();
        invalid[n - 1] ^= 1;
        need(
            decode_receipt(&baseline, &invalid).is_err(),
            "CERTIFICATE_SIGNATURE",
        )
    })?;
    case("T01.certificates_do_not_replace_money", || {
        let mut bad = public::parse(&parent.bytes).map_err(|_| "PUBLIC_PARSE")?;
        bad.binding[0] ^= 1;
        let bad = bad.encode();
        public::parse(&bad).map_err(|_| "CORRUPTED_CANONICAL_PAYMENT")?;
        let r = receipt(&baseline, &keys, &bad)?;
        decode_receipt(&baseline, &r)?;
        need(
            matches!(
                baseline.prepare(&crypto, 1, &[entry(&r)?]),
                Err(cec_ledger::LedgerError::Crypto(
                    cec_crypto::CryptoError::InvalidAuthorization
                        | cec_crypto::CryptoError::InvalidProof
                ))
            ),
            "CERTIFICATE_MONEY_SEPARATION",
        )
    })?;
    let mut memory = baseline.clone();
    let first = case("T02.common_checkpoint_apply", || {
        baseline
            .validate_entry(&crypto, &parent_entry)
            .map_err(|_| "COMMON_VALIDATE")?;
        let before = memory.state_hash();
        let p = memory
            .prepare(&crypto, 1, std::slice::from_ref(&parent_entry))
            .map_err(|_| "COMMON_PREPARE")?;
        unchanged(&memory, before, 0)?;
        need(
            p.commitments()
                == parent
                    .effects
                    .actions
                    .iter()
                    .map(|a| a.cmx)
                    .collect::<Vec<_>>()
                && p.collected_fees() == 1
                && p.tree_size() == baseline.tree_size() + 2,
            "FIRST_EXPECTED_EFFECTS",
        )?;
        memory.activate(&p).map_err(|_| "COMMON_ACTIVATE")?;
        need(
            memory.issued() == 1000
                && memory.collected_fees() == 1
                && memory.applied().get(&public::transaction_id(&parent.bytes)) == Some(&(1, 0)),
            "FIRST_ACCOUNTING",
        )?;
        for a in &parent.effects.actions {
            need(
                memory.spends().get(&a.nf) == Some(&public::transaction_id(&parent.bytes)),
                "FIRST_SPENT_INDEX",
            )?;
        }
        need(
            memory
                .committed_payments()
                .back()
                .ok_or("COMMITTED_PAYMENT")?
                .first_position()
                == baseline.tree_size(),
            "FIRST_POSITION",
        )?;
        Ok(p)
    })?;
    case("T02.conflicts_and_accounting", || {
        let h = memory.state_hash();
        let fee = memory.collected_fees();
        need(
            memory
                .prepare(&crypto, 2, std::slice::from_ref(&parent_entry))
                .is_err(),
            "REPEATED_ENTRY",
        )?;
        let resigned_entry = entry(&receipt(&baseline, &keys, &parent.resigned)?)?;
        need(
            public::transaction_id(&parent.bytes) != public::transaction_id(&parent.resigned)
                && memory
                    .prepare(&crypto, 2, std::slice::from_ref(&resigned_entry))
                    .is_err(),
            "RESIGNED_CONFLICT",
        )?;
        need(
            baseline
                .prepare(&crypto, 1, &[parent_entry.clone(), parent_entry.clone()])
                .is_err(),
            "DUPLICATE_CHECKPOINT",
        )?;
        let mut conflicting = vec![parent_entry.clone(), resigned_entry];
        conflicting.sort_by_key(|e| baseline.entry_id(e).ok());
        need(
            baseline.prepare(&crypto, 1, &conflicting).is_err(),
            "CONFLICTING_CHECKPOINT",
        )?;
        conflicting.reverse();
        need(
            matches!(
                baseline.prepare(&crypto, 1, &conflicting),
                Err(cec_ledger::LedgerError::Order)
            ),
            "CHECKPOINT_ORDER",
        )?;
        unchanged(&memory, h, fee)
    })?;
    let mut child = build(
        &pk,
        &memory,
        SpendInput {
            spending_key: recipient,
            note: parent.note.take().ok_or("SUCCESSOR_NOTE")?,
            path: memory
                .tree()
                .witness(baseline.tree_size() + parent.slot as u64)
                .map_err(|_| "SUCCESSOR_WITNESS")?,
        },
        &successor_fvk,
        998,
    )?;
    let child_receipt = receipt(&baseline, &keys, &child.bytes)?;
    let child_entry = entry(&child_receipt)?;
    case("T02.no_precheckpoint_successor", || {
        decode_receipt(&baseline, &child_receipt)?;
        need(
            matches!(
                baseline.validate_entry(&crypto, &child_entry),
                Err(cec_ledger::LedgerError::Crypto(
                    cec_crypto::CryptoError::UnknownAnchor
                ))
            ) && baseline
                .prepare(&crypto, 1, std::slice::from_ref(&child_entry))
                .is_err(),
            "PRECHECKPOINT_ROOT",
        )?;
        let prepared_only = baseline.clone();
        let _ = prepared_only
            .prepare(&crypto, 1, std::slice::from_ref(&parent_entry))
            .map_err(|_| "PREPARED_PARENT")?;
        need(
            matches!(
                prepared_only.validate_entry(&crypto, &child_entry),
                Err(cec_ledger::LedgerError::Crypto(
                    cec_crypto::CryptoError::UnknownAnchor
                ))
            ),
            "PREPARED_ROOT_SHORTCUT",
        )?;
        unchanged(&prepared_only, baseline.state_hash(), 0)
    })?;
    let second = case("T02.checkpoint_enables_successor", || {
        memory
            .validate_entry(&crypto, &child_entry)
            .map_err(|_| "SUCCESSOR_VALIDATE")?;
        let p = memory
            .prepare(&crypto, 2, std::slice::from_ref(&child_entry))
            .map_err(|_| "SUCCESSOR_PREPARE")?;
        memory.activate(&p).map_err(|_| "SUCCESSOR_ACTIVATE")?;
        need(
            memory.issued() == 1000
                && memory.collected_fees() == 2
                && memory.applied().len() == 2
                && memory.tree_size() == baseline.tree_size() + 4,
            "SUCCESSOR_ACCOUNTING",
        )?;
        for a in &child.effects.actions {
            need(
                memory.spends().get(&a.nf) == Some(&public::transaction_id(&child.bytes)),
                "SUCCESSOR_SPENT_INDEX",
            )?;
        }
        Ok(p)
    })?;
    let mut schedule = Vec::new();
    for p in [&first, &second] {
        schedule.push(json!({"schema":"cec-llwr-signed-schedule-row-v1","height":p.height(),"header_app_hash_hex":hex::encode(p.previous_hash()),"post_app_hash_hex":hex::encode(p.state_hash()),"entries_hex":p.entries().iter().map(hex::encode).collect::<Vec<_>>()}));
    }
    for height in 3..=4 {
        let p = memory
            .prepare(&crypto, height, &[])
            .map_err(|_| "EMPTY_PREPARE")?;
        schedule.push(json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(p.previous_hash()),"post_app_hash_hex":hex::encode(p.state_hash()),"entries_hex":[]}));
        memory.activate(&p).map_err(|_| "EMPTY_ACTIVATE")?;
    }
    // The public-only worker below does not receive spending keys/openings.
    drop((
        pk,
        sender_fvk,
        recipient_fvk,
        successor_fvk,
        successor,
        genesis_note,
        child.note.take(),
    ));
    let paged_path = out.join("public-paged");
    let head = case("T03.memory_paged_replay", || {
        let mut paged =
            PagedLedger::import_genesis(&paged_path, &baseline).map_err(|_| "PAGED_IMPORT")?;
        let mut independent = baseline.clone();
        for row in &schedule {
            let height = row["height"].as_u64().ok_or("SCHEDULE_HEIGHT")?;
            let entries = row["entries_hex"]
                .as_array()
                .ok_or("SCHEDULE_ENTRY")?
                .iter()
                .map(|v| {
                    hex::decode(v.as_str().ok_or("SCHEDULE_ENTRY")?).map_err(|_| "SCHEDULE_ENTRY")
                })
                .collect::<Check<Vec<_>>>()?;
            let p = paged
                .prepare(&crypto, height, &entries)
                .map_err(|_| "PAGED_PREPARE")?;
            paged.activate(&p).map_err(|_| "PAGED_ACTIVATE")?;
            let m = independent
                .prepare(&crypto, height, &entries)
                .map_err(|_| "MEMORY_REPLAY")?;
            independent.activate(&m).map_err(|_| "MEMORY_ACTIVATE")?;
            compare(&mut paged, &independent)?;
        }
        let head = paged.descriptor();
        drop(paged);
        let mut reopened = PagedLedger::open_pndr_evaluation(&paged_path, &raw, &head)
            .map_err(|_| "PAGED_REOPEN")?;
        reopened
            .audit_public_storage(4096)
            .map_err(|_| "PAGED_FULL_AUDIT")?;
        compare(&mut reopened, &memory)?;
        Ok(head)
    })?;
    case("T03.root_history_and_corruption", || {
        let roots = memory.accepted_roots().to_vec();
        need(
            roots.len() == 5 && roots[2] == roots[3] && roots[3] == roots[4],
            "REPEATED_ROOT_HISTORY",
        )?;
        let page_root: Value =
            serde_json::from_slice(&head.index_roots()[0].encode()).map_err(|_| "PAGE_ROOT")?;
        let hash = page_root["index"]["hash"].as_str().ok_or("PAGE_ROOT")?;
        let relative = Path::new("spends").join("objects").join(hash);
        need(paged_path.join(&relative).is_file(), "REQUIRED_PAGE")?;
        for (name, missing) in [
            ("missing-required-page", true),
            ("corrupt-required-page", false),
        ] {
            let stopped = out.join(name);
            copy_tree(&paged_path, &stopped)?;
            if missing {
                fs::remove_file(stopped.join(&relative)).map_err(|_| "MISSING_PAGE_MUTATION")?;
            } else {
                fs::write(stopped.join(&relative), b"CEC-S15-CORRUPTED-PAGE")
                    .map_err(|_| "CORRUPT_PAGE_MUTATION")?;
            }
            let failed = match PagedLedger::open_pndr_evaluation(&stopped, &raw, &head) {
                Err(_) => true,
                Ok(mut p) => p.spend(&parent.effects.actions[0].nf).is_err(),
            };
            need(failed, "CORRUPT_PAGE_ACCEPTED")?;
        }
        let mut wrong = descriptor_value.clone();
        wrong["network_nonce_hex"] = json!(hex::encode([0; 32]));
        need(
            PagedLedger::open_pndr_evaluation(
                &paged_path,
                &cj::encode(&wrong).map_err(|_| "DESCRIPTOR_CANONICAL")?,
                &head,
            )
            .is_err(),
            "PAGED_CONTEXT_MISMATCH",
        )
    })?;
    case("T03.historical_context_dispatch", || {
        let old = legacy(&crypto)?;
        need(
            old.validate_entry(&crypto, &parent_entry).is_err(),
            "CANDIDATE_AS_LEGACY",
        )?;
        need(
            baseline
                .validate_entry(
                    &crypto,
                    include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin"),
                )
                .is_err(),
            "LEGACY_AS_CANDIDATE",
        )
    })?;
    case("T04.unknown_or_mixed_versions", || {
        for field in ["schema_version", "unknown_critical"] {
            let mut bad = descriptor_value.clone();
            bad[field] = json!("unsupported");
            need(
                NetworkDescriptor::parse_pndr_evaluation(
                    &cj::encode(&bad).map_err(|_| "DESCRIPTOR_CANONICAL")?,
                )
                .is_err(),
                "UNKNOWN_DESCRIPTOR",
            )?;
        }
        let mut unknown = parent.bytes.clone();
        unknown[14] ^= 1;
        need(public::parse(&unknown).is_err(), "UNKNOWN_PAYMENT_VERSION")?;
        for field in 0..3 {
            let mut mismatch = public::parse(&parent.bytes).map_err(|_| "PUBLIC_PARSE")?;
            match field {
                0 => mismatch.effects.header[34] ^= 1,
                1 => mismatch.effects.genesis[0] ^= 1,
                _ => mismatch.effects.header[66] ^= 1,
            }
            let r = receipt(&baseline, &keys, &mismatch.encode())?;
            need(
                baseline.prepare(&crypto, 1, &[entry(&r)?]).is_err(),
                "MIXED_CONTEXT",
            )?;
        }
        Ok(())
    })?;
    case("T04.recovery_v1_refused", || {
        let mut recovery = parent.bytes.clone();
        recovery[cec_core::pndr_public_framing::HEADER_OFFSET + cec_core::wire::HEADER_SIZE - 1] =
            2;
        need(public::parse(&recovery).is_err(), "RECOVERY_KIND_REFUSED")?;
        let recover = cert(
            &baseline,
            &keys,
            Phase::Recover,
            public::transaction_id(&recovery),
            &[0, 1, 2],
        )?;
        recover
            .verify(&baseline.context(), descriptor.roster())
            .map_err(|_| "RECOVER_CERTIFICATE_POSITIVE")?;
        // The unchanged legacy recovery encoder deliberately assumes its own
        // header and TX-ID domain. Generic receipt framing lets this refused
        // candidate reach the actual selected-profile policy boundary.
        let framed =
            Receipt::encode(&recovery, &recover, &recover).map_err(|_| "RECOVERY_RECEIPT_BUILD")?;
        need(
            baseline.prepare(&crypto, 1, &[entry(&framed)?]).is_err(),
            "RECOVER_OPERATION_REFUSED",
        )?;
        let mut bad = descriptor_value.clone();
        bad["recovery_contract"] = json!(cec_ledger::RECOVERY_CONTRACT);
        need(
            NetworkDescriptor::parse_pndr_evaluation(
                &cj::encode(&bad).map_err(|_| "DESCRIPTOR_CANONICAL")?,
            )
            .is_err(),
            "RECOVERY_DESCRIPTOR_REFUSED",
        )
    })?;
    let reports = (0..3)
        .map(|i| {
            let mut report = cec_core::recovery_v2::Report {
                context: baseline.context(),
                seal_id: [7; 32],
                seal_height: 1,
                scope: vec![[1; 32], [2; 32]],
                signer: i as u32,
                candidates: vec![],
                signature: [0; 64],
            };
            report.signature = keys[i]
                .sign(&report.statement().map_err(|_| "REPORT_STATEMENT")?)
                .to_bytes();
            report
                .verify(&baseline.context(), descriptor.roster())
                .map_err(|_| "REPORT_POSITIVE")?;
            Ok(report)
        })
        .collect::<Check<Vec<_>>>()?;
    case("T04.recovery_v2_refused", || {
        let mut recovery = baseline.context().header(1).to_vec();
        recovery[114] = 2;
        let seal = cec_core::recovery_v2::Seal {
            context: baseline.context(),
            payment: recovery,
        }
        .encode_entry()
        .map_err(|_| "SEAL_FRAMING")?;
        let resolve = cec_core::recovery_v2::Resolve {
            context: baseline.context(),
            seal_id: [7; 32],
            reports: reports.clone(),
            candidates: vec![],
            selected: vec![],
            disposition: cec_core::recovery_v2::Disposition::AlreadyConsumed,
        }
        .encode_entry()
        .map_err(|_| "RESOLVE_FRAMING")?;
        for control in [&seal, &resolve] {
            cec_core::recovery_v2::Control::decode_entry(
                control,
                &baseline.context(),
                descriptor.roster(),
                public::T_LEN,
                1048576,
            )
            .map_err(|_| "CONTROL_SYNTAX_POSITIVE")?;
            need(
                baseline
                    .validate_checkpoint_entry(&crypto, control)
                    .is_err()
                    && baseline
                        .prepare(&crypto, 1, std::slice::from_ref(control))
                        .is_err(),
                "CONTROL_REFUSED",
            )?;
        }
        let tx = public::transaction_id(&parent.bytes);
        let embedded = cec_core::recovery_v2::Candidate {
            id: tx,
            payment: parent.bytes.clone(),
            reserve: cert(&baseline, &keys, Phase::Reserve, tx, &[0, 1, 2])?,
        };
        need(
            baseline
                .validate_recovery_report(&crypto, &[7; 32], &reports[0], &[embedded])
                .is_err(),
            "EMBEDDED_REPORT_REFUSED",
        )?;
        let mut bad = descriptor_value.clone();
        bad["recovery_contract"] = json!(cec_ledger::RECOVERY_V2_CONTRACT);
        need(
            NetworkDescriptor::parse_pndr_evaluation(
                &cj::encode(&bad).map_err(|_| "DESCRIPTOR_CANONICAL")?,
            )
            .is_err(),
            "RECOVERY_V2_DESCRIPTOR_REFUSED",
        )
    })?;
    case("T04.swaps_and_other_kinds_refused", || {
        let swap = cec_core::swap::Control::Claim {
            lock_id: [3; 32],
            secret: [4; 32],
        }
        .encode_entry()
        .map_err(|_| "SWAP_CONTROL_FRAMING")?;
        need(
            baseline.validate_checkpoint_entry(&crypto, &swap).is_err()
                && baseline.prepare(&crypto, 1, &[swap]).is_err(),
            "SWAP_CONTROL_REFUSED",
        )?;
        need(
            baseline
                .validate_swap_report(&crypto, &[7; 32], &reports[0], &[])
                .is_err(),
            "SWAP_REPORT_REFUSED",
        )?;
        let mut bad = descriptor_value.clone();
        bad["swap_contract"] = json!(cec_ledger::descriptor::SWAP_CONTRACT);
        need(
            NetworkDescriptor::parse_pndr_evaluation(
                &cj::encode(&bad).map_err(|_| "DESCRIPTOR_CANONICAL")?,
            )
            .is_err(),
            "SWAP_DESCRIPTOR_REFUSED",
        )?;
        bad = descriptor_value.clone();
        bad["mode"] = json!("bft-control");
        need(
            NetworkDescriptor::parse_pndr_evaluation(
                &cj::encode(&bad).map_err(|_| "DESCRIPTOR_CANONICAL")?,
            )
            .is_err(),
            "BFT_CONTROL_REFUSED",
        )
    })?;
    case("T06.bounds_and_injection", || {
        for n in [0, 1, parent_receipt.len() - 1] {
            need(
                decode_receipt(&baseline, &parent_receipt[..n]).is_err(),
                "TRUNCATED_RECEIPT",
            )?;
        }
        let mut trailing = parent_receipt.clone();
        trailing.extend_from_slice(b"CEC-PRIVATE-PACKAGE-SENTINEL");
        need(
            decode_receipt(&baseline, &trailing).is_err(),
            "TRAILING_PACKAGE",
        )?;
        let mut oversized = parent_receipt.clone();
        oversized[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        need(
            decode_receipt(&baseline, &oversized).is_err(),
            "OVERSIZED_RECEIPT",
        )?;
        let mut nested = parent_entry.clone();
        let wrong = (nested.len() as u32).to_le_bytes();
        nested[..4].copy_from_slice(&wrong);
        need(
            baseline.validate_entry(&crypto, &nested).is_err(),
            "NESTED_LENGTH",
        )?;
        let mut bad_public = parent.bytes.clone();
        bad_public.extend_from_slice(b"CEC-PRIVATE-PACKAGE-SENTINEL");
        need(
            public::parse(&bad_public).is_err(),
            "PUBLIC_TRAILING_PACKAGE",
        )
    })?;
    // Store identity zero is the actual roster identity; no network admission or
    // signing operation is enabled by this offline public checkpoint store.
    let config = WriterConfig {
        database: out.join("public-store"),
        identity: identities[0].directory().to_path_buf(),
    };
    let identity = identities.remove(0);
    let writer = DurableWriter::create(
        config.clone(),
        identity,
        baseline.clone(),
        ProfileArtifacts::embedded(),
    )
    .map_err(|_| "PUBLIC_STORE_CREATE")?;
    case("T05.refusal_before_actionable_work", || {
        let before = writer.status().map_err(|_| "WRITER_STATUS")?;
        let guard =
            fs::read(config.identity.join("cec-continuity.bin")).map_err(|_| "GUARD_READ")?;
        need(
            writer.reserve(&parent.bytes).is_err()
                && writer.publish(&parent.bytes, &[]).is_err()
                && writer.recover(&parent.bytes).is_err(),
            "DEFAULT_ADMISSION_GUARD",
        )?;
        let after = writer.status().map_err(|_| "WRITER_STATUS")?;
        need(
            before == after
                && writer
                    .pending_votes()
                    .map_err(|_| "WRITER_PENDING")?
                    .is_empty()
                && fs::read(config.identity.join("cec-continuity.bin"))
                    .map_err(|_| "GUARD_READ")?
                    == guard,
            "REFUSAL_MUTATION",
        )
    })?;
    case("T05.public_persistence_exact", || {
        writer
            .learn_receipt(&parent_receipt)
            .map_err(|_| "PUBLIC_RECEIPT_LEARN")?;
        for row in &schedule {
            let height = row["height"].as_u64().ok_or("SCHEDULE_HEIGHT")?;
            let entries = row["entries_hex"]
                .as_array()
                .ok_or("SCHEDULE_ENTRY")?
                .iter()
                .map(|v| {
                    hex::decode(v.as_str().ok_or("SCHEDULE_ENTRY")?).map_err(|_| "SCHEDULE_ENTRY")
                })
                .collect::<Check<Vec<_>>>()?;
            if height == 2 {
                writer
                    .learn_receipt(&child_receipt)
                    .map_err(|_| "PUBLIC_RECEIPT_LEARN")?;
            }
            let staged = writer
                .prepare_checkpoint(height, &entries, [0; 32])
                .map_err(|_| "PUBLIC_STORE_PREPARE")?;
            writer
                .commit_checkpoint(height, staged.input_hash)
                .map_err(|_| "PUBLIC_STORE_COMMIT")?;
        }
        need(
            writer
                .snapshot()
                .map_err(|_| "PUBLIC_SNAPSHOT")?
                .state_hash()
                == memory.state_hash(),
            "PUBLIC_STORE_STATE",
        )?;
        Ok(())
    })?;
    drop(writer);
    let writer = DurableWriter::open(
        config.clone(),
        baseline.clone(),
        ProfileArtifacts::embedded(),
    )
    .map_err(|_| "PUBLIC_STORE_REOPEN")?;
    case("T05.public_api_artifact_projection", || {
        for family in ["owned_notes", "ciphertext", "private_package"] {
            need(
                writer
                    .artifact(family, &public::transaction_id(&parent.bytes))
                    .is_err(),
                "UNSUPPORTED_ARTIFACT_GUARD",
            )?;
        }
        for operation in ["get_owned_notes", "get_ciphertext", "get_private_package"] {
            let request =
                serde_json::to_vec(&json!({"operation":operation})).map_err(|_| "API_SERIALIZE")?;
            need(
                serde_json::from_slice::<cec_api::Request>(&request).is_err(),
                "API_UNSUPPORTED_ROUTE",
            )?;
        }
        for (payment, r, h) in [
            (&parent.bytes, &parent_receipt, 1),
            (&child.bytes, &child_receipt, 2),
        ] {
            let tx = public::transaction_id(payment);
            need(
                writer.artifact("tx", &tx).map_err(|_| "PUBLIC_ARTIFACT")? == Some(payment.clone()),
                "PUBLIC_PAYMENT_ROW",
            )?;
            let receipts = writer
                .artifacts(ArtifactKind::Receipt, tx, 64)
                .map_err(|_| "PUBLIC_RECEIPT_ARTIFACT")?;
            need(receipts.contains(r), "PUBLIC_RECEIPT_ROW")?;
            need(
                writer
                    .artifacts(ArtifactKind::Payment, tx, 64)
                    .map_err(|_| "PUBLIC_PAYMENT_ARTIFACT")?
                    == vec![payment.clone()],
                "PUBLIC_ARTIFACT_EXACT",
            )?;
            let row = writer
                .checkpoint_record(h)
                .map_err(|_| "PUBLIC_CHECKPOINT_ROW")?
                .ok_or("PUBLIC_CHECKPOINT_ROW")?;
            need(row.entries == vec![entry(r)?], "PUBLIC_CHECKPOINT_EXACT")?;
            need(
                writer.artifacts(ArtifactKind::ReserveVote, tx, 64).is_err(),
                "UNSUPPORTED_ARTIFACT_GUARD",
            )?;
            let mut public = PagedLedger::open_pndr_evaluation(&paged_path, &raw, &head)
                .map_err(|_| "PAGED_REOPEN")?;
            let row = public.payment(h - 1).map_err(|_| "PAGED_PUBLIC_ROW")?;
            need(
                row.payment == *payment && row.tx == tx,
                "PAGED_PUBLIC_EXACT",
            )?;
            for (kind, body) in [("payment", payment), ("receipt", r)] {
                let response = cec_api::Response::success(
                    json!({"profile_id_hex":hex::encode(descriptor.profile_id()),
                    "tx_id_hex":hex::encode(tx),"kind":kind,"artifact_b64":cec_api::encode(body),"artifact_bytes":body.len()}),
                );
                let encoded = serde_json::to_vec(&response).map_err(|_| "API_SERIALIZE")?;
                let response: cec_api::Response =
                    serde_json::from_slice(&encoded).map_err(|_| "API_DESERIALIZE")?;
                let data = response.into_result().map_err(|_| "API_ENVELOPE")?;
                need(
                    data.as_object().ok_or("API_FIELDS")?.len() == 5,
                    "API_FIELDS",
                )?;
                need(
                    cec_api::id(data["profile_id_hex"].as_str().ok_or("API_PROFILE")?)
                        .map_err(|_| "API_PROFILE")?
                        == descriptor.profile_id()
                        && cec_api::id(data["tx_id_hex"].as_str().ok_or("API_TRANSACTION_ID")?)
                            .map_err(|_| "API_TRANSACTION_ID")?
                            == tx
                        && data["kind"] == kind
                        && data["artifact_bytes"] == body.len(),
                    "API_PUBLIC_IDENTITIES",
                )?;
                let decoded =
                    cec_api::decode(data["artifact_b64"].as_str().ok_or("API_BODY")?, body.len())
                        .map_err(|_| "API_BODY")?;
                need(decoded == *body, "API_BODY_EXACT")?;
                if kind == "payment" {
                    need(
                        public::transaction_id(&decoded) == tx
                            && public::parse(&decoded)
                                .map_err(|_| "API_PAYMENT_PARSE")?
                                .encode()
                                == decoded,
                        "API_PUBLIC_PAYMENT",
                    )?;
                } else {
                    need(
                        decode_receipt(&baseline, &decoded)?.payment == *payment,
                        "API_PUBLIC_RECEIPT",
                    )?;
                }
            }
        }
        Ok(())
    })?;
    // Retained identity files stay private for required store/history readback;
    // none of those authority handles or construction-note references enters the
    // public-only worker. Scope end is not a forensic erasure claim.
    drop((writer, keys, identities));
    case("T06.private_input_independence", || {
        let replay = replay_public(&crypto, &baseline, &schedule)?;
        need(
            replay.state_hash() == memory.state_hash(),
            "PUBLIC_ONLY_STATE",
        )
    })?;
    case("T06.default_off_and_legacy", || {
        need(
            NetworkDescriptor::parse(&raw).is_err()
                && Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).is_err(),
            "DEFAULT_OFF",
        )?;
        legacy(&crypto).map(|_| ())
    })?;
    let app = EngineAppState {
        network_descriptor: raw,
        crypto_profile_descriptor: ProfileArtifacts::embedded()
            .profile
            .ok_or("BASE_PROFILE")?
            .to_vec(),
        genesis_metadata: genesis.metadata,
        genesis_bundles: genesis.bundles,
        config_hash: baseline.context().config,
    };
    write_new(
        &out.join("app-state.json"),
        &app.encode().map_err(|_| "APP_STATE_ENCODE")?,
    )?;
    let mut lines = Vec::new();
    for row in schedule {
        lines.extend(serde_json::to_vec(&row).map_err(|_| "SCHEDULE_JSON")?);
        lines.push(b'\n');
    }
    write_new(&out.join("schedule.jsonl"), &lines)?;
    json_new(
        &out.join("cec-fixture.json"),
        &json!({"schema":"cec-pndr-s15-signed-fixture-cec-v1","chain_id":baseline.chain_id(),
        "config_hash_hex":hex::encode(baseline.context().config),"genesis_app_hash_hex":hex::encode(baseline.state_hash()),"heights":4,"monetary_heights":[1,2],
        "expected_final_state_hash_hex":hex::encode(memory.state_hash()),"expected_final_root_hex":hex::encode(memory.root()),
        "offline_candidate_proofs":2,"offline_genesis_proofs":1,"running_financial_networks":0}),
    )?;
    println!("S15_FIXTURE GENERATION PASS");
    Ok(())
}
fn verify_history(helper: &Path, out: &Path) -> Check {
    private_directory(out)?;
    case("T03.signed_native_history", || {
        let expected = read_json(&out.join("cec-fixture.json"))?;
        let engine = out.join("engine-genesis.json");
        let bytes = fs::read(&engine).map_err(|_| "ENGINE_GENESIS_READ")?;
        let genesis = std::sync::Arc::new(
            ApplicationGenesis::load_pndr_evaluation(
                helper,
                &engine,
                Sha256::digest(&bytes).into(),
                id(&expected["config_hash_hex"])?,
                ProfileArtifacts::embedded(),
            )
            .map_err(|_| "AUTHENTIC_GENESIS")?,
        );
        let config = WriterConfig {
            database: out.join("public-store"),
            identity: out.join("cec-identity-0"),
        };
        let writer = std::sync::Arc::new(
            DurableWriter::open(
                config.clone(),
                genesis.ledger().clone(),
                ProfileArtifacts::embedded(),
            )
            .map_err(|_| "PUBLIC_STORE_REOPEN")?,
        );
        let before = writer.status().map_err(|_| "WRITER_STATUS")?;
        let guard =
            fs::read(config.identity.join("cec-continuity.bin")).map_err(|_| "GUARD_READ")?;
        need(
            CecApplication::new(writer.clone(), genesis.clone()).is_err(),
            "ABCI_DEFAULT_ADMISSION_GUARD",
        )?;
        need(
            writer.status().map_err(|_| "WRITER_STATUS")? == before
                && fs::read(config.identity.join("cec-continuity.bin"))
                    .map_err(|_| "GUARD_READ")?
                    == guard,
            "ABCI_REFUSAL_MUTATION",
        )?;
        drop(writer);
        let positive = VerifiedReplay::replay_until(
            &genesis,
            helper,
            &engine,
            &out.join("blocks"),
            4,
            Instant::now() + Duration::from_secs(120),
        )
        .map_err(|_| "AUTHENTIC_HISTORY")?;
        need(
            positive.ledger().state_hash() == id(&expected["expected_final_state_hash_hex"])?
                && positive.ledger().root() == id(&expected["expected_final_root_hex"])?
                && positive.ledger().collected_fees() == 2,
            "AUTHENTIC_REPLAY_STATE",
        )?;
        let bad = out.join("altered-native-signature");
        copy_tree(&out.join("blocks"), &bad)?;
        let path = bad.join("commit-2.json");
        let mut commit = read_json(&path)?;
        let signature = commit.pointer_mut("/signed_header/commit/signatures/0/signature");
        // The native fixture stores standard Comet RPC commit JSON.
        if let Some(signature) = signature {
            let mut text = signature
                .as_str()
                .ok_or("NATIVE_SIGNATURE_FIELD")?
                .as_bytes()
                .to_vec();
            need(!text.is_empty(), "NATIVE_SIGNATURE_FIELD")?;
            text[0] = if text[0] == b'A' { b'B' } else { b'A' };
            *signature = json!(String::from_utf8(text).map_err(|_| "NATIVE_SIGNATURE_FIELD")?);
        } else {
            return Err("NATIVE_SIGNATURE_FIELD");
        }
        fs::write(
            &path,
            serde_json::to_vec(&commit).map_err(|_| "NATIVE_SIGNATURE_JSON")?,
        )
        .map_err(|_| "NATIVE_SIGNATURE_WRITE")?;
        need(
            VerifiedReplay::replay_until(
                &genesis,
                helper,
                &engine,
                &bad,
                4,
                Instant::now() + Duration::from_secs(120),
            )
            .is_err(),
            "ALTERED_SIGNATURE_ACCEPTED",
        )
    })
}
fn main() {
    // Panic formatting never exposes a private value or upstream error object.
    std::panic::set_hook(Box::new(|_| eprintln!("S15_FIXTURE FAIL PANIC")));
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let arg = |name: &str| {
        args.windows(2)
            .find(|w| w[0] == name)
            .map(|w| PathBuf::from(&w[1]))
    };
    let result = if args.iter().any(|a| a == "--verify-history") {
        match (arg("--helper"), arg("--out")) {
            (Some(h), Some(o)) => verify_history(&h, &o),
            _ => Err("ARGUMENT_CONTRACT"),
        }
    } else {
        match (arg("--roster"), arg("--out")) {
            (Some(r), Some(o)) => generate(&r, &o),
            _ => Err("ARGUMENT_CONTRACT"),
        }
    };
    if let Err(class) = result {
        eprintln!("S15_FIXTURE FAIL {class}");
        std::process::exit(1);
    }
}
