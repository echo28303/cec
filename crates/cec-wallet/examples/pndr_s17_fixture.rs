//! Finite S17 OFFLINE integration fixture. All variable data stays in an
//! owner-private invocation directory. Stdout has only fixed case/stage labels.
use cec_abci::genesis::EngineAppState;
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentContext, PaymentOutput, ProfileArtifacts, Scope,
    SpendInput, pndr_public as public,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_store::ProvisionedIdentity;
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
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Check<T = ()> = Result<T, &'static str>;
fn need(ok: bool, class: &'static str) -> Check {
    if ok { Ok(()) } else { Err(class) }
}
fn case<T>(name: &'static str, f: impl FnOnce() -> Check<T>) -> Check<T> {
    println!("S17_CASE {name} START");
    match f() {
        Ok(v) => {
            println!("S17_CASE {name} PASS");
            Ok(v)
        }
        Err(e) => {
            println!("S17_CASE {name} FAIL {e}");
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
    notes: [cec_crypto::Note; 2],
    slots: [usize; 2],
    packages: [Zeroizing<Vec<u8>>; 2],
    effects: public::Effects,
}
/// Actual native Orchard builder/prover/signatures. The captured note is only
/// proving material; no caller-provided accepted root enters common evaluation.
fn build(
    pk: &ProvingKey,
    ledger: &Ledger,
    input: SpendInput,
    destination: cec_crypto::Address,
    change_destination: cec_crypto::Address,
    amount: u64,
    change: u64,
) -> Check<Built> {
    use orchard::keys::OutgoingViewingKey;
    use orchard::note::ExtractedNoteCommitment;
    let mut rng = UnwrapErr(rand_10::rngs::SysRng);
    let mut ovk_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ovk_seed.as_mut());
    let ovk = OutgoingViewingKey::from(*ovk_seed);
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
    for (address, value, memo) in [
        (destination, amount, [0x16; 512]),
        (change_destination, change, [0x26; 512]),
    ] {
        builder
            .add_output(
                Some(ovk.clone()),
                address,
                orchard::value::NoteValue::from_raw(value),
                memo,
            )
            .map_err(|_| "NATIVE_OUTPUT")?;
    }
    let (unsigned, metadata) = builder
        .build::<i64>(&mut rng)
        .map_err(|_| "NATIVE_BUILD")?
        .ok_or("NATIVE_EMPTY")?;
    let slots = [
        metadata
            .output_action_index(0)
            .ok_or("NATIVE_OUTPUT_SLOT")?,
        metadata
            .output_action_index(1)
            .ok_or("NATIVE_OUTPUT_SLOT")?,
    ];
    need(
        slots[0] != slots[1] && slots.iter().all(|s| *s < 2),
        "NATIVE_OUTPUT_MAPPING",
    )?;
    let effects = effect(&unsigned, &ledger.payment_context(), ledger.genesis_hash())?;
    let eid = effects.id();
    let mut captured = Vec::new();
    let mut packages = Vec::new();
    for (index, slot) in slots.iter().copied().enumerate() {
        // The producer has only the destination address. Actual native shuffled
        // metadata and temporary sender OVK recover each opening before proof.
        let (note, address, memo) = unsigned
            .recover_output_with_ovk(slot, &ovk)
            .ok_or("NATIVE_OVK_CAPTURE")?;
        need(
            note.recipient() == address
                && address == [destination, change_destination][index]
                && note.value().inner() == [amount, change][index]
                && note.rho().to_bytes() == effects.actions[slot].nf,
            "NATIVE_OVK_BINDING",
        )?;
        let package = cec_crypto::pndr_nd1::Package {
            role: (index + 1) as u8,
            eid,
            slot: slot as u8,
            generation: 1,
            opening: cec_crypto::pndr_private::Opening {
                version: 3,
                cmx: ExtractedNoteCommitment::from(note.commitment()).to_bytes(),
                address: address.to_raw_address_bytes(),
                value: note.value().inner(),
                rho: note.rho().to_bytes(),
                rseed: *note.rseed().as_bytes(),
                memo,
            },
        };
        packages.push(package.encode().map_err(|_| "ND1_PACKAGE")?);
        captured.push(note);
    }
    drop((ovk, ovk_seed));
    need(effects.balance == 1, "NATIVE_VALUE")?;
    println!("S17_OPERATION PROOF START");
    let proven = unsigned
        .create_proof(pk, &mut rng)
        .map_err(|_| "NATIVE_PROOF")?;
    println!("S17_OPERATION PROOF PASS");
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
        notes: captured.try_into().map_err(|_| "NATIVE_CAPTURE_COUNT")?,
        slots,
        packages: packages.try_into().map_err(|_| "NATIVE_CAPTURE_COUNT")?,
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
    let mut owner_seeds = Zeroizing::new([[0u8; 32]; 3]);
    for (i, seed) in owner_seeds.iter_mut().enumerate() {
        OsRng.fill_bytes(seed);
        write_new(&out.join(format!("owner-{i}-seed.bin")), seed)?;
    }
    let key = |i: usize| {
        cec_crypto::SpendingKey::from_zip32_seed(&owner_seeds[i], 1, zip32::AccountId::ZERO)
            .map_err(|_| "OWNER_KEY")
    };
    let sender = key(0)?;
    let recipient = key(1)?;
    let successor = key(2)?;
    let sender_fvk = FullViewingKey::from(&sender);
    let recipient_fvk = FullViewingKey::from(&recipient);
    let _successor_fvk = FullViewingKey::from(&successor);
    let genesis = generate_genesis(
        &crypto,
        &descriptor,
        &[PaymentOutput::new(
            sender_fvk.address_at(0_u32, Scope::External),
            1000,
        )],
    )
    .map_err(|_| "GENESIS_NATIVE")?;
    let baseline =
        Ledger::initialize_pndr_evaluation(&crypto, &raw, &genesis.metadata, &genesis.bundles)
            .map_err(|_| "LEDGER_INITIALIZE")?;
    need(
        !descriptor.network_admission_allowed() && NetworkDescriptor::parse(&raw).is_err(),
        "DEFAULT_OFF",
    )?;
    let genesis_note = baseline
        .genesis_entries()
        .iter()
        .flat_map(|g| g.trial_decrypt(&sender_fvk.to_ivk(Scope::External)))
        .next()
        .ok_or("GENESIS_OWNED_NOTE")?;
    let pk = ProvingKey::build(cec_crypto::VERSION.circuit_version());
    let parent = build(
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
        recipient_fvk.address_at(0u32, Scope::External),
        sender_fvk.address_at(0u32, Scope::Internal),
        700,
        299,
    )?;
    let parent_receipt = receipt(&baseline, &keys, &parent.bytes)?;
    let parent_entry = entry(&parent_receipt)?;
    let mut memory = baseline.clone();
    let first = memory
        .prepare(&crypto, 1, &[parent_entry])
        .map_err(|_| "FIRST_PREPARE")?;
    memory.activate(&first).map_err(|_| "FIRST_ACTIVATE")?;
    let mut schedule = Vec::new();
    schedule.push(json!({"schema":"cec-llwr-signed-schedule-row-v1","height":first.height(),"header_app_hash_hex":hex::encode(first.previous_hash()),"post_app_hash_hex":hex::encode(first.state_hash()),"entries_hex":first.entries().iter().map(hex::encode).collect::<Vec<_>>()}));
    for height in 2..=3 {
        let p = memory
            .prepare(&crypto, height, &[])
            .map_err(|_| "EMPTY_PREPARE")?;
        schedule.push(json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(p.previous_hash()),"post_app_hash_hex":hex::encode(p.state_hash()),"entries_hex":[]}));
        memory.activate(&p).map_err(|_| "EMPTY_ACTIVATE")?;
    }
    // Private output-scoped material, never included in the engine public trace.
    for (payment_index, built, receipt_bytes) in [(0, &parent, &parent_receipt)] {
        write_new(
            &out.join(format!("payment-{payment_index}.bin")),
            &built.bytes,
        )?;
        write_new(
            &out.join(format!("payment-{payment_index}-resigned.bin")),
            &built.resigned,
        )?;
        write_new(
            &out.join(format!("receipt-{payment_index}.bin")),
            receipt_bytes,
        )?;
        for role_index in 0..2 {
            let stem = format!("package-{payment_index}-{role_index}");
            write_new(
                &out.join(format!("{stem}.bin")),
                &built.packages[role_index],
            )?;
            let reference = cec_crypto::pndr_nd1::Reference {
                tid: public::transaction_id(&built.bytes),
                eid: built.effects.id(),
                slot: built.slots[role_index] as u8,
            };
            write_new(
                &out.join(format!("{stem}-reference.bin")),
                &reference.encode().map_err(|_| "ND1_REFERENCE")?,
            )?;
            for (purpose, suffix) in [
                (cec_crypto::pndr_nd1::Purpose::Note, "context"),
                (
                    cec_crypto::pndr_nd1::Purpose::LaterReference,
                    "reference-context",
                ),
            ] {
                let context = cec_crypto::pndr_nd1::Context::new(
                    baseline.context().network,
                    baseline.context().config,
                    baseline.context().profile,
                    baseline.genesis_hash(),
                    purpose,
                    (role_index + 1) as u8,
                    1,
                )
                .map_err(|_| "ND1_CONTEXT")?;
                write_new(&out.join(format!("{stem}-{suffix}.bin")), &context.encode())?;
            }
        }
    }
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
        &json!({
        "schema":"cec-pndr-s17-signed-fixture-cec-v1","chain_id":baseline.chain_id(),
        "config_hash_hex":hex::encode(baseline.context().config),"genesis_app_hash_hex":hex::encode(baseline.state_hash()),"heights":3,"monetary_heights":[1],
        "expected_final_state_hash_hex":hex::encode(memory.state_hash()),"expected_final_root_hex":hex::encode(memory.root()),
        "offline_candidate_proofs":1,"offline_genesis_proofs":1,"running_financial_networks":0}),
    )?;
    println!("S17_FIXTURE GENERATION PASS");
    Ok(())
}
struct SealWorker {
    executable: fs::File,
    next: u64,
    captures: PathBuf,
}
impl SealWorker {
    fn pin(path: &Path, expected: [u8; 32], out: &Path) -> Check<Self> {
        use std::os::unix::fs::MetadataExt;
        let mut executable = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| "SEAL_WORKER_PIN")?;
        let m = executable.metadata().map_err(|_| "SEAL_WORKER_PIN")?;
        need(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o222 == 0
                && m.mode() & 0o111 != 0
                && m.mode() & 0o7000 == 0
                && m.len() > 0
                && m.len() < 2 * 1024 * 1024 * 1024,
            "SEAL_WORKER_METADATA",
        )?;
        use std::io::Read;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = executable.read(&mut buf).map_err(|_| "SEAL_WORKER_HASH")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        need(
            <[u8; 32]>::from(hasher.finalize()) == expected,
            "SEAL_WORKER_HASH",
        )?;
        let captures = out.join("seal-captures");
        directory(&captures)?;
        Ok(Self {
            executable,
            next: 0,
            captures,
        })
    }
    fn call(&mut self, request: &[u8], expected_len: usize) -> Check<Zeroizing<Vec<u8>>> {
        use std::{
            io::Read,
            os::{
                fd::AsRawFd,
                unix::process::{CommandExt, ExitStatusExt},
            },
            process::{Command, Stdio},
        };
        need(
            request.len() <= 2099 && expected_len <= 2048,
            "SEAL_WORKER_BOUND",
        )?;
        struct Owned {
            child: std::process::Child,
            reaped: bool,
        }
        impl Drop for Owned {
            fn drop(&mut self) {
                if !self.reaped {
                    unsafe {
                        libc::kill(-(self.child.id() as i32), libc::SIGKILL);
                    }
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
            }
        }
        fn nonblock(fd: i32) -> Check {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            need(
                flags >= 0
                    && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
                "SEAL_WORKER_PIPE",
            )
        }
        fn drain(r: &mut impl Read, out: &mut Vec<u8>, cap: usize) -> Check<bool> {
            let mut buffer = Zeroizing::new([0u8; 4096]);
            loop {
                match r.read(buffer.as_mut()) {
                    Ok(0) => return Ok(true),
                    Ok(n) => {
                        let room = cap.saturating_sub(out.len());
                        out.extend_from_slice(&buffer[..n.min(room)]);
                        need(n <= room, "SEAL_WORKER_OUTPUT_BOUND")?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                    Err(_) => return Err("SEAL_WORKER_PIPE"),
                }
            }
        }
        let fd = self.executable.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{fd}"));
        command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::umask(0o077);
                if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                    || libc::fcntl(fd, libc::F_SETFD, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut owned = Owned {
            child: command.spawn().map_err(|_| "SEAL_WORKER_SPAWN")?,
            reaped: false,
        };
        let mut input = owned.child.stdin.take();
        let mut stdout = owned.child.stdout.take().ok_or("SEAL_WORKER_PIPE")?;
        let mut stderr = owned.child.stderr.take().ok_or("SEAL_WORKER_PIPE")?;
        nonblock(input.as_ref().ok_or("SEAL_WORKER_PIPE")?.as_raw_fd())?;
        nonblock(stdout.as_raw_fd())?;
        nonblock(stderr.as_raw_fd())?;
        let mut output = Zeroizing::new(Vec::new());
        let mut diagnostic = Zeroizing::new(Vec::new());
        let mut written = 0;
        let mut out_eof = false;
        let mut err_eof = false;
        let mut status = None;
        let deadline = Instant::now() + Duration::from_secs(30);
        let result = (|| -> Check {
            loop {
                need(Instant::now() < deadline, "SEAL_WORKER_TIMEOUT")?;
                if let Some(pipe) = &mut input {
                    match pipe.write(&request[written..]) {
                        Ok(0) => return Err("SEAL_WORKER_PIPE"),
                        Ok(n) => written += n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                            ) =>
                        {
                            ()
                        }
                        Err(_) => return Err("SEAL_WORKER_PIPE"),
                    };
                    if written == request.len() {
                        input.take();
                    }
                }
                if !out_eof {
                    out_eof = drain(&mut stdout, &mut output, 2048)?;
                }
                if !err_eof {
                    err_eof = drain(&mut stderr, &mut diagnostic, 65536)?;
                }
                if out_eof && err_eof {
                    if let Some(exit) = owned.child.try_wait().map_err(|_| "SEAL_WORKER_WAIT")? {
                        owned.reaped = true;
                        status = Some(exit);
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            need(
                written == request.len()
                    && status.is_some_and(|s| s.code() == Some(0))
                    && diagnostic.is_empty()
                    && output.len() == expected_len,
                "SEAL_WORKER_RESULT",
            )
        })();
        if !owned.reaped {
            unsafe {
                libc::kill(-(owned.child.id() as i32), libc::SIGKILL);
            }
            let _ = owned.child.kill();
            status = owned.child.wait().ok();
            owned.reaped = true;
        }
        let index = self.next;
        self.next += 1;
        write_new(
            &self.captures.join(format!("call-{index}-stdout.bin")),
            &output,
        )?;
        write_new(
            &self.captures.join(format!("call-{index}-stderr.bin")),
            &diagnostic,
        )?;
        json_new(
            &self.captures.join(format!("call-{index}-status.json")),
            &json!({"exit":status.and_then(|s|s.code()),"signal":status.and_then(|s|s.signal()),"stdout_bytes":output.len(),"stderr_bytes":diagnostic.len(),"normal_zero":status.is_some_and(|s|s.code()==Some(0))}),
        )?;
        result?;
        Ok(output)
    }
    fn generate_pair(&mut self) -> Check<(Zeroizing<[u8; 32]>, Vec<u8>)> {
        let mut request = b"PNDRND1F\x01".to_vec();
        request.push(1);
        let response = self.call(&request, 1248)?;
        Ok((
            Zeroizing::new(response[..32].try_into().map_err(|_| "SEAL_KEY_LENGTH")?),
            response[32..].to_vec(),
        ))
    }
    fn seal(
        &mut self,
        seed: &[u8; 32],
        context: &cec_crypto::pndr_nd1::Context,
        plaintext: &[u8],
    ) -> Check<Zeroizing<Vec<u8>>> {
        let mut request = Zeroizing::new(b"PNDRND1F\x01".to_vec());
        request.push(2);
        request.extend(seed);
        request.extend(context.encode().as_slice());
        request.extend(plaintext);
        self.call(&request, context.purpose().frame_len())
    }
}
fn seal_fixture(worker: &Path, hash: [u8; 32], out: &Path) -> Check {
    use cec_crypto::pndr_nd1::Context;
    private_directory(out)?;
    let mut worker = SealWorker::pin(worker, hash, out)?;
    let (seed1, public1) = worker.generate_pair()?;
    for owner in ["sender", "recipient"] {
        let (seed, public) = worker.generate_pair()?;
        write_new(
            &out.join(format!("{owner}-delivery-seed.bin")),
            seed.as_slice(),
        )?;
        write_new(&out.join(format!("{owner}-delivery-public.bin")), &public)?;
    }
    write_new(
        &out.join("delivery-generation-1-seed.bin"),
        seed1.as_slice(),
    )?;
    write_new(&out.join("delivery-generation-1-public.bin"), &public1)?;
    for payment in 0..1 {
        for role in 0..2 {
            let stem = format!("package-{payment}-{role}");
            let package = Zeroizing::new(
                fs::read(out.join(format!("{stem}.bin"))).map_err(|_| "SEAL_PACKAGE_READ")?,
            );
            let context = Context::decode(
                &fs::read(out.join(format!("{stem}-context.bin")))
                    .map_err(|_| "SEAL_CONTEXT_READ")?,
            )
            .map_err(|_| "SEAL_CONTEXT")?;
            let reference = Zeroizing::new(
                fs::read(out.join(format!("{stem}-reference.bin")))
                    .map_err(|_| "SEAL_REFERENCE_READ")?,
            );
            let reference_context = Context::decode(
                &fs::read(out.join(format!("{stem}-reference-context.bin")))
                    .map_err(|_| "SEAL_CONTEXT_READ")?,
            )
            .map_err(|_| "SEAL_CONTEXT")?;
            write_new(
                &out.join(format!("{stem}-frame.bin")),
                &worker.seal(&seed1, &context, &package)?,
            )?;
            write_new(
                &out.join(format!("{stem}-reference-frame.bin")),
                &worker.seal(&seed1, &reference_context, &reference)?,
            )?;
        }
    }
    println!("S17_FIXTURE SEAL PASS");
    Ok(())
}
/// Called only after the real gated sink retained the new exact candidate.
/// The independent replay constructs native history from these released bytes.
fn finalize(helper: &Path, out: &Path, released: &Path) -> Check {
    use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
    private_directory(out)?;
    let expected = read_json(&out.join("cec-fixture.json"))?;
    let engine = out.join("engine-genesis.json");
    let engine_bytes = fs::read(&engine).map_err(|_| "ENGINE_GENESIS_READ")?;
    let genesis = std::sync::Arc::new(
        ApplicationGenesis::load_pndr_evaluation(
            helper,
            &engine,
            Sha256::digest(&engine_bytes).into(),
            id(&expected["config_hash_hex"])?,
            ProfileArtifacts::embedded(),
        )
        .map_err(|_| "AUTHENTIC_GENESIS")?,
    );
    let replay = VerifiedReplay::replay_until(
        &genesis,
        helper,
        &engine,
        &out.join("blocks"),
        3,
        Instant::now() + Duration::from_secs(120),
    )
    .map_err(|_| "AUTHENTIC_HISTORY")?;
    let mut memory = replay.ledger().clone();
    let payment = fs::read(released).map_err(|_| "RELEASED_CANDIDATE_READ")?;
    need(
        payment.len() == public::T_LEN && memory.collected_fees() == 1,
        "RELEASED_CANDIDATE_BOUND",
    )?;
    let mut keys = Vec::new();
    for i in 0..4 {
        let seed = Zeroizing::new(
            fs::read(out.join(format!("cec-identity-{i}/cec-signing-key.bin")))
                .map_err(|_| "CEC_FIXTURE_KEY")?,
        );
        keys.push(SigningKey::from_bytes(
            &seed.as_slice().try_into().map_err(|_| "CEC_FIXTURE_KEY")?,
        ));
    }
    let released_receipt = receipt(&memory, &keys, &payment)?;
    let mut schedule = fs::read(out.join("schedule.jsonl")).map_err(|_| "FIXTURE_READ")?;
    for height in 4..=6 {
        let entries = if height == 4 {
            vec![entry(&released_receipt)?]
        } else {
            vec![]
        };
        let prepared = memory
            .prepare(&genesis.crypto(), height, &entries)
            .map_err(|_| "RELEASED_NATIVE_EVALUATION")?;
        let row = json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,
            "header_app_hash_hex":hex::encode(prepared.previous_hash()),"post_app_hash_hex":hex::encode(prepared.state_hash()),
            "entries_hex":prepared.entries().iter().map(hex::encode).collect::<Vec<_>>()});
        schedule.extend(serde_json::to_vec(&row).map_err(|_| "SCHEDULE_JSON")?);
        schedule.push(b'\n');
        memory
            .activate(&prepared)
            .map_err(|_| "RELEASED_NATIVE_ACTIVATE")?;
    }
    need(memory.collected_fees() == 2, "RELEASED_NATIVE_ACCOUNTING")?;
    write_new(&out.join("terminal-schedule.jsonl"), &schedule)?;
    write_new(&out.join("released-receipt.bin"), &released_receipt)?;
    json_new(
        &out.join("terminal-context.json"),
        &json!({"schema":"cec-pndr-s17-terminal-context-v1",
        "height":6,"checkpoint_height":5,"monetary_height":4,
        "expected_final_state_hash_hex":hex::encode(memory.state_hash()),
        "expected_final_root_hex":hex::encode(memory.root())}),
    )?;
    println!("S17_FIXTURE TERMINAL_EVALUATION PASS");
    Ok(())
}

fn finalize_next(helper: &Path, out: &Path, released: &Path, hop: u8) -> Check {
    use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
    private_directory(out)?;
    let s18 =
        out == Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/offline-07/source",
        ) && hop <= 1;
    let s19 = hop == 0
        && out.starts_with("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01")
        && out.file_name() == Some(std::ffi::OsStr::new("source"))
        && out.canonicalize().is_ok_and(|canonical| canonical == out);
    let s25 = hop == 0
        && out
            == Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline/source",
            )
        && out.canonicalize().is_ok_and(|canonical| canonical == out);
    let s28 = hop <= 1
        && out
            == Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline/source",
            )
        && out.canonicalize().is_ok_and(|canonical| canonical == out);
    // One bounded current signed-reentry component fixture. Reuses the
    // existing genuine base/genesis and this exact candidate; no initializer.
    let retained_reentry_fixture = hop == 0
        && out
            == Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S27b/s28-signed-reentry-01/source",
            )
        && out.canonicalize().is_ok_and(|canonical| canonical == out)
        && fs::symlink_metadata(out).is_ok_and(|metadata| {
            metadata.is_dir()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o700
        });
    need(
        (s18 || s19 || s25 || s28 || retained_reentry_fixture)
            && released == out.join(format!("offline-hop-{hop}-candidate.bin")),
        "OFFLINE_CAPACITY_SCOPE",
    )?;
    let before_height = 3 + u64::from(hop) * 3;
    let prefix_blocks = if hop == 0 {
        out.join("blocks")
    } else {
        out.join("offline-hop-0-blocks")
    };
    let prefix_schedule = if hop == 0 {
        out.join("schedule.jsonl")
    } else {
        out.join("offline-hop-0-schedule.jsonl")
    };
    let expected = read_json(&out.join("cec-fixture.json"))?;
    let engine = out.join("engine-genesis.json");
    let engine_bytes = fs::read(&engine).map_err(|_| "ENGINE_GENESIS_READ")?;
    let genesis = std::sync::Arc::new(
        ApplicationGenesis::load_pndr_evaluation(
            helper,
            &engine,
            Sha256::digest(&engine_bytes).into(),
            id(&expected["config_hash_hex"])?,
            ProfileArtifacts::embedded(),
        )
        .map_err(|_| "AUTHENTIC_GENESIS")?,
    );
    let replay = VerifiedReplay::replay_until(
        &genesis,
        helper,
        &engine,
        &prefix_blocks,
        before_height,
        Instant::now() + Duration::from_secs(120),
    )
    .map_err(|_| "AUTHENTIC_HISTORY")?;
    let mut memory = replay.ledger().clone();
    let payment = fs::read(released).map_err(|_| "RELEASED_CANDIDATE_READ")?;
    need(
        payment.len() == public::T_LEN && memory.collected_fees() == 1 + u128::from(hop),
        "RELEASED_CANDIDATE_BOUND",
    )?;
    let mut keys = Vec::new();
    for i in 0..4 {
        let seed = Zeroizing::new(
            fs::read(out.join(format!("cec-identity-{i}/cec-signing-key.bin")))
                .map_err(|_| "CEC_FIXTURE_KEY")?,
        );
        keys.push(SigningKey::from_bytes(
            &seed.as_slice().try_into().map_err(|_| "CEC_FIXTURE_KEY")?,
        ));
    }
    let released_receipt = receipt(&memory, &keys, &payment)?;
    let mut schedule = fs::read(prefix_schedule).map_err(|_| "FIXTURE_READ")?;
    for height in before_height + 1..=before_height + 3 {
        let entries = if height == before_height + 1 {
            vec![entry(&released_receipt)?]
        } else {
            vec![]
        };
        let prepared = memory
            .prepare(&genesis.crypto(), height, &entries)
            .map_err(|_| "RELEASED_NATIVE_EVALUATION")?;
        let row = json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,
            "header_app_hash_hex":hex::encode(prepared.previous_hash()),"post_app_hash_hex":hex::encode(prepared.state_hash()),
            "entries_hex":prepared.entries().iter().map(hex::encode).collect::<Vec<_>>()});
        schedule.extend(serde_json::to_vec(&row).map_err(|_| "SCHEDULE_JSON")?);
        schedule.push(b'\n');
        memory
            .activate(&prepared)
            .map_err(|_| "RELEASED_NATIVE_ACTIVATE")?;
    }
    need(
        memory.collected_fees() == 2 + u128::from(hop),
        "RELEASED_NATIVE_ACCOUNTING",
    )?;
    write_new(
        &out.join(format!("offline-hop-{hop}-schedule.jsonl")),
        &schedule,
    )?;
    write_new(
        &out.join(format!("offline-hop-{hop}-receipt.bin")),
        &released_receipt,
    )?;
    json_new(
        &out.join(format!("offline-hop-{hop}-context.json")),
        &json!({"schema":"cec-pndr-s18-offline-terminal-context-v1",
        "hop":hop,"height":before_height+3,"checkpoint_height":before_height+2,"monetary_height":before_height+1,
        "expected_final_state_hash_hex":hex::encode(memory.state_hash()),
        "expected_final_root_hex":hex::encode(memory.root())}),
    )?;
    if s25 {
        println!("S25_OFFLINE_FIXTURE TERMINAL_EVALUATION PASS");
    } else {
        println!("S18_OFFLINE_FIXTURE TERMINAL_EVALUATION PASS");
    }
    Ok(())
}

fn main() {
    // Panic formatting never exposes a private value or upstream error object.
    std::panic::set_hook(Box::new(|_| eprintln!("S17_FIXTURE FAIL PANIC")));
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let arg = |name: &str| {
        args.windows(2)
            .find(|w| w[0] == name)
            .map(|w| PathBuf::from(&w[1]))
    };
    let result = if args.iter().any(|a| a == "--finalize-next") {
        let hop = args
            .windows(2)
            .find(|w| w[0] == "--hop")
            .and_then(|w| w[1].parse::<u8>().ok());
        match (arg("--helper"), arg("--out"), arg("--released"), hop) {
            (Some(h), Some(o), Some(r), Some(hop @ 0..=1)) => finalize_next(&h, &o, &r, hop),
            _ => Err("ARGUMENT_CONTRACT"),
        }
    } else if args.iter().any(|a| a == "--finalize") {
        match (arg("--helper"), arg("--out"), arg("--released")) {
            (Some(h), Some(o), Some(r)) => finalize(&h, &o, &r),
            _ => Err("ARGUMENT_CONTRACT"),
        }
    } else if args.iter().any(|a| a == "--seal-fixture") {
        let hash = args
            .windows(2)
            .find(|w| w[0] == "--worker-sha256")
            .and_then(|w| hex::decode(&w[1]).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        match (arg("--worker"), hash, arg("--out")) {
            (Some(w), Some(h), Some(o)) => seal_fixture(&w, h, &o),
            _ => Err("ARGUMENT_CONTRACT"),
        }
    } else {
        match (arg("--roster"), arg("--out")) {
            (Some(r), Some(o)) => generate(&r, &o),
            _ => Err("ARGUMENT_CONTRACT"),
        }
    };
    if let Err(class) = result {
        eprintln!("S17_FIXTURE FAIL {class}");
        std::process::exit(1);
    }
}
