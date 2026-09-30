//! Fresh, genuine-proof application contention schedules on durable production stores.
//!
//! The partition is a declared 2/2 delivery schedule, not a native network fault.
//! No CometBFT process starts here. The unrelated checkpoint exercises application
//! persistence and a genuinely accepted changed anchor, not engine authentication.
//! Wallet restoration and native transport evidence are separate conjunctions.
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::Phase,
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput, SpendingKey,
    generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_store::{
    ArtifactKind, DurableWriter, PendingVote, ProvisionedIdentity, StoreError, VoteOutcome,
    WriterConfig,
};
use libp2p::identity;
use serde_json::json;
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Check<T = ()> = Result<T, &'static str>;
fn checked<T, E>(value: Result<T, E>, code: &'static str) -> Check<T> {
    value.map_err(|_| code)
}
fn need(value: bool, code: &'static str) -> Check {
    if value { Ok(()) } else { Err(code) }
}
fn private_dir(path: &Path) -> Check {
    let m = checked(fs::symlink_metadata(path), "DIRECTORY_METADATA")?;
    need(
        m.is_dir()
            && m.mode() & 0o077 == 0
            && m.uid() == checked(fs::metadata("/proc/self"), "SELF_METADATA")?.uid()
            && checked(path.canonicalize(), "DIRECTORY_CANONICAL")? == path,
        "PRIVATE_CANONICAL_DIRECTORY",
    )
}
fn write_new(path: &Path, raw: &[u8]) -> Check {
    private_dir(path.parent().ok_or("OUTPUT_PARENT")?)?;
    let mut f = checked(
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(0o400000)
            .open(path),
        "NEW_PRIVATE_OUTPUT",
    )?;
    checked(f.write_all(raw), "OUTPUT_WRITE")?;
    checked(f.sync_all(), "OUTPUT_SYNC")
}
fn scratch() -> Check<PathBuf> {
    let parent = PathBuf::from(
        std::env::var_os("CEC_A4_STALL_DIRECTORY").ok_or("PRIVATE_DIRECTORY_REQUIRED")?,
    );
    private_dir(&parent)?;
    let local = checked(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local")
            .canonicalize(),
        "LOCAL",
    )?;
    need(
        parent.starts_with(&local) && parent != local,
        "SCRATCH_SCOPE",
    )?;
    let run = parent.join(format!(
        "stall-{}-{}",
        std::process::id(),
        checked(SystemTime::now().duration_since(UNIX_EPOCH), "CLOCK")?.as_nanos()
    ));
    checked(
        fs::DirBuilder::new().mode(0o700).create(&run),
        "FRESH_DIRECTORY",
    )?;
    private_dir(&run)?;
    write_new(&run.join("RUN-SENTINEL.json"),
        br#"{"schema":"cec-a4-successor-stall-private-v1","private_runtime":true,"disposable":false}"#)?;
    Ok(run)
}
fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("database-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn vote(value: VoteOutcome) -> Check<PendingVote> {
    match value {
        VoteOutcome::Vote(v) => Ok(v),
        _ => Err("EXPECTED_DURABLE_VOTE"),
    }
}
fn certificate(ledger: &Ledger, phase: Phase, tx: Id, votes: &[Vote]) -> Check<Vec<u8>> {
    checked(
        checked(
            Certificate::collect(
                &ledger.context(),
                ledger.descriptor().roster(),
                phase,
                tx,
                votes,
            ),
            "CERTIFICATE_COLLECT",
        )?
        .encode(),
        "CERTIFICATE_ENCODE",
    )
}
fn conflict(value: Result<VoteOutcome, StoreError>) -> Check {
    need(
        matches!(
            value,
            Err(StoreError::Core(cec_core::Error::ReservationConflict))
        ),
        "RESERVATION_CONFLICT_REQUIRED",
    )
}
fn run() -> Check {
    let started = Instant::now();
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "CRYPTO")?;
    let ids = (0..4)
        .map(|i| {
            checked(
                ProvisionedIdentity::provision(&config(&root, i).identity),
                "FRESH_SIGNER",
            )
        })
        .collect::<Check<Vec<_>>>()?;
    let members = ids.iter().map(|id| {
        let comet = checked(identity::Keypair::generate_ed25519().public().try_into_ed25519(), "COMET_KEY")?.to_bytes();
        Ok(json!({"cec_public_key_hex":hex::encode(id.public_key()),"comet_public_key_hex":hex::encode(comet),
            "transport_peer_id":identity::Keypair::generate_ed25519().public().to_peer_id().to_string()}))
    }).collect::<Check<Vec<_>>>()?;
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let raw = checked(
        cj::encode(
            &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,
        "max_frame_bytes":65536,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}}),
        ),
        "DESCRIPTOR_ENCODE",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "DESCRIPTOR")?;
    let mut challenge = [0; 32];
    checked(getrandom::fill(&mut challenge), "OS_RNG")?;
    let possession = ids
        .iter()
        .map(|id| checked(id.prove_possession(challenge), "POSSESSION"))
        .collect::<Check<Vec<_>>>()?;
    checked(
        descriptor
            .roster()
            .verify_possession(challenge, &possession),
        "ROSTER_POSSESSION",
    )?;
    let keys = (0..4).map(|_| generate_spending_key()).collect::<Vec<_>>();
    // Disposable input authority is retained only in this ignored owner-only
    // run. No key, note or witness is serialized into sanitized evidence.
    for (i, key) in keys.iter().enumerate() {
        write_new(&root.join(format!("input-key-{i}.private")), key.to_bytes())?;
    }
    let views = keys.iter().map(FullViewingKey::from).collect::<Vec<_>>();
    let outputs = views
        .iter()
        .map(|v| PaymentOutput::new(v.address_at(0u32, Scope::External), 100))
        .collect::<Vec<_>>();
    let artifacts = checked(
        generate_genesis(&crypto, &descriptor, &outputs),
        "GENESIS_PROOF",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "GENESIS_VERIFY",
    )?;
    for (name, bytes) in [
        ("descriptor.json", raw.as_slice()),
        ("genesis.json", artifacts.metadata.as_slice()),
        ("genesis.bin", artifacts.bundles.as_slice()),
    ] {
        write_new(&root.join(name), bytes)?;
    }
    let destination =
        FullViewingKey::from(&generate_spending_key()).address_at(0u32, Scope::External);
    let payment = |indices: &[usize], tree_ledger: &Ledger| -> Check<Vec<u8>> {
        let inputs = indices
            .iter()
            .map(|i| {
                let mut found = ledger.genesis_entries()[i / 2]
                    .trial_decrypt(&views[*i].to_ivk(Scope::External));
                need(found.len() == 1, "GENESIS_NOTE_COUNT")?;
                let note = found.remove(0);
                Ok(SpendInput {
                    spending_key: checked(
                        Option::<SpendingKey>::from(SpendingKey::from_bytes(*keys[*i].to_bytes()))
                            .ok_or(()),
                        "KEY_RECONSTRUCT",
                    )?,
                    note: note.note,
                    path: checked(
                        tree_ledger
                            .tree()
                            .witness((i / 2 * 2 + note.action_index) as u64),
                        "INPUT_WITNESS",
                    )?,
                })
            })
            .collect::<Check<Vec<_>>>()?;
        checked(
            crypto.build_payment(
                &tree_ledger.payment_context(),
                &inputs,
                &[PaymentOutput::new(
                    destination,
                    indices.len() as u64 * 100 - 1,
                )],
                tree_ledger.tree().root(),
            ),
            "PAYMENT_PROOF",
        )
    };
    let t = payment(&[0, 1], &ledger)?;
    let u = payment(&[0, 2], &ledger)?;
    write_new(&root.join("T.bin"), &t)?;
    write_new(&root.join("U.bin"), &u)?;
    let tv = checked(
        crypto.verify_payment(&t, &ledger.payment_context(), ledger.accepted_roots()),
        "T_VERIFY",
    )?;
    let uv = checked(
        crypto.verify_payment(&u, &ledger.payment_context(), ledger.accepted_roots()),
        "U_VERIFY",
    )?;
    need(
        tv.nullifiers().len() == 2
            && uv.nullifiers().len() == 2
            && tv
                .nullifiers()
                .iter()
                .filter(|n| uv.nullifiers().contains(n))
                .count()
                == 1,
        "REAL_TWO_INPUT_OVERLAP",
    )?;
    let mut writers = ids
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            checked(
                DurableWriter::create(
                    config(&root, i),
                    id,
                    ledger.clone(),
                    ProfileArtifacts::embedded(),
                ),
                "DURABLE_WRITER",
            )
        })
        .collect::<Check<Vec<_>>>()?;
    let mut original = Vec::new();
    for (i, w) in writers.iter().enumerate() {
        original.push(vote(checked(
            w.reserve(if i < 2 { &t } else { &u }),
            "PARTITION_RESERVE",
        )?)?);
    }
    // Neither half can manufacture a quorum, including by duplicating one vote.
    let votes = original.iter().map(|v| v.vote.clone()).collect::<Vec<_>>();
    need(
        certificate(&ledger, Phase::Reserve, *tv.tx_id(), &votes[..2]).is_err()
            && certificate(&ledger, Phase::Reserve, *uv.tx_id(), &votes[2..]).is_err(),
        "NO_PARTITION_CERTIFICATE",
    )?;
    need(
        certificate(
            &ledger,
            Phase::Reserve,
            *tv.tx_id(),
            &[votes[0].clone(), votes[0].clone(), votes[1].clone()],
        )
        .is_err(),
        "DUPLICATE_VOTE_NOT_QUORUM",
    )?;
    let mut spoofed = votes[0].clone();
    spoofed.signer = 3;
    need(
        ledger
            .descriptor()
            .roster()
            .verify_vote(&ledger.context(), &spoofed)
            .is_err(),
        "SPOOFED_SIGNER_REJECTED",
    )?;
    let unchanged = |writers: &[DurableWriter]| -> Check {
        for (i, w) in writers.iter().enumerate() {
            let (own, other) = if i < 2 { (&tv, &u) } else { (&uv, &t) };
            need(
                checked(w.status(), "STATUS")?.reserve_count == 1,
                "RESERVATION_COUNTER",
            )?;
            for nf in own.nullifiers() {
                need(
                    checked(w.artifact("reserve_history", nf), "RESERVE_HISTORY")?
                        == Some(own.tx_id().to_vec()),
                    "ALL_INPUTS_REMAIN_RESERVED",
                )?;
            }
            need(
                checked(w.artifact("tx", own.tx_id()), "RETAINED_PAYMENT")?
                    == Some(if i < 2 { t.clone() } else { u.clone() }),
                "PAYMENT_RETAINED",
            )?;
            need(
                checked(w.pending_votes(), "PENDING_VOTES")? == vec![original[i].clone()],
                "SIGNED_INTENT_RETAINED",
            )?;
            need(
                checked(
                    w.artifacts(ArtifactKind::Receipt, *own.tx_id(), 4),
                    "RECEIPTS",
                )?
                .is_empty(),
                "NO_STALLED_RECEIPT",
            )?;
            let sequence = checked(w.status(), "STATUS")?.durable_sequence;
            need(
                vote(checked(
                    w.reserve(if i < 2 { &t } else { &u }),
                    "IDENTICAL_RETRY",
                )?)? == original[i],
                "IDEMPOTENT_VOTE",
            )?;
            conflict(w.reserve(other))?;
            need(
                checked(w.status(), "STATUS")?.durable_sequence == sequence,
                "REJECTION_HISTORY_UNCHANGED",
            )?;
        }
        Ok(())
    };
    unchanged(&writers)?;
    // No collector is present. Abandoning its local work cannot change writers.
    drop(votes);
    std::thread::sleep(std::time::Duration::from_millis(25));
    unchanged(&writers)?;
    // Entire production signing history is retained across actual disk reopen.
    drop(writers);
    writers = (0..4)
        .map(|i| {
            checked(
                DurableWriter::open(
                    config(&root, i),
                    ledger.clone(),
                    ProfileArtifacts::embedded(),
                ),
                "DURABLE_RESTART",
            )
        })
        .collect::<Check<Vec<_>>>()?;
    unchanged(&writers)?;
    // An unrelated, genuine spend changes the committed anchor without healing
    // either stalled attempt. These are application commits, not engine finality.
    let a = payment(&[3], &ledger)?;
    write_new(&root.join("unrelated-payment.bin"), &a)?;
    let av = checked(
        crypto.verify_payment(&a, &ledger.payment_context(), ledger.accepted_roots()),
        "A_VERIFY",
    )?;
    let ar = writers
        .iter()
        .map(|w| vote(checked(w.reserve(&a), "UNCONTENDED_RESERVE")?).map(|v| v.vote))
        .collect::<Check<Vec<_>>>()?;
    let arc = certificate(&ledger, Phase::Reserve, *av.tx_id(), &ar)?;
    let ap = writers
        .iter()
        .map(|w| vote(checked(w.publish(&a, &arc), "UNCONTENDED_PUBLISH")?).map(|v| v.vote))
        .collect::<Check<Vec<_>>>()?;
    let apc = certificate(&ledger, Phase::Publish, *av.tx_id(), &ap)?;
    let reserve_certificate = checked(
        Certificate::decode(&arc, ledger.descriptor().roster()),
        "RESERVE_CERTIFICATE_DECODE",
    )?;
    let publish_certificate = checked(
        Certificate::decode(&apc, ledger.descriptor().roster()),
        "PUBLISH_CERTIFICATE_DECODE",
    )?;
    let receipt = checked(
        Receipt::encode(&a, &reserve_certificate, &publish_certificate),
        "RECEIPT_ENCODE",
    )?;
    let mut entry = Vec::new();
    checked(
        cec_core::wire::put_bytes(&mut entry, &receipt),
        "CHECKPOINT_ENTRY_FRAME",
    )?;
    for w in &writers {
        let prepared = checked(
            w.prepare_checkpoint(1, std::slice::from_ref(&entry), [0x35; 32]),
            "PREPARE_UNRELATED_CHECKPOINT",
        )?;
        checked(
            w.commit_checkpoint(1, prepared.input_hash),
            "COMMIT_UNRELATED_CHECKPOINT",
        )?;
    }
    let updated = checked(writers[0].snapshot(), "UPDATED_LEDGER")?;
    need(
        updated.root() != ledger.root() && updated.applied().contains_key(av.tx_id()),
        "GENUINE_CHANGED_ANCHOR",
    )?;
    let changed_t = payment(&[0, 1], &updated)?;
    let changed_u = payment(&[0, 2], &updated)?;
    write_new(&root.join("changed-anchor-T.bin"), &changed_t)?;
    write_new(&root.join("changed-anchor-U.bin"), &changed_u)?;
    for (candidate, original_verified) in [(&changed_t, &tv), (&changed_u, &uv)] {
        let verified = checked(
            crypto.verify_payment(
                candidate,
                &updated.payment_context(),
                updated.accepted_roots(),
            ),
            "CHANGED_ANCHOR_NATIVE_VERIFY",
        )?;
        need(
            verified.tx_id() != original_verified.tx_id(),
            "CHANGED_ANCHOR_NEW_TX",
        )?;
        // Genuine proof construction randomizes action order. Reservation
        // identity is the exact nullifier set, not its envelope ordering.
        let changed_inputs = verified
            .nullifiers()
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        let original_inputs = original_verified
            .nullifiers()
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        need(
            changed_inputs == original_inputs && changed_inputs.len() == 2,
            "CHANGED_ANCHOR_SAME_INPUTS",
        )?;
        for w in &writers {
            conflict(w.reserve(candidate))?;
        }
    }
    for (i, w) in writers.iter().enumerate() {
        let own = if i < 2 { &tv } else { &uv };
        for nf in own.nullifiers() {
            need(
                checked(w.artifact("reserve_history", nf), "CHANGED_ANCHOR_HISTORY")?
                    == Some(own.tx_id().to_vec()),
                "ANCHOR_NEVER_UNLOCKS",
            )?;
        }
        need(
            checked(w.pending_votes(), "CHANGED_ANCHOR_VOTES")?.contains(&original[i]),
            "ORIGINAL_SIGNING_INTENT_SURVIVES",
        )?;
        need(
            checked(
                w.artifacts(ArtifactKind::Receipt, *own.tx_id(), 4),
                "CHANGED_ANCHOR_RECEIPTS",
            )?
            .is_empty(),
            "STILL_UNRESOLVED",
        )?;
    }
    // Coordinator disappears after checkpointing unrelated work. A second
    // reopen must retain committed history plus every unresolved reservation.
    drop(writers);
    for (i, original_vote) in original.iter().enumerate() {
        let w = checked(
            DurableWriter::open(
                config(&root, i),
                ledger.clone(),
                ProfileArtifacts::embedded(),
            ),
            "COORDINATOR_RESTART",
        )?;
        need(
            checked(w.committed_head(), "HEAD")?.height == 1,
            "CHECKPOINT_DURABLE",
        )?;
        for nf in if i < 2 {
            tv.nullifiers()
        } else {
            uv.nullifiers()
        } {
            need(
                checked(w.artifact("reserve_history", nf), "FINAL_HISTORY")?
                    == Some(if i < 2 {
                        tv.tx_id().to_vec()
                    } else {
                        uv.tx_id().to_vec()
                    }),
                "FINAL_INPUT_LOCK",
            )?;
        }
        need(
            checked(w.pending_votes(), "FINAL_VOTES")?.contains(original_vote),
            "FINAL_VOTE_RETAINED",
        )?;
    }
    let result = json!({"schema":"cec-a4-successor-stall-application-v1","outcome":"PASS",
        "profile":"CEC-IRONWOOD-V3","scope":"genuine native proofs; production durable writer; application schedule",
        "native_engine":"NOT_RUN","wallet_integration":"SEPARATE_EVIDENCE_REQUIRED",
        "offered_conflicting_attempts":2,"validators":4,"quorum":3,"partition_vote_counts":[2,2],
        "inputs_per_attempt":[2,2],"overlapping_inputs":1,"stalled_receipts":0,
        "changed_anchor_replacements":2,"replacement_admissions":0,"durable_restarts":2,
        "expected_safe_class":"STALLED_UNRESOLVED/PENDING_UNKNOWN","assertions":["all_original_input_locks",
        "all_original_signing_intents","no_duplicate_quorum","spoofed_signer_refused","identical_retry_idempotent",
        "changed_valid_anchor_never_unlocks","unrelated_commit_does_not_heal_stall","no_reset_or_history_delete"],
        "case_ids":["split_reservation_delivery_schedule","collector_absence_and_wait",
            "changed_anchor_and_durable_store_restart"],
        "elapsed_ms":started.elapsed().as_millis()});
    write_new(
        &root.join("sanitized-result.json"),
        &checked(serde_json::to_vec_pretty(&result), "RESULT_JSON")?,
    )?;
    println!("{}", result);
    Ok(())
}

#[test]
#[ignore = "requires declared fresh-identity proof budget and owner-only scratch; application schedule only"]
fn genuine_overlapping_stall_survives_collector_anchor_and_restart() {
    if let Err(code) = run() {
        panic!("{code}");
    }
}
