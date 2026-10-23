//! Genuine native proof and durable writer qualification. Fixed envelopes are
//! encoded/decoded at the real handler; no signed block or network timing is
//! claimed. Public summaries contain only counts, byte lengths and timings.
use super::*;
use cec_core::{
    certificate::{Certificate, Vote},
    wire::{Phase, put_bytes},
};
use cec_network::fixed;
use cec_store::{ArtifactKind, VoteOutcome};

fn reserve_votes(f: &private_output_tests::PublishReferenceFixture) -> Vec<Vote> {
    f.nodes
        .iter()
        .map(
            |node| match node.writer.reserve(&f.payment).expect("E05_RESERVE") {
                VoteOutcome::Vote(p) => p.vote,
                _ => panic!("E05_RESERVE_VOTE"),
            },
        )
        .collect()
}
fn rc(f: &private_output_tests::PublishReferenceFixture, votes: &[Vote]) -> Vec<u8> {
    Certificate::collect(
        &f.ledger.context(),
        f.nodes[0].descriptor.roster(),
        Phase::Reserve,
        f.nodes[0].payment_id(&f.payment).expect("E05_TX"),
        votes,
    )
    .expect("E05_RC")
    .encode()
    .expect("E05_RC_ENCODE")
}
fn full(payment: &[u8], rc: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put_bytes(&mut body, payment).unwrap();
    put_bytes(&mut body, rc).unwrap();
    body
}
fn call(node: &Arc<Node>, kind: u8, body: &[u8]) -> cec_api::Result<(u8, Vec<u8>)> {
    let frame = fixed::encode(
        &node.context,
        kind,
        [5; 16],
        body,
        node.descriptor.limits().max_frame_bytes,
    )
    .unwrap();
    let (kind, body) = peer::handle(node.clone(), &frame)?;
    if kind == publish_reference::FAILURE_KIND {
        let framed = fixed::encode(
            &node.context,
            kind,
            [5; 16],
            &body,
            node.descriptor.limits().max_frame_bytes,
        )
        .unwrap();
        return Err(publish_reference::parse_failure(node, &framed)?
            .expect("E05_SCOPED_FAILURE")
            .code());
    }
    Ok((kind, body))
}
fn run(case: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(case);
}

// Keep this old-path test identical in candidate and frozen baseline. The
// baseline's only source additions are this file, its module declaration and
// the fresh fixture helper; all production source hashes remain frozen.
#[test]
#[ignore = "fresh genuine n4/quorum3 proof; release Rayon2; no engine"]
fn full_publish_matched_first_and_exact_retry() {
    run(async {
        let f = private_output_tests::publish_reference_fixture()
            .await
            .expect("E05_FIXTURE");
        let votes = reserve_votes(&f);
        let certificate = rc(&f, &votes[..3]);
        let mut rows = Vec::new();
        for (validator, node) in f.nodes.iter().enumerate() {
            let mut first_vote = None;
            for attempt in 0..8 {
                let before = node.writer.status().unwrap().durable_sequence;
                let start = Instant::now();
                let body = full(&f.payment, &certificate);
                let request = fixed::encode(
                    &node.context,
                    3,
                    [5; 16],
                    &body,
                    node.descriptor.limits().max_frame_bytes,
                )
                .unwrap();
                let (kind, response) =
                    peer::handle(node.clone(), &request).expect("E05_FULL_HANDLER");
                let encoded_response = fixed::encode(
                    &node.context,
                    kind,
                    [5; 16],
                    &response,
                    node.descriptor.limits().max_frame_bytes,
                )
                .unwrap();
                let completion_ns = start.elapsed().as_nanos() as u64;
                assert_eq!(kind, 4);
                if let Some(vote) = &first_vote {
                    assert_eq!(vote, &response);
                } else {
                    first_vote = Some(response.clone());
                }
                let after = node.writer.status().unwrap().durable_sequence;
                assert_eq!(
                    node.writer
                        .artifacts(
                            ArtifactKind::Payment,
                            node.payment_id(&f.payment).unwrap(),
                            1
                        )
                        .unwrap(),
                    vec![f.payment.clone()]
                );
                if attempt > 0 {
                    assert_eq!(before, after);
                }
                rows.push(json!({"validator":validator,"stage":if attempt==0 {"first_after_reserve"} else {"exact_retry"},
                    "request_bytes":request.len(),"response_bytes":encoded_response.len(),"requests":1,
                    "fallbacks":0,"reference_lookups":0,"completion_ns":completion_ns,"durable_sequence_delta":after-before}));
            }
        }
        println!(
            "EFFICIENCY05_FULL_MEASUREMENTS {}",
            json!({"schema":"cec-efficiency05-handler-measurements-v1","path":"full_publish",
            "validators":4,"quorum":3,"payment_bytes":f.payment.len(),"rc_bytes":certificate.len(),"rows":rows,
            "scope":"request body plus fixed encode, genuine handler/durable writer, response fixed encode; setup/proof/build excluded; no transport latency or native blocks"})
        );
    });
}

#[test]
#[ignore = "fresh genuine n4/quorum3 proof; release Rayon2; no engine"]
fn reference_publish_genuine_durable_exact_retry_alternate_rc_and_gates() {
    run(async {
        let mut f = private_output_tests::publish_reference_fixture()
            .await
            .expect("E05_FIXTURE");
        let tx = f.nodes[0].payment_id(&f.payment).unwrap();
        let mut votes = f.nodes[1..]
            .iter()
            .map(|node| match node.writer.reserve(&f.payment).unwrap() {
                VoteOutcome::Vote(p) => p.vote,
                _ => panic!("E05_VOTE"),
            })
            .collect::<Vec<_>>();
        let certificate = rc(&f, &votes);
        let body = publish_reference::request(tx, &f.payment, &certificate).unwrap();
        // A node which missed Reserve has no retained artifact. A reference
        // cannot sign or fetch; the unchanged full Publish remains sufficient.
        let before = f.nodes[0].writer.status().unwrap().durable_sequence;
        assert_eq!(call(&f.nodes[0], 3, &body), Err(Code::NotFound));
        assert_eq!(f.nodes[0].writer.status().unwrap().durable_sequence, before);
        let full_result = call(&f.nodes[0], 3, &full(&f.payment, &certificate)).unwrap();
        assert_eq!(full_result.0, 4);
        let reserve0 = match f.nodes[0].writer.reserve(&f.payment).unwrap() {
            VoteOutcome::Vote(p) => p.vote,
            _ => panic!("E05_VOTE"),
        };
        votes.insert(0, reserve0);
        let alternative = rc(&f, &votes[..3]);
        assert_ne!(certificate, alternative, "different genuine quorum subsets");
        let node = &f.nodes[1];
        let first = call(node, 3, &body).unwrap();
        let sequence = node.writer.status().unwrap().durable_sequence;
        assert_eq!(call(node, 3, &body).unwrap(), first);
        assert_eq!(node.writer.status().unwrap().durable_sequence, sequence);
        assert_eq!(
            call(
                node,
                3,
                &publish_reference::request(tx, &f.payment, &alternative).unwrap()
            )
            .unwrap(),
            first
        );
        let sequence_after_alternative = node.writer.status().unwrap().durable_sequence;
        assert!(
            sequence_after_alternative > sequence,
            "new valid RC must take durable publication path"
        );
        assert_eq!(call(node, 3, &body).unwrap(), first);
        assert_eq!(
            node.writer.status().unwrap().durable_sequence,
            sequence_after_alternative,
            "prior exact RC remains authenticated history"
        );
        assert_eq!(
            node.writer
                .artifacts(ArtifactKind::PublishVote, tx, 8)
                .unwrap(),
            vec![first.1.clone()]
        );
        // Resolve and durable publication survive a real close/open using
        // original signing history; no state reset or replacement key exists.
        let sequence_after_alternate = node.writer.status().unwrap().durable_sequence;
        let original = f.nodes.remove(1);
        let mut owned = Arc::try_unwrap(original).ok().expect("E05_NODE_EXCLUSIVE");
        let database = owned.database.clone();
        let old_writer = std::mem::replace(&mut owned.writer, f.nodes[0].writer.clone());
        drop(old_writer);
        owned.writer = Arc::new(
            DurableWriter::open(
                cec_store::WriterConfig {
                    database,
                    identity: f.root.join("identity-1"),
                },
                f.ledger.clone(),
                cec_crypto::ProfileArtifacts::embedded(),
            )
            .expect("E05_REOPEN"),
        );
        let reopened = Arc::new(owned);
        assert_eq!(call(&reopened, 3, &body).unwrap(), first);
        assert_eq!(
            reopened.writer.status().unwrap().durable_sequence,
            sequence_after_alternate
        );
        let test_node = &f.nodes[1]; // original validator 2, not yet published
        let untouched = test_node.writer.status().unwrap().durable_sequence;
        test_node.ready.store(false, Ordering::Release);
        assert_eq!(call(test_node, 3, &body), Err(Code::NotReady));
        test_node.ready.store(true, Ordering::Release);
        let digest_offset = publish_reference::MAGIC.len() + 2 + 32 + 4;
        let mut wrong_digest = body.clone();
        wrong_digest[digest_offset] ^= 1;
        assert_eq!(call(test_node, 3, &wrong_digest), Err(Code::InvalidProof));
        let mut wrong_length = body.clone();
        wrong_length[publish_reference::MAGIC.len() + 2 + 32] ^= 1;
        assert_eq!(call(test_node, 3, &wrong_length), Err(Code::InvalidProof));
        let mut wrong_tx = body.clone();
        wrong_tx[publish_reference::MAGIC.len() + 2] ^= 1;
        assert_eq!(call(test_node, 3, &wrong_tx), Err(Code::NotFound));
        let mut invalid_rc = body.clone();
        *invalid_rc.last_mut().unwrap() ^= 1;
        assert_eq!(
            call(test_node, 3, &invalid_rc),
            Err(Code::InvalidCertificate)
        );
        let mut wrong_version = body.clone();
        wrong_version[publish_reference::MAGIC.len()] ^= 1;
        assert_eq!(
            call(test_node, 3, &wrong_version),
            Err(Code::FastPathDisabled)
        );
        let mut wrong_context =
            fixed::encode(&test_node.context, 3, [5; 16], &body, 1048576).unwrap();
        wrong_context[7] ^= 1;
        assert!(peer::handle(test_node.clone(), &wrong_context).is_err());
        assert_eq!(
            test_node.writer.status().unwrap().durable_sequence,
            untouched
        );
        // A recovery payment is not admitted through ordinary Publish, with
        // either full or reference framing. No RC or substitute is invented.
        let recovery_tx = test_node.payment_id(&f.recovery).unwrap();
        assert_eq!(
            call(
                test_node,
                3,
                &publish_reference::request(recovery_tx, &f.recovery, &certificate).unwrap()
            ),
            Err(Code::NotFound)
        );
        assert!(call(test_node, 3, &full(&f.recovery, &certificate)).is_err());
        assert_eq!(
            test_node.writer.status().unwrap().durable_sequence,
            untouched
        );
        let publication2 = call(test_node, 3, &body).unwrap();
        // An authenticated recovery seal changes current signing eligibility.
        // Reference resolution must still enter the ordinary writer gate.
        let seal = cec_core::recovery_v2::Seal {
            context: f.ledger.context(),
            payment: f.recovery.clone(),
        };
        let entry = seal.encode_entry().unwrap();
        let prepared = f
            .ledger
            .prepare(&test_node.writer.crypto(), 1, &[entry])
            .unwrap();
        test_node
            .writer
            .stage_checkpoint(prepared.clone(), [0x51; 32])
            .unwrap();
        test_node
            .writer
            .commit_checkpoint(1, prepared.input_hash())
            .unwrap();
        let ref_after_seal = call(test_node, 3, &body);
        let full_after_seal = call(test_node, 3, &full(&f.payment, &certificate));
        assert_eq!(ref_after_seal, full_after_seal);
        assert!(
            ref_after_seal.is_err(),
            "sealed scope must fence ordinary publication"
        );
        // Contradicting an already staged checkpoint creates a genuine durable
        // signing halt, then both paths must reject with the same safety gate.
        // Commit a genuine complete receipt at another validator. A cached
        // reference must continue to observe current checkpoint/nullifier state.
        let pc = Certificate::collect(
            &f.ledger.context(),
            f.nodes[0].descriptor.roster(),
            Phase::Publish,
            tx,
            &[
                Vote::decode(&full_result.1).unwrap(),
                Vote::decode(&first.1).unwrap(),
                Vote::decode(&publication2.1).unwrap(),
            ],
        )
        .unwrap();
        let selected_rc =
            Certificate::decode(&certificate, f.nodes[0].descriptor.roster()).unwrap();
        let receipt =
            cec_core::certificate::Receipt::encode(&f.payment, &selected_rc, &pc).unwrap();
        let mut checkpoint_entry = Vec::new();
        put_bytes(&mut checkpoint_entry, &receipt).unwrap();
        let prepared = f.nodes[0]
            .writer
            .prepare_checkpoint(1, &[checkpoint_entry], [0x71; 32])
            .unwrap();
        f.nodes[0]
            .writer
            .commit_checkpoint(1, prepared.input_hash)
            .unwrap();
        let ref_checkpointed = call(&f.nodes[0], 3, &body);
        let full_checkpointed = call(&f.nodes[0], 3, &full(&f.payment, &certificate));
        assert_eq!(ref_checkpointed, full_checkpointed);
        assert!(ref_checkpointed.is_err());
        let halt_node = &f.nodes[2]; // original validator 3
        let prepared = f
            .ledger
            .prepare(&halt_node.writer.crypto(), 1, &[])
            .unwrap();
        halt_node
            .writer
            .stage_checkpoint(prepared.clone(), [0x61; 32])
            .unwrap();
        assert!(
            halt_node
                .writer
                .stage_checkpoint(prepared, [0x62; 32])
                .is_err()
        );
        assert!(halt_node.writer.status().unwrap().signing_halted);
        let ref_halted = call(halt_node, 3, &body);
        let full_halted = call(halt_node, 3, &full(&f.payment, &certificate));
        assert_eq!(ref_halted, full_halted);
        assert!(ref_halted.is_err());
        println!(
            "EFFICIENCY05_GENUINE_GATES_PASS validators=4 quorum=3 missed_reserve=1 full_without_reserve=1 first_reference_publish=1 exact_retry=1 alternative_valid_rc=1 reopen=1 not_ready=1 digest_mismatch=1 length_mismatch=1 wrong_tx=1 invalid_rc=1 wrong_version=1 wrong_context=1 recovery_kind_rejected=1 seal_fence=1 current_checkpoint=1 signing_halt=1 native_engines=0"
        );
    });
}

#[test]
#[ignore = "fresh genuine n4/quorum3 proof; release Rayon2; no engine"]
fn reference_publish_matched_first_and_exact_retry() {
    run(async {
        let f = private_output_tests::publish_reference_fixture()
            .await
            .expect("E05_FIXTURE");
        let votes = reserve_votes(&f);
        let certificate = rc(&f, &votes[..3]);
        let mut rows = Vec::new();
        for (validator, node) in f.nodes.iter().enumerate() {
            let tx = node.payment_id(&f.payment).unwrap();
            let mut first_vote = None;
            for attempt in 0..8 {
                let before = node.writer.status().unwrap().durable_sequence;
                let lookups = publish_reference::lookup_count();
                let lookup_ns_before = publish_reference::lookup_ns();
                let start = Instant::now();
                let body = publish_reference::request(tx, &f.payment, &certificate).unwrap();
                let request = fixed::encode(
                    &node.context,
                    3,
                    [5; 16],
                    &body,
                    node.descriptor.limits().max_frame_bytes,
                )
                .unwrap();
                let (kind, response) =
                    peer::handle(node.clone(), &request).expect("E05_REFERENCE_HANDLER");
                let encoded_response = fixed::encode(
                    &node.context,
                    kind,
                    [5; 16],
                    &response,
                    node.descriptor.limits().max_frame_bytes,
                )
                .unwrap();
                let completion_ns = start.elapsed().as_nanos() as u64;
                let reference_lookups = publish_reference::lookup_count() - lookups;
                let reference_lookup_ns = publish_reference::lookup_ns() - lookup_ns_before;
                assert_eq!(reference_lookups, 1);
                assert_eq!(kind, 4);
                if let Some(vote) = &first_vote {
                    assert_eq!(vote, &response);
                } else {
                    first_vote = Some(response.clone());
                }
                let after = node.writer.status().unwrap().durable_sequence;
                if attempt > 0 {
                    assert_eq!(before, after);
                }
                rows.push(json!({"validator":validator,"stage":if attempt==0 {"first_after_reserve"} else {"exact_retry"},
                    "request_bytes":request.len(),"response_bytes":encoded_response.len(),"requests":1,"fallbacks":0,
                    "reference_lookups":reference_lookups,"reference_lookup_ns":reference_lookup_ns,"completion_ns":completion_ns,"durable_sequence_delta":after-before}));
            }
        }
        println!(
            "EFFICIENCY05_REFERENCE_MEASUREMENTS {}",
            json!({"schema":"cec-efficiency05-handler-measurements-v1","path":"reference_publish",
            "validators":4,"quorum":3,"payment_bytes":f.payment.len(),"rc_bytes":certificate.len(),"rows":rows,
            "scope":"request body plus fixed encode, genuine handler/durable writer, response fixed encode; setup/proof/build excluded; no transport latency or native blocks"})
        );
    });
}

#[test]
#[ignore = "hash-bound public E02 fixture directory required; encoder sizes only"]
fn reference_publish_exact_encoder_legacy_and_pndr_public() {
    use cec_core::wire::{Context, Reader};
    use sha2::{Digest, Sha256};
    let root = std::path::PathBuf::from(
        std::env::var_os("CEC_EFFICIENCY_02_FIXTURE_ROOT").expect("E05_PUBLIC_ROOT"),
    );
    assert!(root.is_absolute());
    for profile in ["legacy", "pndr-public"] {
        let dir = root.join(profile);
        let manifest_raw = std::fs::read(dir.join("manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest_raw).unwrap();
        assert_eq!(manifest["schema"], "cec-efficiency-02-public-fixture-v1");
        let read = |name: &str| {
            let raw = std::fs::read(dir.join(name)).unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                manifest["files_sha256"][name]
            );
            raw
        };
        let descriptor_raw = read("descriptor.json");
        let descriptor = if profile == "pndr-public" {
            NetworkDescriptor::parse_pndr_evaluation(&descriptor_raw)
        } else {
            NetworkDescriptor::parse(&descriptor_raw)
        }
        .unwrap();
        let entry = read("checkpoint-entry-0.bin");
        let mut reader = Reader::new(&entry, 65536).unwrap();
        let receipt = reader.bytes(65536).unwrap();
        reader.finish().unwrap();
        let mut reader = Reader::new(receipt, 65536).unwrap();
        let payment = reader.bytes(65536).unwrap();
        let reserve = reader.bytes(65536).unwrap();
        let pc = reader.bytes(65536).unwrap();
        reader.finish().unwrap();
        let certificate = Certificate::decode(reserve, descriptor.roster()).unwrap();
        let tx = certificate.tx_id();
        // Context/ID values have fixed width; no transport/native verification
        // claim is made by this exact encoder-only comparison.
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let frame =
            |kind, body: &[u8]| fixed::encode(&context, kind, [4; 16], body, 65536).unwrap();
        let reference = publish_reference::request(tx, payment, reserve).unwrap();
        assert!(
            reference.ends_with(reserve),
            "complete exact selected RC inline"
        );
        let full_request = frame(3, &full(payment, reserve)).len();
        let reference_request = frame(3, &reference).len();
        let mut pc_reader = Reader::new(pc, 65536).unwrap();
        let phase = Phase::try_from(pc_reader.u8().unwrap()).unwrap();
        let vote_tx = pc_reader.fixed::<32>().unwrap();
        let bitmap = pc_reader
            .bytes(descriptor.roster().len().div_ceil(8))
            .unwrap();
        let count = pc_reader.u32().unwrap() as usize;
        assert!(count >= descriptor.roster().quorum());
        let signer = (0..descriptor.roster().len())
            .find(|i| bitmap[i / 8] & (1 << (i % 8)) != 0)
            .unwrap() as u32;
        let signature = pc_reader.fixed::<64>().unwrap();
        let vote = Vote {
            phase,
            tx: vote_tx,
            signer,
            signature,
        }
        .encode();
        assert_eq!(Vote::decode(&vote).unwrap().encode(), vote);
        let vote_response = frame(4, &vote).len();
        let (failure_kind, failure) = publish_reference::failure(Code::NotFound);
        let missing_response = frame(failure_kind, &failure).len();
        println!(
            "EFFICIENCY05_PUBLIC_ENCODER {}",
            json!({"profile":profile,"fixture_manifest_sha256":hex::encode(Sha256::digest(&manifest_raw)),
            "payment_bytes":payment.len(),"rc_bytes":reserve.len(),"full_request_bytes":full_request,"reference_request_bytes":reference_request,
            "vote_response_bytes":vote_response,"missing_response_bytes":missing_response,"success_bytes_saved_per_target":full_request-reference_request,
            "first_or_retry_full_total_bytes":full_request+vote_response,"first_or_retry_reference_hit_total_bytes":reference_request+vote_response,
            "reference_missing_then_next_round_full_bytes":reference_request+missing_response+full_request+vote_response,
            "vote_source":"decoded/reencoded actual fixture PC signature; signature verification outside encoder test","scope":"real encoder and hash-bound public fixtures; no transport, publication, or latency claim"})
        );
    }
}
