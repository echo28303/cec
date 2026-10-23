//! Bounded component measurements, using only public artificial signing fixtures.
//! Run the immutable optimized test executable explicitly with --ignored --nocapture.
//! Setup/signing/roster preparation and JSON formatting are outside measured regions.
use cec_core::{
    certificate::{Certificate, Roster, VerifiedCertificate, Vote},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
    time::Instant,
};

#[derive(Clone, Copy, Default)]
struct Counts {
    allocations: u64,
    reallocations: u64,
    requested_bytes: u64,
}
thread_local! {
    // Only this test thread is counted; libtest's other threads cannot pollute it.
    static COUNT: Cell<Option<Counts>> = const { Cell::new(None) };
}
struct CountingSystem;
fn record(size: usize, reallocation: bool) {
    let _ = COUNT.try_with(|slot| {
        if let Some(mut counts) = slot.get() {
            counts.allocations += u64::from(!reallocation);
            counts.reallocations += u64::from(reallocation);
            counts.requested_bytes += size as u64;
            slot.set(Some(counts));
        }
    });
}
// SAFETY: Every operation forwards the original pointer/layout to System;
// recording uses allocation-free, thread-local Cells only.
unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            record(layout.size(), false);
        }
        pointer
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            record(layout.size(), false);
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let resized = unsafe { System.realloc(pointer, layout, size) };
        if !resized.is_null() {
            record(size, true);
        }
        resized
    }
}
#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

fn counted(operations: usize, operation: impl FnOnce()) -> Value {
    COUNT.with(|slot| {
        assert!(slot.get().is_none());
        slot.set(Some(Counts::default()));
    });
    operation();
    let count = COUNT.with(|slot| slot.replace(None).unwrap());
    json!({
        "operations": operations,
        "allocations": count.allocations,
        "reallocations": count.reallocations,
        "requested_bytes": count.requested_bytes,
        "allocations_per_operation": count.allocations as f64 / operations as f64,
        "reallocations_per_operation": count.reallocations as f64 / operations as f64,
        "requested_bytes_per_operation": count.requested_bytes as f64 / operations as f64,
    })
}

fn elapsed(operation: impl FnOnce()) -> u128 {
    assert!(COUNT.with(|slot| slot.get().is_none()));
    let start = Instant::now();
    operation();
    start.elapsed().as_nanos()
}

struct Fixture {
    context: Context,
    keys: Vec<[u8; 32]>,
    certificate: Certificate,
    quorum: usize,
}
impl Fixture {
    fn new(size: usize) -> Self {
        // Disposable, public, deterministic Ed25519 test seeds only.
        let signers = (1..=size)
            .map(|i| SigningKey::from_bytes(&[i as u8; 32]))
            .collect::<Vec<_>>();
        let keys = signers
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>();
        let roster = Roster::from_keys(&keys).unwrap();
        let context = Context {
            network: [41; 32],
            config: [42; 32],
            profile: [43; 32],
        };
        let tx = [44; 32];
        let quorum = roster.quorum();
        let votes = signers[..quorum]
            .iter()
            .enumerate()
            .map(|(i, key)| Vote {
                phase: Phase::Reserve,
                tx,
                signer: i as u32,
                signature: key.sign(&context.statement(Phase::Reserve, tx)).to_bytes(),
            })
            .collect::<Vec<_>>();
        let certificate =
            Certificate::collect(&context, &roster, Phase::Reserve, tx, &votes).unwrap();
        Self {
            context,
            keys,
            certificate,
            quorum,
        }
    }
    fn roster(&self) -> Roster {
        Roster::from_keys(&self.keys).unwrap()
    }
    fn verify(&self, roster: &Roster) -> VerifiedCertificate {
        self.certificate
            .verify(black_box(&self.context), black_box(roster))
            .unwrap()
    }
    fn check_metrics(&self, roster: &Roster, calls: usize, hits: usize) {
        let metrics = roster.verification_metrics();
        assert_eq!(metrics["strict_signature_calls"], calls);
        assert_eq!(metrics["misses"], 1);
        assert_eq!(metrics["positive_hits"], hits);
        assert_eq!(metrics["items"], 1);
        assert_eq!(metrics["evictions"], 0);
        assert_eq!(metrics["item_limit"], 256);
        assert_eq!(metrics["byte_limit"], 2 * 1024 * 1024);
        let charge = self.certificate.encode().unwrap().len() * 2 + self.keys.len() * 32 + 256;
        assert_eq!(metrics["bytes"], charge);
    }
}

#[test]
#[ignore = "explicit optimized certificate sharing component measurement slot"]
fn certificate_sharing_measurements() {
    const ALLOCATION_OPS: usize = 64;
    const SAMPLES: usize = 5;
    const COLD_OPS: usize = 16;
    const WARM_OPS: usize = 4096;
    const CLONE_OPS: usize = 100_000;
    let mut rows = Vec::new();
    for size in [4, 100] {
        let fixture = Fixture::new(size);
        let cold = (0..ALLOCATION_OPS)
            .map(|_| fixture.roster())
            .collect::<Vec<_>>();
        let cold_alloc = counted(ALLOCATION_OPS, || {
            for roster in &cold {
                black_box(fixture.verify(roster));
            }
        });
        for roster in &cold {
            fixture.check_metrics(roster, fixture.quorum, 0);
        }
        let mut cold_samples = Vec::new();
        for _ in 0..SAMPLES {
            let cold = (0..COLD_OPS).map(|_| fixture.roster()).collect::<Vec<_>>();
            cold_samples.push(elapsed(|| {
                for roster in &cold {
                    black_box(fixture.verify(roster));
                }
            }));
            for roster in &cold {
                fixture.check_metrics(roster, fixture.quorum, 0);
            }
        }

        let warm = fixture.roster();
        let token = fixture.verify(&warm);
        let warm_alloc = counted(ALLOCATION_OPS, || {
            for _ in 0..ALLOCATION_OPS {
                black_box(fixture.verify(&warm));
            }
        });
        let mut warm_samples = Vec::new();
        for _ in 0..SAMPLES {
            warm_samples.push(elapsed(|| {
                for _ in 0..WARM_OPS {
                    black_box(fixture.verify(&warm));
                }
            }));
        }
        fixture.check_metrics(&warm, fixture.quorum, ALLOCATION_OPS + SAMPLES * WARM_OPS);
        let before_clone = warm.verification_metrics();
        let clone_alloc = counted(ALLOCATION_OPS, || {
            for _ in 0..ALLOCATION_OPS {
                black_box(black_box(&token).clone());
            }
        });
        let mut clone_samples = Vec::new();
        for _ in 0..SAMPLES {
            clone_samples.push(elapsed(|| {
                for _ in 0..CLONE_OPS {
                    black_box(black_box(&token).clone());
                }
            }));
        }
        assert_eq!(warm.verification_metrics(), before_clone);
        let clone = token.clone();
        drop(token);
        assert_eq!(clone.context(), fixture.context);
        assert_eq!(clone.phase(), Phase::Reserve);
        assert_eq!(clone.tx_id(), [44; 32]);
        assert_eq!(clone.certificate(), &fixture.certificate);
        let raw = fixture.certificate.encode().unwrap();
        let fixture_hash = Sha256::digest(&raw);
        for (name, allocations, samples, operations) in [
            ("cold_verify", cold_alloc, cold_samples, COLD_OPS),
            ("warm_verify", warm_alloc, warm_samples, WARM_OPS),
            ("token_clone", clone_alloc, clone_samples, CLONE_OPS),
        ] {
            rows.push(json!({
                "operation": name, "roster_size": size, "signers": fixture.quorum,
                "certificate_bytes": raw.len(), "fixture_certificate_sha256": hex::encode(fixture_hash),
                "allocation_pass": allocations,
                "timing_pass": {"samples": samples.len(), "operations_per_sample": operations,
                    "sample_nanoseconds": samples,
                    "sample_nanoseconds_per_operation": samples.iter().map(|n| *n as f64 / operations as f64).collect::<Vec<_>>()},
                "warm_cache_metrics_after_verification": before_clone,
            }));
        }
    }
    println!(
        "EFFICIENCY06_MEASUREMENTS={}",
        json!({
            "schema": "cec-efficiency06-certificate-sharing-measurements-v1",
            "scope": "component only; genuine strict Ed25519 signatures; no native payment or network",
            "allocator": "System; successful alloc/alloc_zeroed and realloc new sizes; current thread only",
            "timing": "monotonic wall nanoseconds; allocation counters disabled; same forwarding/TLS allocator wrapper remains in both arms; clone/drop included",
            "excluded": "fixture signing, collection, roster construction, metrics assertion and JSON formatting",
            "rows": rows,
        })
    );
}
