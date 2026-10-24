//! Finite S07 harness. Including the exact library source gives this test crate
//! access to crate-private adversarial seams without exporting raw secrets.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod subject;
// Keep crate-qualified current dependencies in this private-seam test crate.
use cec_crypto::{FullViewingKey, SpendingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use subject::authority_vault::*;
use subject::{authority_vault, contacts, nd1};
use zeroize::{Zeroize, Zeroizing};

const CASES: [&str; 32] = [
    "T08.hmac_known_answer",
    "T01.delivery_cannot_spend",
    "T01.viewing_cannot_spend",
    "T01.discovery_cannot_spend",
    "T01.writer_cannot_spend",
    "T01.spending_positive",
    "T02.local_unlock",
    "T02.independent_recovery",
    "T02.wrong_decryption_factor",
    "T02.login_only_refused",
    "T02.foreign_network",
    "T03.tampered_capsule",
    "T03.public_key_reseal",
    "T03.missing_record",
    "T03.substituted_record",
    "T03.duplicate_unknown_domain",
    "T04.foreign_vault",
    "T04.wrong_wrap_purpose",
    "T04.missing_mac_authority",
    "T05.exact_protected_state",
    "T05.known_rollback",
    "T05.same_generation_fork",
    "T05.missing_freshness_anchor",
    "T05.stale_writer",
    "T06.delayed_generation",
    "T06.rewrap_identity",
    "T06.required_key_omission",
    "T06.factor_compromise_scope",
    "T07.canonical_bounds",
    "T07.snapshot_binding",
    "T08.owned_teardown",
    "T08.public_export",
];
fn need(b: bool) -> Result<()> {
    if b { Ok(()) } else { Err(Error::Encoding) }
}
fn refused<T>(r: Result<T>, expected: Error) -> Result<()> {
    match r {
        Err(e) if e == expected => Ok(()),
        _ => Err(Error::Encoding),
    }
}
fn metrics_line(prefix: &str) {
    let m = metrics();
    let s = subject::metrics();
    println!(
        "{prefix} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        m.root_keygen,
        m.domain_keygen,
        m.delivery_keygen,
        m.native_keygen,
        m.credential_random,
        m.seals,
        m.opens,
        m.opened,
        m.hpke_refused,
        m.mac_tags,
        m.mac_checks,
        m.mac_refused,
        m.cleared_secrets,
        s.seals,
        s.opens,
        s.authenticated_opens,
        s.authentication_rejections
    );
}

// A small declared opaque fixture, not a CEC financial encoding or signed money.
fn pending() -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(b"S07-SYNTHETIC-NOT-SIGNED-CEC-MONEY\x01".to_vec());
    blob(&mut b, b"exact synthetic pending candidate bytes");
    blob(&mut b, b"original-command-association");
    b.push(2);
    b.extend_from_slice(&[0x31; 32]);
    b.extend_from_slice(&[0x32; 32]); // input locks
    for n in [11u64, 12, 13, 14] {
        b.extend_from_slice(&n.to_be_bytes());
    } // address/change/fee/candidate counters
    b.extend_from_slice(&[0x41; 32]); // original lineage
    b.extend_from_slice(&1u64.to_be_bytes());
    b.extend_from_slice(&2u64.to_be_bytes()); // required key generations
    b.extend_from_slice(&[0x51; 32]);
    b.extend_from_slice(&[0x52; 32]); // private/public selected-head associations
    b.extend_from_slice(&17u64.to_be_bytes());
    b.extend_from_slice(&[0x53; 32]); // writer/session
    b.extend_from_slice(&[1, 3]); // one pending and one retained terminal classification
    blob(&mut b, b"opaque future journal payload retained exactly");
    b
}
fn enrollment() -> Result<Enrollment> {
    let mut vault = [0; 32];
    getrandom::fill(&mut vault).map_err(|_| Error::Random)?;
    Ok(Enrollment {
        network: [0x61; 32],
        config: [0x62; 32],
        profile: [0x63; 32],
        genesis: [0x64; 32],
        vault,
    })
}
fn original_selection() -> Selection {
    Selection {
        generation: 7,
        identity: [0x50; 32],
        private_head: [0x51; 32],
        public_head: [0x52; 32],
        writer_generation: 17,
        writer_session: [0x53; 32],
        required_delivery: [1, 2],
    }
}
struct Fixture {
    e: Enrollment,
    owner: Option<Owner>,
    local: Option<SoftwareBackend>,
    recovery: SoftwareBackend,
    local_archive: Archive,
    recovery_archive: Archive,
    fvk: Zeroizing<[u8; 96]>,
    held: [Vec<u8>; 2],
    oracle: Selection,
    future_floor: Selection,
    rewrapped: Option<(SoftwareBackend, Archive)>,
    private_dir: std::path::PathBuf,
}
impl Fixture {
    fn new() -> Result<Self> {
        let e = enrollment()?;
        let oracle = original_selection();
        // Independently held oracle, created before any archive, never passed to basic recovery.
        let mut future_floor = original_selection();
        future_floor.generation = 8;
        future_floor.identity = [0x71; 32];
        future_floor.private_head = [0x72; 32];
        let local = SoftwareBackend::enroll(e.clone(), Route::Local)?;
        let recovery = SoftwareBackend::enroll(e.clone(), Route::Recovery)?;
        let seed = Secret::random()?;
        count(|m| m.native_keygen += 1);
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(*seed.0)).ok_or(Error::Key)?;
        let fvk = Zeroizing::new(FullViewingKey::from(&sk).to_bytes());
        let first = subject::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
        let second = subject::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
        count(|m| m.delivery_keygen += 2);
        let held = [
            subject::seal(first.public_key(), &[0x81; 717], &e.delivery_context(1)?)
                .map_err(|_| Error::Crypto)?,
            subject::seal(second.public_key(), &[0x82; 717], &e.delivery_context(2)?)
                .map_err(|_| Error::Crypto)?,
        ];
        let delivery = delivery_payload(&e, &[(1, first), (2, second)])?;
        let read = Secret::random()?;
        let writer = Secret::random()?;
        count(|m| m.credential_random += 2);
        let mut discovery = Zeroizing::new(vec![0x91; 64]);
        getrandom::fill(&mut discovery).map_err(|_| Error::Random)?;
        discovery.extend_from_slice(read.0.as_ref());
        let writer_payload = encode_writer(&writer.0, &oracle, &pending())?;
        let payloads = [
            Zeroizing::new(sk.to_bytes().to_vec()),
            Zeroizing::new(fvk.to_vec()),
            delivery,
            discovery,
            writer_payload,
        ];
        let owner = Owner::enroll(
            e.clone(),
            oracle.clone(),
            payloads,
            &recovery.sealing_grant()?,
        )?;
        let local_archive = owner.archive(&local.sealing_grant()?)?;
        let recovery_archive = owner.archive(&recovery.sealing_grant()?)?;
        let private_dir = std::env::var_os("PNDR_S07_PRIVATE_DIR")
            .ok_or(Error::Storage)?
            .into();
        let mut f = Self {
            e,
            owner: Some(owner),
            local: Some(local),
            recovery,
            local_archive,
            recovery_archive,
            fvk,
            held,
            oracle,
            future_floor,
            rewrapped: None,
            private_dir,
        };
        f.local_archive
            .write_new(&f.private_dir.join("local.vault"))?;
        f.recovery_archive
            .write_new(&f.private_dir.join("recovery.vault"))?;
        let local_read = Archive::read(&f.private_dir.join("local.vault"))?;
        let recovery_read = Archive::read(&f.private_dir.join("recovery.vault"))?;
        need(local_read.encode()? == f.local_archive.encode()?)?;
        need(recovery_read.encode()? == f.recovery_archive.encode()?)?;
        f.local_archive = local_read;
        f.recovery_archive = recovery_read;
        let (rs, lc, la) = f.local_archive.sizes()?;
        let (_, rc, ra) = f.recovery_archive.sizes()?;
        println!(
            "SIZES records={} capsule_local={lc} capsule_recovery={rc} archive_local={la} archive_recovery={ra}",
            rs.iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        drop(sk);
        drop(seed);
        drop(read);
        drop(writer);
        Ok(f)
    }
    fn good(&self) -> Result<GuardedRecovered> {
        recover(&self.recovery, &self.e, &self.recovery_archive, None)
    }
}

// Test-only input serialization. No public adapter raw-seed getter exists.
fn role_input(f: &Fixture, d: Domain) -> Result<Zeroizing<Vec<u8>>> {
    let owner = f.owner.as_ref().ok_or(Error::Permission)?;
    let grant = owner.grant(d);
    let mut b = Zeroizing::new(b"S07ROLE\x01".to_vec());
    f.e.encode(&mut b);
    grant.entry.descriptor.encode(&mut b);
    b.extend_from_slice(grant.entry.seed.0.as_ref());
    blob(&mut b, &grant.frame);
    if d == Domain::Spending {
        // Comparison material derivable by this very grant, not a viewing grant.
        b.extend_from_slice(f.fvk.as_ref());
    } else {
        owner.manifest.entries[0].descriptor.encode(&mut b);
        blob(&mut b, &owner.records[0].1);
    }
    if d == Domain::Discovery {
        owner.manifest.entries[2].descriptor.encode(&mut b);
        blob(&mut b, &owner.records[2].1);
    }
    if d == Domain::Delivery {
        blob(&mut b, &f.held[0]);
    }
    need(b.len() <= 65536)?;
    drop(grant);
    Ok(b)
}
fn restore_input(f: &Fixture) -> Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(b"S07REST\x01".to_vec());
    f.e.encode(&mut b);
    b.extend_from_slice(f.recovery.seed.0.as_ref());
    b.extend_from_slice(f.recovery.mac.0.as_ref());
    blob(&mut b, &f.recovery_archive.encode()?);
    need(b.len() <= 65536)?;
    Ok(b)
}
fn role_worker(input: &[u8]) -> Result<()> {
    let mut r = Reader::new(input);
    need(r.take(8)? == b"S07ROLE\x01")?;
    let e = Enrollment::decode(&mut r)?;
    let descriptor = Descriptor::decode(&mut r)?;
    let seed = Secret(Zeroizing::new(r.array()?));
    let frame = r.blob(FRAME_CAP)?.to_vec();
    let d = descriptor.domain;
    let grant = DomainGrant {
        enrollment: e.clone(),
        entry: Entry { descriptor, seed },
        frame,
    };
    drop(grant.payload()?); // authenticated own-domain control before negative opens
    if d == Domain::Spending {
        let expected = Zeroizing::new(r.array::<96>()?);
        let key = grant.spending_material()?;
        let actual = Zeroizing::new(FullViewingKey::from(&key).to_bytes());
        need(*actual == *expected)?;
        drop(key);
    } else {
        refused(grant.spending_material(), Error::Permission)?;
        let spending = Descriptor::decode(&mut r)?;
        let frame = r.blob(FRAME_CAP)?;
        // Bypass the role methods: attempt actual HPKE under the *target* context.
        refused(
            decrypt(&grant.entry.seed, frame, &spending.info(&e)),
            Error::HpkeAuthentication,
        )?;
    }
    match d {
        Domain::Delivery => {
            let frame = r.blob(FRAME_CAP)?;
            need(grant.open_delivery(1, frame)?.as_slice() == [0x81; 717])?;
            refused(grant.viewing_material(), Error::Permission)?;
        }
        Domain::Viewing => {
            let v = grant.viewing_material()?;
            drop(v);
            refused(grant.writer_record(), Error::Permission)?;
        }
        Domain::Discovery => {
            need(grant.discovery_record()?.len() == 96)?;
            let delivery = Descriptor::decode(&mut r)?;
            let frame = r.blob(FRAME_CAP)?;
            refused(
                decrypt(&grant.entry.seed, frame, &delivery.info(&e)),
                Error::HpkeAuthentication,
            )?;
            refused(grant.open_delivery(1, frame), Error::Permission)?;
            refused(grant.writer_record(), Error::Permission)?;
        }
        Domain::Writer => {
            let payload = grant.writer_record()?;
            let (_, state) = writer_parts(&payload)?;
            need(state == pending().as_slice())?;
            refused(grant.request_selection_reset(), Error::Permission)?;
            refused(grant.request_live_writer(), Error::Guarded)?;
        }
        Domain::Spending => {
            refused(grant.writer_record(), Error::Permission)?;
        }
    }
    refused(grant.request_root_administration(), Error::Permission)?;
    refused(grant.request_retirement(), Error::Permission)?;
    r.end()?;
    drop(grant);
    Ok(())
}
fn restore_worker(input: &[u8]) -> Result<()> {
    let mut r = Reader::new(input);
    need(r.take(8)? == b"S07REST\x01")?;
    let e = Enrollment::decode(&mut r)?;
    let provider = SoftwareBackend {
        seed: Secret(Zeroizing::new(r.array()?)),
        mac: Secret(Zeroizing::new(r.array()?)),
        enrollment: e.clone(),
        route: Route::Recovery,
    };
    let archive = Archive::decode(r.blob(ARCHIVE_CAP)?)?;
    r.end()?;
    let recovered = recover(&provider, &e, &archive, None)?;
    let sk = recovered.grant(Domain::Spending).spending_material()?;
    let fvk = recovered.grant(Domain::Viewing).viewing_material()?;
    let expected = Zeroizing::new(FullViewingKey::from(&sk).to_bytes());
    let actual = Zeroizing::new(fvk.to_bytes());
    need(*expected == *actual)?;
    let state = recovered.grant(Domain::Writer).writer_record()?;
    need(writer_parts(&state)?.1 == pending().as_slice())?;
    need(recovered.grant(Domain::Discovery).discovery_record()?.len() == 96)?;
    let delivery = recovered.grant(Domain::Delivery).payload()?;
    need(delivery[0] == 2)?;
    refused(recovered.request_live_spending(), Error::Guarded)?;
    need(!recovered.latest_history_verified())?;
    let m = metrics();
    need(
        m.root_keygen + m.domain_keygen + m.delivery_keygen + m.native_keygen + m.credential_random
            == 0,
    )?;
    drop(delivery);
    drop(state);
    drop(actual);
    drop(expected);
    drop(fvk);
    drop(sk);
    drop(recovered);
    drop(provider);
    Ok(())
}

fn stop_child(child: &mut Child) {
    // Process group belongs exclusively to this exec probe. No services spawn.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGTERM);
    }
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.wait();
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            stop_child(&mut self.0)
        }
    }
}
fn nonblock(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Storage);
    }
    Ok(())
}
fn probe(input: Zeroizing<Vec<u8>>, restore: bool, label: &str) -> Result<()> {
    need(input.len() <= 65536)?;
    let start = Instant::now();
    let mut cmd = Command::new(std::env::current_exe().map_err(|_| Error::Storage)?);
    cmd.arg(if restore {
        "--restore-probe"
    } else {
        "--role-probe"
    })
    .env_clear()
    .current_dir("/")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .process_group(0);
    unsafe {
        cmd.pre_exec(|| {
            let lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // CLOEXEC preserves Rust's spawn-error channel until exec; all >=3 close on exec.
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawned = cmd.spawn();
    let child = match spawned {
        Ok(c) => c,
        Err(_) => {
            println!("PROBE {label} SPAWN_ERROR");
            return Err(Error::Storage);
        }
    };
    let mut child = OwnedChild(child);
    let pid = child.0.id();
    let result = (|| -> Result<(std::process::ExitStatus, Vec<u8>)> {
        let stdin = child.0.stdin.take().ok_or(Error::Storage)?;
        let mut stdout = child.0.stdout.take().ok_or(Error::Storage)?;
        nonblock(stdin.as_raw_fd())?;
        nonblock(stdout.as_raw_fd())?;
        let mut offset = 0;
        let mut sent = Some(stdin);
        let mut output = Vec::new();
        let mut status = None;
        let mut eof = false;
        loop {
            if start.elapsed() >= Duration::from_secs(30) {
                return Err(Error::Guarded);
            }
            if let Some(w) = sent.as_mut() {
                match w.write(&input[offset..]) {
                    Ok(n) => {
                        offset += n;
                        if offset == input.len() {
                            sent = None;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    _ => return Err(Error::Storage),
                }
            }
            let mut buf = [0; 512];
            match stdout.read(&mut buf) {
                Ok(0) => eof = true,
                Ok(n) => {
                    if output.len() + n > 4096 {
                        return Err(Error::Bounds);
                    }
                    output.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => return Err(Error::Storage),
            }
            if status.is_none() {
                status = child.0.try_wait().map_err(|_| Error::Storage)?;
            }
            if let Some(s) = status {
                if eof {
                    return Ok((s, output));
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    })();
    match result {
        Ok((status, out)) => {
            let text = std::str::from_utf8(&out).unwrap_or("");
            let words: Vec<_> = text.split_whitespace().collect();
            let valid = words.len() == 18
                && words[0] == "PROBE_OK"
                && words[1..].iter().all(|s| s.parse::<u64>().is_ok());
            println!(
                "PROBE {label} pid={pid} exit={} signal={} timeout=false input={} output={} fixed_output={} elapsed_ms={}",
                status.code().unwrap_or(-1),
                status.signal().unwrap_or(0),
                input.len(),
                out.len(),
                valid,
                start.elapsed().as_millis()
            );
            if valid {
                println!("CHILD_COUNTS {label} {}", words[1..].join(" "));
            }
            need(status.success() && valid)?;
        }
        Err(e) => {
            stop_child(&mut child.0);
            let s = child.0.try_wait().ok().flatten();
            println!(
                "PROBE {label} pid={pid} exit={} signal={} timeout={} output_class=PROCESS_ERROR",
                s.and_then(|v| v.code()).unwrap_or(-1),
                s.and_then(|v| v.signal()).unwrap_or(0),
                e == Error::Guarded
            );
            return Err(e);
        }
    }
    drop(input);
    drop(child);
    Ok(())
}

// Mutation helpers are confined to the test crate; they can deliberately bypass
// export validation to reach the authenticated manifest/content rejection layer.
fn raw_archive(owner: &Owner, sealing: &SealingGrant) -> Result<Archive> {
    let info = owner.enrollment.capsule_info(sealing.route);
    let capsule = encrypt(
        &sealing.public,
        &owner.manifest.encode(sealing.route)?,
        &info,
    )?;
    Ok(Archive {
        mac: tag(&sealing.mac, &info, &capsule)?,
        capsule,
        records: owner.records.clone(),
    })
}
fn replace_payload(
    owner: &mut Owner,
    domain: Domain,
    payload: &[u8],
    wrong_inner_generation: bool,
) -> Result<()> {
    let i = domain.index();
    let entry = &mut owner.manifest.entries[i];
    let mut inner = entry.descriptor.clone();
    if wrong_inner_generation {
        inner.generation += 1;
    }
    let frame = encrypt(
        &entry.seed.public()?,
        &record_plain(&inner, payload)?,
        &entry.descriptor.info(&owner.enrollment),
    )?;
    entry.descriptor.length = frame.len() as u32;
    entry.descriptor.hash = digest(&frame);
    owner.records[i].1 = frame;
    Ok(())
}
fn change_selection(owner: &mut Owner, selection: Selection) -> Result<()> {
    let payload = owner.grant(Domain::Writer).writer_record()?;
    let credential =
        Zeroizing::new(<[u8; 32]>::try_from(&payload[9..41]).map_err(|_| Error::Encoding)?);
    let state = Zeroizing::new(writer_parts(&payload)?.1.to_vec());
    let next = encode_writer(&credential, &selection, &state)?;
    replace_payload(owner, Domain::Writer, &next, false)?;
    owner.manifest.selection = selection;
    Ok(())
}
fn canonical_role_offsets(b: &[u8]) -> Result<Vec<usize>> {
    let mut r = Reader::new(b);
    r.take(9)?;
    r.blob(FRAME_CAP)?;
    r.take(32)?;
    let count = r.byte()?;
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(r.pos);
        r.byte()?;
        r.blob(FRAME_CAP)?;
    }
    r.end()?;
    Ok(out)
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
struct Suite {
    fixture: Option<Fixture>,
    projection: Option<Vec<u8>>,
    export_checked: bool,
    probes: u8,
}
impl Suite {
    fn f(&self) -> Result<&Fixture> {
        self.fixture.as_ref().ok_or(Error::Completeness)
    }
}

fn case(label: &str, suite: &mut Suite) -> Result<()> {
    if label == "T08.hmac_known_answer" {
        let expected: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        let make = || {
            let mut m =
                <Hmac<Sha256> as KeyInit>::new_from_slice(&[0x0b; 20]).expect("PUBLIC_KAT_KEY");
            m.update(b"Hi There");
            m
        };
        let actual: [u8; 32] = make().finalize().into_bytes().into();
        count(|m| m.mac_tags += 1);
        need(actual == expected)?;
        make().verify_slice(&expected).map_err(|_| Error::Crypto)?;
        count(|m| m.mac_checks += 1);
        let mut changed = expected;
        changed[0] ^= 1;
        need(make().verify_slice(&changed).is_err())?;
        count(|m| {
            m.mac_checks += 1;
            m.mac_refused += 1;
        });
        return Ok(());
    }
    if label == "T08.owned_teardown" {
        let f = suite.f()?;
        let projection = f.recovery_archive.encode()?;
        let r = f.good()?;
        let local = f.local_archive.encode()?;
        for bytes in [&projection, &local] {
            need(
                !contains(bytes, f.recovery.seed.0.as_ref())
                    && !contains(bytes, f.recovery.mac.0.as_ref()),
            )?;
            for e in &r.owner.manifest.entries {
                need(!contains(bytes, e.seed.0.as_ref()))?;
            }
            need(!contains(bytes, &pending()))?;
            need(!contains(bytes, f.fvk.as_ref()))?;
        }
        drop(r);
        suite.projection = Some(projection);
        suite.export_checked = true;
        let before = metrics().cleared_secrets;
        drop(suite.fixture.take());
        need(metrics().cleared_secrets > before)?;
        let mut bytes = Zeroizing::new(vec![0xa5; 128]);
        bytes.zeroize();
        need(bytes.iter().all(|v| *v == 0))?;
        drop(bytes);
        // Error-path Secret drop is observed while owned storage remains live.
        let before = metrics().cleared_secrets;
        let error = (|| -> Result<()> {
            let _temporary = Secret(Zeroizing::new([0x33; 32]));
            Err(Error::Permission)
        })();
        refused(error, Error::Permission)?;
        need(metrics().cleared_secrets == before + 1)?;
        return Ok(());
    }
    if label == "T08.public_export" {
        need(suite.fixture.is_none() && suite.export_checked)?;
        let b = suite.projection.as_ref().ok_or(Error::Completeness)?;
        let a = Archive::decode(b)?;
        need(a.records.len() == 5 && a.encode()? == *b)?;
        // Archive has no key, grant, callback, owner or provider field; complete
        // public grammar consists only of bounded frames, tag, count and domains.
        need(suite.probes == 6)?;
        return Ok(());
    }
    if suite.fixture.is_none() {
        suite.fixture = Some(Fixture::new()?);
    }
    match label {
        "T01.delivery_cannot_spend"
        | "T01.viewing_cannot_spend"
        | "T01.discovery_cannot_spend"
        | "T01.writer_cannot_spend"
        | "T01.spending_positive" => {
            let d = match label {
                "T01.delivery_cannot_spend" => Domain::Delivery,
                "T01.viewing_cannot_spend" => Domain::Viewing,
                "T01.discovery_cannot_spend" => Domain::Discovery,
                "T01.writer_cannot_spend" => Domain::Writer,
                _ => Domain::Spending,
            };
            let input = role_input(suite.f()?, d)?;
            suite.probes += 1;
            probe(input, false, label)?;
        }
        "T02.local_unlock" => {
            let f = suite.f()?;
            let owner = Owner::unlock(f.local.as_ref().ok_or(Error::Key)?, &f.e, &f.local_archive)?;
            let key = owner.grant(Domain::Spending).spending_material()?;
            let actual = Zeroizing::new(FullViewingKey::from(&key).to_bytes());
            need(*actual == *f.fvk)?;
            // Only explicitly requested spending grant issued here.
            drop(key);
            drop(owner);
        }
        "T02.independent_recovery" => {
            let f = suite.fixture.as_mut().ok_or(Error::Key)?;
            drop(f.owner.take());
            drop(f.local.take()); // all five role workers already exited
            let input = restore_input(f)?;
            suite.probes += 1;
            probe(input, true, label)?;
        }
        _ => {
            let f = suite.f()?;
            match label {
                "T02.wrong_decryption_factor" => {
                    drop(f.good()?);
                    let mut wrong = SoftwareBackend {
                        seed: f.recovery.seed.copy(),
                        mac: f.recovery.mac.copy(),
                        enrollment: f.e.clone(),
                        route: Route::Recovery,
                    };
                    wrong.seed.0[0] ^= 1;
                    let before = metrics();
                    refused(
                        recover(&wrong, &f.e, &f.recovery_archive, None),
                        Error::HpkeAuthentication,
                    )?;
                    need(
                        metrics().opens == before.opens + 1
                            && metrics().mac_refused == before.mac_refused,
                    )?;
                }
                "T02.login_only_refused" => {
                    drop(f.good()?);
                    refused(
                        recover(&LoginOnly, &f.e, &f.recovery_archive, None),
                        Error::UnsupportedRecovery,
                    )?;
                }
                "T02.foreign_network" => {
                    drop(f.good()?);
                    let mut e = f.e.clone();
                    e.network[0] ^= 1;
                    refused(
                        recover(&f.recovery, &e, &f.recovery_archive, None),
                        Error::Context,
                    )?;
                }
                "T03.tampered_capsule" => {
                    drop(f.good()?);
                    let mut a = f.recovery_archive.clone();
                    let n = a.capsule.len();
                    a.capsule[n - 1] ^= 1;
                    let before = metrics().opens;
                    refused(
                        recover(&f.recovery, &f.e, &a, None),
                        Error::CapsuleAuthentication,
                    )?;
                    need(metrics().opens == before)?;
                }
                "T03.public_key_reseal" => {
                    let recovered = f.good()?;
                    let plaintext = recovered.owner.manifest.encode(Route::Recovery)?;
                    let pk = f.recovery.seed.public()?;
                    let info = f.e.capsule_info(Route::Recovery);
                    // Attacker receives public key and chosen plaintext only.
                    let capsule = encrypt(&pk, &plaintext, &info)?;
                    need(
                        decrypt(&f.recovery.seed, &capsule, &info)?.as_slice()
                            == plaintext.as_slice(),
                    )?;
                    let mut a = f.recovery_archive.clone();
                    a.capsule = capsule;
                    a.mac = [0; 32];
                    refused(
                        recover(&f.recovery, &f.e, &a, None),
                        Error::CapsuleAuthentication,
                    )?;
                }
                "T03.missing_record" => {
                    drop(f.good()?);
                    let mut a = f.recovery_archive.clone();
                    a.records.remove(4);
                    let a = Archive::decode(&a.encode()?)?;
                    refused(recover(&f.recovery, &f.e, &a, None), Error::Completeness)?;
                }
                "T03.substituted_record" => {
                    let mut other = f.good()?;
                    let mut next = f.oracle.clone();
                    next.generation += 1;
                    next.identity = [0x73; 32];
                    change_selection(&mut other.owner, next)?;
                    let valid = other.rewrap(&f.recovery.sealing_grant()?)?;
                    drop(recover(&f.recovery, &f.e, &valid, None)?);
                    let mut a = f.recovery_archive.clone();
                    a.records[4] = valid.records[4].clone();
                    refused(recover(&f.recovery, &f.e, &a, None), Error::Completeness)?;
                }
                "T03.duplicate_unknown_domain" => {
                    drop(f.good()?);
                    let b = f.recovery_archive.encode()?;
                    let offsets = canonical_role_offsets(&b)?;
                    need(offsets.len() == 5)?;
                    let mut duplicate = b.clone();
                    duplicate[offsets[1]] = 1;
                    refused(Archive::decode(&duplicate), Error::Domain)?;
                    let mut unknown = b;
                    unknown[offsets[4]] = 6;
                    refused(Archive::decode(&unknown), Error::Domain)?;
                }
                "T04.foreign_vault" => {
                    drop(f.good()?);
                    let mut e = f.e.clone();
                    e.vault[0] ^= 1;
                    refused(
                        recover(&f.recovery, &e, &f.recovery_archive, None),
                        Error::Context,
                    )?;
                }
                "T04.wrong_wrap_purpose" => {
                    drop(f.good()?);
                    refused(
                        recover(&f.recovery, &f.e, &f.local_archive, None),
                        Error::CapsuleAuthentication,
                    )?;
                    // Reverse direction with an adversarial same-key route-confusion
                    // control. This is not replacement local enrollment or restore.
                    let local_context = SoftwareBackend {
                        seed: f.recovery.seed.copy(),
                        mac: f.recovery.mac.copy(),
                        enrollment: f.e.clone(),
                        route: Route::Local,
                    };
                    let control = raw_archive(&f.good()?.owner, &local_context.sealing_grant()?)?;
                    drop(Owner::unlock(&local_context, &f.e, &control)?);
                    refused(
                        Owner::unlock(&local_context, &f.e, &f.recovery_archive),
                        Error::CapsuleAuthentication,
                    )?;
                    // Correct route MAC; actual encrypted local context remains wrong.
                    let info = f.e.capsule_info(Route::Recovery);
                    let mut a = f.local_archive.clone();
                    a.mac = tag(&f.recovery.mac, &info, &a.capsule)?;
                    refused(
                        recover(&f.recovery, &f.e, &a, None),
                        Error::HpkeAuthentication,
                    )?;
                    // Seal under the right root but a record context, then MAC the
                    // capsule context: isolates purpose mismatch in actual HPKE.
                    let recovered = f.good()?;
                    let p = recovered.owner.manifest.encode(Route::Recovery)?;
                    let record_info = recovered.owner.manifest.entries[0].descriptor.info(&f.e);
                    let capsule = encrypt(&f.recovery.seed.public()?, &p, &record_info)?;
                    need(
                        decrypt(&f.recovery.seed, &capsule, &record_info)?.as_slice()
                            == p.as_slice(),
                    )?;
                    let a = Archive {
                        mac: tag(&f.recovery.mac, &info, &capsule)?,
                        capsule,
                        records: f.recovery_archive.records.clone(),
                    };
                    refused(
                        recover(&f.recovery, &f.e, &a, None),
                        Error::HpkeAuthentication,
                    )?;
                }
                "T04.missing_mac_authority" => {
                    let original = f.good()?;
                    let raw = decrypt(
                        &f.recovery.seed,
                        &f.recovery_archive.capsule,
                        &f.e.capsule_info(Route::Recovery),
                    )?;
                    need(
                        raw.as_slice()
                            == original.owner.manifest.encode(Route::Recovery)?.as_slice(),
                    )?;
                    let wrong = SoftwareBackend {
                        seed: f.recovery.seed.copy(),
                        mac: Secret(Zeroizing::new([0; 32])),
                        enrollment: f.e.clone(),
                        route: Route::Recovery,
                    };
                    let before = metrics().opens;
                    refused(
                        recover(&wrong, &f.e, &f.recovery_archive, None),
                        Error::CapsuleAuthentication,
                    )?;
                    need(metrics().opens == before)?;
                    let mut absent = f.recovery_archive.encode()?;
                    let mut reader = Reader::new(&absent);
                    reader.take(9)?;
                    reader.blob(FRAME_CAP)?;
                    let p = reader.pos;
                    absent.drain(p..p + 32);
                    need(Archive::decode(&absent).is_err())?;
                }
                "T05.exact_protected_state" => {
                    let r = f.good()?;
                    let b = r.grant(Domain::Writer).writer_record()?;
                    let (s, state) = writer_parts(&b)?;
                    need(s == f.oracle && state == pending().as_slice())?;
                }
                "T05.known_rollback" => {
                    drop(f.good()?);
                    refused(
                        recover(
                            &f.recovery,
                            &f.e,
                            &f.recovery_archive,
                            Some(&KnownFloor {
                                selection: f.future_floor.clone(),
                            }),
                        ),
                        Error::Rollback,
                    )?;
                }
                "T05.same_generation_fork" => {
                    let mut fork = f.good()?;
                    let mut s = f.oracle.clone();
                    s.private_head[0] ^= 1;
                    s.identity[0] ^= 1;
                    change_selection(&mut fork.owner, s)?;
                    let a = fork.rewrap(&f.recovery.sealing_grant()?)?;
                    drop(recover(&f.recovery, &f.e, &a, None)?);
                    refused(
                        recover(
                            &f.recovery,
                            &f.e,
                            &a,
                            Some(&KnownFloor {
                                selection: f.oracle.clone(),
                            }),
                        ),
                        Error::Fork,
                    )?;
                }
                "T05.missing_freshness_anchor" => {
                    let r = f.good()?;
                    need(!r.latest_history_verified())?;
                    refused(r.request_live_spending(), Error::Guarded)?;
                    refused(
                        r.grant(Domain::Writer).request_live_writer(),
                        Error::Guarded,
                    )?;
                }
                "T05.stale_writer" => {
                    let r = f.good()?;
                    let before = r.grant(Domain::Writer).writer_record()?;
                    refused(
                        r.observe_writer(f.oracle.writer_generation - 1, &[0x77; 32]),
                        Error::StaleWriter,
                    )?;
                    refused(
                        r.observe_writer(f.oracle.writer_generation, &f.oracle.writer_session),
                        Error::Guarded,
                    )?;
                    need(
                        before.as_slice() == r.grant(Domain::Writer).writer_record()?.as_slice()
                            && r.selection() == &f.oracle,
                    )?;
                }
                "T06.delayed_generation" => {
                    let r = f.good()?;
                    let g = r.grant(Domain::Delivery);
                    need(g.open_delivery(1, &f.held[0])?.as_slice() == [0x81; 717])?;
                    need(g.open_delivery(2, &f.held[1])?.as_slice() == [0x82; 717])?;
                    refused(g.open_delivery(2, &f.held[0]), Error::HpkeAuthentication)?;
                }
                "T06.rewrap_identity" => {
                    let r = f.good()?;
                    let factor = SoftwareBackend::enroll(f.e.clone(), Route::Recovery)?;
                    let a = r.rewrap(&factor.sealing_grant()?)?;
                    let newer = recover(&factor, &f.e, &a, None)?;
                    need(a.records == f.recovery_archive.records)?;
                    for d in DOMAINS {
                        need(
                            r.grant(d).payload()?.as_slice()
                                == newer.grant(d).payload()?.as_slice(),
                        )?;
                    }
                    let key = newer.grant(Domain::Spending).spending_material()?;
                    let fv = Zeroizing::new(FullViewingKey::from(&key).to_bytes());
                    need(*fv == *f.fvk)?;
                    drop(f.good()?); // old factor/archive still recover
                    a.write_new(&f.private_dir.join("rewrapped-recovery.vault"))?;
                    need(
                        Archive::read(&f.private_dir.join("rewrapped-recovery.vault"))?.encode()?
                            == a.encode()?,
                    )?;
                    let (_, cap, arc) = a.sizes()?;
                    println!("REWRAP_SIZES capsule={cap} archive={arc}");
                    suite.fixture.as_mut().ok_or(Error::Key)?.rewrapped = Some((factor, a));
                }
                "T06.required_key_omission" => {
                    let mut r = f.good()?;
                    let original = r.grant(Domain::Delivery).payload()?;
                    let mut omit = Zeroizing::new(vec![1]);
                    omit.extend_from_slice(&original[1..1 + 8 + 32 + subject::INFO_LEN]);
                    replace_payload(&mut r.owner, Domain::Delivery, &omit, false)?;
                    refused(r.rewrap(&f.recovery.sealing_grant()?), Error::Completeness)?;
                    let a = raw_archive(&r.owner, &f.recovery.sealing_grant()?)?;
                    refused(recover(&f.recovery, &f.e, &a, None), Error::Completeness)?;
                }
                "T06.factor_compromise_scope" => {
                    let r = f.good()?;
                    let g = r.grant(Domain::Delivery);
                    need(g.open_delivery(1, &f.held[0])?.as_slice() == [0x81; 717])?;
                    for i in [0usize, 1, 3, 4] {
                        refused(
                            decrypt(
                                &g.entry.seed,
                                &f.recovery_archive.records[i].1,
                                &r.owner.manifest.entries[i].descriptor.info(&f.e),
                            ),
                            Error::HpkeAuthentication,
                        )?;
                    }
                    refused(
                        decrypt(
                            &g.entry.seed,
                            &f.recovery_archive.capsule,
                            &f.e.capsule_info(Route::Recovery),
                        ),
                        Error::HpkeAuthentication,
                    )?;
                    refused(
                        decrypt(
                            &g.entry.seed,
                            &f.local_archive.capsule,
                            &f.e.capsule_info(Route::Local),
                        ),
                        Error::HpkeAuthentication,
                    )?;
                    let key = r.grant(Domain::Spending).spending_material()?;
                    let fv = Zeroizing::new(FullViewingKey::from(&key).to_bytes());
                    need(*fv == *f.fvk)?;
                }
                "T07.canonical_bounds" => {
                    // Exactly four parser inputs; no crypto/allocation by declared length.
                    let b = f.recovery_archive.encode()?;
                    let before = metrics();
                    need(Archive::decode(&b)?.encode()? == b)?;
                    refused(Archive::decode(&b[..b.len() - 1]), Error::Bounds)?;
                    let mut trailing = b.clone();
                    trailing.push(0);
                    refused(Archive::decode(&trailing), Error::Encoding)?;
                    let mut oversized = b;
                    oversized[9..13].copy_from_slice(&65537u32.to_be_bytes());
                    refused(Archive::decode(&oversized), Error::Bounds)?;
                    need(metrics() == before)?;
                }
                "T07.snapshot_binding" => {
                    let mut r = f.good()?;
                    let payload = r.grant(Domain::Writer).writer_record()?;
                    replace_payload(&mut r.owner, Domain::Writer, &payload, true)?;
                    let a = raw_archive(&r.owner, &f.recovery.sealing_grant()?)?;
                    let before = metrics().opened;
                    refused(recover(&f.recovery, &f.e, &a, None), Error::Context)?;
                    // Authenticated capsule plus all five record opens reached;
                    // the final record's inner generation disagrees with its descriptor.
                    need(metrics().opened == before + 6)?;
                    drop(f.good()?);
                }
                _ => return Err(Error::Encoding),
            }
        }
    }
    Ok(())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && ["--role-probe", "--restore-probe"].contains(&args[1].as_str()) {
        let result = std::panic::catch_unwind(|| -> Result<()> {
            let mut input = Zeroizing::new(Vec::new());
            std::io::stdin()
                .take(65537)
                .read_to_end(&mut input)
                .map_err(|_| Error::Storage)?;
            need(input.len() <= 65536)?;
            let result = if args[1] == "--restore-probe" {
                restore_worker(&input)
            } else {
                role_worker(&input)
            };
            drop(input);
            result
        });
        if matches!(result, Ok(Ok(()))) {
            metrics_line("PROBE_OK");
            return;
        }
        println!("PROBE_ERROR");
        std::process::exit(10);
    }
    if args.len() != 1 {
        println!("ARGUMENT_ERROR");
        std::process::exit(20)
    }
    let start = Instant::now();
    let mut suite = Suite {
        fixture: None,
        projection: None,
        export_checked: false,
        probes: 0,
    };
    let mut failed = false;
    for label in CASES {
        if failed {
            println!("NOT_RUN {label}");
            continue;
        }
        println!("START {label}");
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(label, &mut suite)));
        match result {
            Ok(Ok(())) => println!("PASS {label}"),
            Ok(Err(e)) => {
                println!("FAIL {label} {e:?}");
                failed = true;
            }
            Err(_) => {
                println!("FAIL {label} UNEXPECTED_PANIC");
                failed = true;
            }
        }
    }
    let probes = suite.probes;
    drop(suite);
    metrics_line("PARENT_COUNTS");
    println!(
        "TEARDOWN complete=true probes={probes} elapsed_ms={}",
        start.elapsed().as_millis()
    );
    if failed {
        std::process::exit(10)
    }
}
