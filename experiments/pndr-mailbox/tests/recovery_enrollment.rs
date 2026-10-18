//! S12 isolated, one-request enrollment helper. No listener or deposit role.
//! The parent supplies only framed pipe input, clears the environment, closes
//! inherited descriptors, disables core dumps, and supervises the deadline.
//! Enrollment encoding here is a helper-local getter encoding, not a Y API.
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::pndr_publication;

use mailbox::{
    Metrics, admission as a, catalog as c, metric, protocol as p,
    store::{Limits, Store},
};
use std::{
    io::{Read, Write},
    path::{Component, Path},
    sync::Arc,
};
use zeroize::Zeroizing;

const PIPE_LIMIT: usize = 131072;
const BODY_LIMIT: usize = PIPE_LIMIT - 4;
const COUNTERS: usize = 12;
type Result<T> = std::result::Result<T, &'static str>;

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or("INPUT")?;
        let bytes = self.bytes.get(self.pos..end).ok_or("INPUT")?;
        self.pos = end;
        Ok(bytes)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<usize> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| "INPUT")?) as usize)
    }
    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "INPUT")?) as usize)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| "INPUT")?,
        ))
    }
    fn id(&mut self) -> Result<p::Id> {
        self.take(32)?.try_into().map_err(|_| "INPUT")
    }
    fn blob(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err("INPUT")
        }
    }
}

fn root(raw: &[u8]) -> Result<Zeroizing<String>> {
    let value = std::str::from_utf8(raw).map_err(|_| "ROOT")?;
    let path = Path::new(value);
    if value.len() > 88
        || !path.is_absolute()
        || path.file_name().is_none()
        || value.ends_with('/')
        || value.contains("//")
        || value.contains("/./")
        || value.ends_with("/.")
        || value.as_bytes().contains(&0)
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err("ROOT");
    }
    Ok(Zeroizing::new(value.to_owned()))
}
fn endpoint(root: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("{root}/m.sock"))
}
fn random() -> Result<p::Id> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| "RANDOM")?;
    Ok(id)
}

struct Record {
    endpoint: Zeroizing<String>,
    enrollment: c::Enrollment,
}
fn encode_record(r: &Record, out: &mut Zeroizing<Vec<u8>>) -> Result<()> {
    let e = &r.enrollment;
    let n = u16::try_from(r.endpoint.len()).map_err(|_| "ENCODE")?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(r.endpoint.as_bytes());
    for id in [
        e.pin().network(),
        e.pin().public_key(),
        e.namespace(),
        e.catalog(),
        e.config_digest(),
    ] {
        out.extend_from_slice(id);
    }
    out.extend_from_slice(&e.max_events().to_be_bytes());
    out.extend_from_slice(e.account());
    out.extend_from_slice(e.policy());
    out.extend_from_slice(&e.generation().to_be_bytes());
    out.extend_from_slice(e.discover().bytes());
    out.extend_from_slice(e.read().bytes());
    Ok(())
}
fn encode_pair(records: &[Record; 2]) -> Result<Zeroizing<Vec<u8>>> {
    if records[0].enrollment.pin().public_key() >= records[1].enrollment.pin().public_key() {
        return Err("ORDER");
    }
    let mut out = Zeroizing::new(vec![2]);
    for r in records {
        encode_record(r, &mut out)?;
    }
    Ok(out)
}
fn parse_pair(raw: &[u8], network: &p::Id, m: &Metrics) -> Result<[Record; 2]> {
    let mut cursor = Cursor::new(raw);
    if cursor.u8()? != 2 {
        return Err("PAIR");
    }
    let mut records = Vec::with_capacity(2);
    for _ in 0..2 {
        let n = cursor.u16()?;
        if n == 0 || n > 100 {
            return Err("ENDPOINT");
        }
        let socket = std::str::from_utf8(cursor.take(n)?).map_err(|_| "ENDPOINT")?;
        let endpoint = Zeroizing::new(socket.to_owned());
        let got_network = cursor.id()?;
        if got_network != *network {
            return Err("NETWORK");
        }
        let public_key = cursor.id()?;
        let pin = p::Pin::new(got_network, public_key, m).map_err(|_| "PIN")?;
        let namespace = cursor.id()?;
        let catalog = cursor.id()?;
        let config = cursor.id()?;
        let max_events = cursor.u64()?;
        let account = cursor.id()?;
        let policy = cursor.id()?;
        let generation = cursor.u64()?;
        let discover =
            c::Discover::parse(cursor.take(c::CAP_LEN11)?, &pin, m).map_err(|_| "DISCOVER")?;
        let read = p::Capability::parse(cursor.take(p::CAP_LEN)?, &pin, m).map_err(|_| "READ")?;
        let enrollment = c::Enrollment::new(
            pin, namespace, catalog, config, max_events, account, policy, generation, discover,
            read, m,
        )
        .map_err(|_| "ENROLLMENT")?;
        records.push(Record {
            endpoint,
            enrollment,
        });
    }
    cursor.end()?;
    let pair: [Record; 2] = records.try_into().map_err(|_| "PAIR")?;
    if *encode_pair(&pair)? != raw {
        return Err("CANONICAL");
    }
    Ok(pair)
}

fn provision(root: &str, network: p::Id, metrics: Arc<Metrics>) -> Result<(Record, u64)> {
    let namespace = random()?;
    let catalog = random()?;
    let stage = random()?;
    let grants = vec![
        p::Grant {
            capacity: p::Capacity::Legacy,
            namespace,
            id: stage,
            right: 1,
            max_object: 65536,
            max_bytes: 1048576,
            max_objects: 64,
            generation: 1,
        },
        p::Grant {
            capacity: p::Capacity::Legacy,
            namespace,
            id: random()?,
            right: 2,
            max_object: 65536,
            max_bytes: 1048576,
            max_objects: 64,
            generation: 1,
        },
    ];
    let policy = a::Policy::laboratory(random()?, random()?);
    let mut permissions = Vec::with_capacity(3);
    for right in 1..=3 {
        permissions.push(a::PermissionFields {
            namespace,
            grant: if right == 1 { stage } else { random()? },
            account: policy.account,
            policy: policy.id,
            stage,
            set_request: if right == 3 { random()? } else { [0; 32] },
            generation: policy.generation,
            right,
        });
    }
    let discover =
        c::DiscoverFields::new(namespace, catalog, random()?, 1, 2).map_err(|_| "PROVISION")?;
    let reserved = c::reserved_metadata(&policy).map_err(|_| "PROVISION")?;
    // The normal API creates one private root/key and opens its DB twice.
    // Its STAGE/SPONSOR/RENEWAL credentials are dropped here, never exported.
    let (funded, enrollment) = Store::provision_catalog(
        Path::new(root),
        network,
        namespace,
        Limits {
            objects: 32,
            bytes: 32768,
        },
        grants,
        policy,
        permissions,
        discover,
        reserved,
        metrics,
    )
    .map_err(|_| "PROVISION")?;
    let allocated_units = funded.policy.prepaid;
    Ok((
        Record {
            endpoint: endpoint(root),
            enrollment,
        },
        allocated_units,
    ))
}

/// Store::open has already run the normal config parser and audited the exact
/// persisted N01 against this owner-private config. This bounded structural
/// extraction reuses public credential parsers, with no duplicate crypto.
fn registered_enrollment(root: &str, store: &Store, m: &Metrics) -> Result<c::Enrollment> {
    let raw =
        mailbox::private_read(Path::new(root), "config", c::MAX_CONFIG).map_err(|_| "REGISTRY")?;
    let mut outer = Cursor::new(&raw);
    if outer.take(9)? != b"PNDRS11N\x01" {
        return Err("REGISTRY");
    }
    let base = outer.blob()?;
    let funded = outer.blob()?;
    let catalog_section = outer.blob()?;
    outer.end()?;
    let pin = store.pin();
    let mut base_cursor = Cursor::new(base);
    if base_cursor.take(9)? != b"PNDRS09N\x01" || base_cursor.id()? != *pin.network() {
        return Err("REGISTRY");
    }
    let namespace = base_cursor.id()?;
    if base_cursor.id()? != *pin.public_key() {
        return Err("REGISTRY");
    }
    base_cursor.take(12)?; // limits; verified by Store::open's normal parser
    let count = base_cursor.u8()?;
    if !(2..=8).contains(&count) {
        return Err("REGISTRY");
    }
    let mut read = None;
    for _ in 0..count {
        let cap =
            p::Capability::parse(base_cursor.take(p::CAP_LEN)?, &pin, m).map_err(|_| "REGISTRY")?;
        if cap.grant().right == 2 {
            if read.is_some() {
                return Err("REGISTRY");
            }
            read = Some(cap);
        }
    }
    base_cursor.end()?;
    let mut funded_cursor = Cursor::new(funded);
    if funded_cursor.take(9)? != b"PNDRS10F\x01" {
        return Err("REGISTRY");
    }
    let account = funded_cursor.id()?;
    let policy = funded_cursor.id()?;
    let generation = funded_cursor.u64()?;
    let prepaid = funded_cursor.u64()?;
    if prepaid != 2000 {
        return Err("REGISTRY");
    }
    funded_cursor.take(14 * 8)?; // remaining normal-validated policy numbers
    let permissions = funded_cursor.u8()?;
    if !(3..=8).contains(&permissions) {
        return Err("REGISTRY");
    }
    for _ in 0..permissions {
        let _permission = a::Permission::verify(funded_cursor.take(a::PERMISSION_LEN)?, &pin, m)
            .map_err(|_| "REGISTRY")?;
    }
    funded_cursor.end()?;
    let mut cat_cursor = Cursor::new(catalog_section);
    if cat_cursor.take(9)? != b"PNDRS11F\x01" {
        return Err("REGISTRY");
    }
    let catalog = cat_cursor.id()?;
    let max_events = cat_cursor.u64()?;
    cat_cursor.u64()?; // metadata reservation; normal parser validated it
    let discover =
        c::Discover::parse(cat_cursor.take(c::CAP_LEN11)?, &pin, m).map_err(|_| "REGISTRY")?;
    cat_cursor.end()?;
    c::Enrollment::new(
        pin,
        namespace,
        catalog,
        p::hash(&raw, m),
        max_events,
        account,
        policy,
        generation,
        discover,
        read.ok_or("REGISTRY")?,
        m,
    )
    .map_err(|_| "REGISTRY")
}

fn same_enrollment(got: &c::Enrollment, registered: &c::Enrollment) -> bool {
    got.pin().network() == registered.pin().network()
        && got.pin().public_key() == registered.pin().public_key()
        && got.pin().service() == registered.pin().service()
        && got.namespace() == registered.namespace()
        && got.catalog() == registered.catalog()
        && got.config_digest() == registered.config_digest()
        && got.max_events() == registered.max_events()
        && got.account() == registered.account()
        && got.policy() == registered.policy()
        && got.generation() == registered.generation()
        && got.discover().bytes() == registered.discover().bytes()
        && got.read().bytes() == registered.read().bytes()
}

fn role_check() -> Result<()> {
    if std::env::args_os().count() != 1 || std::env::vars_os().next().is_some() {
        return Err("ROLE");
    }
    // read_dir itself temporarily owns fd3; the parent must close all other
    // inherited descriptors before exec, as in the S11 corrected supervisor.
    for entry in std::fs::read_dir("/proc/self/fd").map_err(|_| "ROLE")? {
        let entry = entry.map_err(|_| "ROLE")?;
        let fd = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or("ROLE")?;
        if fd > 3 {
            return Err("ROLE");
        }
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0 || limit.rlim_cur != 0 {
        return Err("ROLE");
    }
    Ok(())
}
fn push_blob(out: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) -> Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| "OUTPUT")?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
fn run() -> Result<()> {
    role_check()?;
    let mut input = std::io::stdin().lock();
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix).map_err(|_| "INPUT")?;
    let n = u32::from_be_bytes(prefix) as usize;
    if n == 0 || n > BODY_LIMIT {
        return Err("INPUT");
    }
    let mut raw = Zeroizing::new(vec![0; n]);
    input.read_exact(&mut raw).map_err(|_| "INPUT")?;
    let mut extra = [0];
    if input.read(&mut extra).map_err(|_| "INPUT")? != 0 {
        return Err("INPUT");
    }
    let mut cursor = Cursor::new(&raw);
    let mode = cursor.u8()?;
    if !(1..=3).contains(&mode) {
        return Err("MODE");
    }
    let network = cursor.id()?;
    let roots = [root(cursor.blob()?)?, root(cursor.blob()?)?];
    if roots[0].as_str() == roots[1].as_str() {
        return Err("ROOT");
    }
    let metrics = Arc::new(Metrics::default());
    let mut counts = [0u64; COUNTERS];
    let mut output = Zeroizing::new(vec![mode]);
    let initial_units;
    if mode == 1 {
        cursor.end()?;
        // Fail before either fixture if the proposed parents/roots are invalid.
        for root in &roots {
            let path = Path::new(&**root);
            mailbox::private_root(path.parent().ok_or("ROOT")?).map_err(|_| "ROOT")?;
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err("ROOT"),
            }
        }
        let (record_a, allocated_a) = provision(&roots[0], network, metrics.clone())?;
        let (record_b, allocated_b) = provision(&roots[1], network, metrics.clone())?;
        let mut pair = [record_a, record_b];
        pair.sort_by(|a, b| {
            a.enrollment
                .pin()
                .public_key()
                .cmp(b.enrollment.pin().public_key())
        });
        push_blob(&mut output, &encode_pair(&pair)?)?;
        counts[0] = 2;
        counts[1] = 4; // two normal DB opens per provision_catalog call
        initial_units = allocated_a.checked_add(allocated_b).ok_or("COUNTERS")?;
    } else {
        let pair_raw = cursor.blob()?;
        cursor.end()?;
        let pair = parse_pair(pair_raw, &network, &metrics)?;
        let mut used = [false; 2];
        for root in &roots {
            let store = Store::open(Path::new(&**root), metrics.clone()).map_err(|_| "REOPEN")?;
            counts[1] += 1;
            let registered = registered_enrollment(root, &store, &metrics)?;
            let index = pair
                .iter()
                .position(|record| {
                    record.enrollment.pin().public_key() == registered.pin().public_key()
                })
                .ok_or("REGISTRY")?;
            if used[index] {
                return Err("REGISTRY");
            }
            used[index] = true;
            let record = &pair[index];
            if record.endpoint.as_str() != endpoint(root).as_str()
                || !same_enrollment(&record.enrollment, &registered)
            {
                return Err("REGISTRY");
            }
            counts[2] += 1;
            store
                .authorize_catalog_access(record.enrollment.discover().bytes(), c::Access::Discover)
                .map_err(|_| "DISCOVER_AUTH")?;
            counts[3] += 1;
            store
                .authorize_catalog_access(record.enrollment.read().bytes(), c::Access::Read)
                .map_err(|_| "READ_AUTH")?;
            counts[4] += 1;
            if mode == 2 && counts[5] == 0 {
                let mut corrupt = Zeroizing::new(record.enrollment.read().bytes().to_vec());
                let last = corrupt.last_mut().ok_or("CORRUPT")?;
                *last ^= 1;
                if !matches!(
                    p::Capability::parse(&corrupt, record.enrollment.pin(), &metrics),
                    Err(mailbox::Error::Denied)
                ) {
                    return Err("CORRUPT");
                }
                counts[5] += 1;
            }
            // Exact DB/key retained; no initialization, listener, query, or deposit.
            drop(store);
        }
        if used != [true; 2] {
            return Err("REGISTRY");
        }
        initial_units = 0;
    }
    let snapshot = metrics.snapshot_s11();
    counts[10] = snapshot[metric::BODY_ALLOCS];
    counts[11] = snapshot[metric::BODY_PEAK];
    let keys = snapshot[metric::KEY_GENERATION];
    if keys != if mode == 1 { 2 } else { 0 }
        || snapshot[metric::CAP_SIGN] != if mode == 1 { 12 } else { 0 }
        || snapshot[metric::RECEIPT_SIGN] != 0
        || snapshot[metric::CAT_HEAD_SIGN] != 0
        || snapshot[metric::CAT_PAGE_SIGN] != 0
        || snapshot[metric::RESERVATION] != 0
        || snapshot[metric::MATERIALIZED] != 0
        || snapshot[metric::CAT_MATERIALIZED] != 0
        || snapshot[metric::CAT_OPEN] != 0
        || snapshot[metric::CAT_PAGE] != 0
        || snapshot[metric::GET] != 0
        || snapshot[metric::BODY_ALLOCS] != 0
        || snapshot[metric::BODY_PEAK] != 0
    {
        return Err("COUNTERS");
    }
    for n in counts
        .into_iter()
        .chain(snapshot)
        .chain([initial_units, keys])
    {
        output.extend_from_slice(&n.to_be_bytes());
    }
    if output.len() > BODY_LIMIT {
        return Err("OUTPUT");
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&(output.len() as u32).to_be_bytes())
        .map_err(|_| "OUTPUT")?;
    stdout.write_all(&output).map_err(|_| "OUTPUT")?;
    stdout.flush().map_err(|_| "OUTPUT")?;
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(run);
    let error = match result {
        Ok(Ok(())) => return,
        Ok(Err(e)) => e,
        Err(_) => "PANIC",
    };
    // Only fixed stage classes, always far below the 4096-byte stderr limit.
    let _ = writeln!(std::io::stderr().lock(), "RECOVERY_ENROLLMENT_{error}");
    std::process::exit(20);
}
