//! Current healthy three-owner local composition. Financial state stays in the
//! wallet actor; these adapters retain original grants and exact publications.
use super::*;

const TAG: &[u8] = b"PNDRCURRENTD\x01";
pub(super) const STREAM_LIMIT: u32 = 851_968;
pub(super) const PUBLICATION_LIMIT: u64 = 10;
const CAPACITY: &[u8] = b"PNDRCURRENTCAP\x01";
const CAPACITY_RESULT: &[u8] = b"PNDRCURRENTCAPR\x01";
fn base() -> &'static Path {
    Path::new(l::PRIVATE_S28)
}
pub(super) fn j5(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        ["p/send", "q/send"]
            .iter()
            .any(|name| work == root.join(name))
    })
}
pub(super) fn j6(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| work == root.join("r/send"))
}
pub(in super::super) fn retention_until(
    work: &Path,
    dir: &Path,
    domain: usize,
    batch: usize,
    planned_until: u64,
) -> Result<u64> {
    if !l::is_s28_path(work) {
        return Ok(planned_until);
    }
    let selected = dir.join(format!("retention-until-{domain}-{batch}"));
    if !selected.exists() {
        // Old expected request bytes may already have reached a provider. Their
        // signed term cannot change under the retained request identity.
        let until = if dir.join(format!("expected-{domain}-{batch}")).exists() {
            planned_until
        } else {
            990
        };
        l::write(&selected, &until.to_be_bytes())?;
    }
    let raw = l::read(&selected, 8)?;
    let until = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
    l::need(until > 0 && until <= 1000)?;
    Ok(until)
}
pub(in super::super) fn expected_path(
    work: &Path,
    dir: &Path,
    domain: usize,
    batch: usize,
) -> PathBuf {
    if l::is_s28_path(work) {
        dir.join(format!("expected-actual-{domain}-{batch}"))
    } else {
        dir.join(format!("expected-{domain}-{batch}"))
    }
}

pub(super) fn upload_only(sender: &Path, recipient: &Path) -> bool {
    l::current_local_root(sender).is_some_and(|root| {
        ["p", "q", "r"].iter().any(|name| {
            sender == root.join(name).join("send") && recipient == root.join(name).join("recv")
        })
    })
}
struct Owner {
    original: PathBuf,
    backend: PathBuf,
    receive: PathBuf,
    change: PathBuf,
}
struct Plan {
    root: PathBuf,
    clock: PathBuf,
    worker: PathBuf,
    worker_hash: p::Id,
    owners: [Owner; 3],
}
impl Plan {
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = l::Cursor::new(raw);
        r.tag(TAG)?;
        l::need(r.byte()? == 1)?;
        let root = r.path()?;
        let clock = r.path()?;
        let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
        let worker_hash = r.array()?;
        let mut owners = Vec::new();
        for _ in 0..3 {
            owners.push(Owner {
                original: r.path()?,
                backend: r.path()?,
                receive: r.path()?,
                change: r.path()?,
            });
        }
        r.end()?;
        l::need(
            l::current_local_root(&root).as_ref() == Some(&root)
                && clock == root.join("clock")
                && worker.is_absolute()
                && worker_hash != [0; 32],
        )?;
        for owner in &owners {
            for path in [
                &owner.original,
                &owner.backend,
                &owner.receive,
                &owner.change,
            ] {
                l::need(l::is_s28_path(path) && path.starts_with(&root))?;
            }
        }
        let originals: Vec<_> = owners
            .iter()
            .map(|o| l::read(&o.original, 160))
            .collect::<Result<_>>()?;
        l::need(
            originals
                .iter()
                .all(|o| o.len() == 160 && o[..128] == originals[0][..128])
                && originals[0] != originals[1]
                && originals[0] != originals[2]
                && originals[1] != originals[2],
        )?;
        Ok(Self {
            root,
            clock,
            worker,
            worker_hash,
            owners: owners.try_into().map_err(|_| Error::Invalid)?,
        })
    }
}

struct Providers {
    children: Vec<Child>,
    root: PathBuf,
}
impl Providers {
    fn start(root: &Path, clock: &Path, roots: &[PathBuf; 10]) -> Result<Self> {
        let mut owned = Self {
            children: Vec::new(),
            root: root.to_owned(),
        };
        let executable = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
        for domain in 0..2 {
            let mut request = TAG.to_vec();
            request.push(2);
            path_blob(&mut request, root)?;
            path_blob(&mut request, clock)?;
            request.push(domain);
            for index in [0, 2, 4, 6, 8] {
                path_blob(&mut request, &roots[index + domain as usize])?;
            }
            let plan = root.join(format!("provider-{domain}.plan"));
            s26::stable(&plan, &request)?;
            let capture = |suffix: &str| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(root.join(format!(
                        "provider-{domain}-{}.{suffix}",
                        hex_id(&l::random()?)
                    )))
                    .map_err(|_| Error::StorageUnavailable)
            };
            let child = Command::new(&executable)
                .arg("--local-current")
                .arg(&plan)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(capture("stdout")?)
                .stderr(capture("stderr")?)
                .spawn()
                .map_err(|_| Error::StorageUnavailable)?;
            owned.children.push(child);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            owned.check()?;
            if roots
                .iter()
                .all(|root| UnixStream::connect(root.join("m.sock")).is_ok())
            {
                break;
            }
            l::need(Instant::now() < deadline)?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(owned)
    }
    fn check(&mut self) -> Result<()> {
        for child in &mut self.children {
            l::need(
                child
                    .try_wait()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_none(),
            )?;
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<()> {
        let mut good = true;
        for (index, mut child) in self.children.drain(..).enumerate() {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    _ => {
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                }
            };
            if let Some(status) = status {
                good &= status.success();
                let path = self
                    .root
                    .join(format!("provider-{index}-{}.exit", hex_id(&l::random()?)));
                l::write(&path, &status.into_raw().to_be_bytes())?;
            } else {
                good = false;
            }
        }
        l::need(good)
    }
}
impl Drop for Providers {
    fn drop(&mut self) {
        if self.finish().is_err() {
            eprintln!("CURRENT_LOCAL_PROVIDER_CLOSE_FAILED");
        }
    }
}
fn provider(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(TAG)?;
    l::need(r.byte()? == 2)?;
    let root = r.path()?;
    let clock = r.path()?;
    let domain = r.byte()?;
    l::need(
        l::current_local_root(&root).as_ref() == Some(&root)
            && clock == root.join("clock")
            && domain < 2,
    )?;
    let names = if domain == 0 {
        ["p/sa", "p/ra", "q/sa", "q/ra", "r/sa"]
    } else {
        ["p/sb", "p/rb", "q/sb", "q/rb", "r/sb"]
    };
    let mut nodes = Vec::new();
    for name in names {
        let path = r.path()?;
        l::need(path == root.join(name))?;
        s26::stale_socket(&path.join("m.sock"))?;
        nodes.push(Node::open_with_clock(
            &path,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?);
    }
    r.end()?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let flag = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for node in nodes {
        let flag = flag.clone();
        threads.push(std::thread::spawn(move || node.serve(flag)));
    }
    while !STOP.load(Ordering::SeqCst) && threads.iter().all(|t| !t.is_finished()) {
        std::thread::sleep(Duration::from_millis(20));
    }
    flag.store(true, Ordering::SeqCst);
    let mut good = true;
    for child in threads {
        good &= matches!(child.join(), Ok(Ok(())));
    }
    l::need(good)
}

/// Private diagnostic projection, not a capacity or monetary authorization.
pub(super) fn prefix_capacity(driver: &Driver) -> Result<Vec<u8>> {
    l::need(upload_only(&driver.sender.work, &driver.recipient.work))?;
    let mut out = b"PNDRCURRENTPREFIX\x01".to_vec();
    out.extend(checked(driver.sender.pair.identity())?);
    out.extend(driver.publication_serial.to_be_bytes());
    for domain in 0..2 {
        let sender = driver.sender.catalog(domain)?;
        let recipient = driver.recipient.catalog(domain)?;
        for prefix in [&sender, &recipient] {
            let bytes = prefix.objects().iter().try_fold(0u64, |sum, receipt| {
                sum.checked_add(u64::from(receipt.fields().length))
                    .ok_or(Error::Busy)
            })?;
            out.extend(prefix.count().to_be_bytes());
            out.extend((prefix.objects().len() as u64).to_be_bytes());
            out.extend((prefix.retained_sets().len() as u64).to_be_bytes());
            out.extend(bytes.to_be_bytes());
        }
    }
    Ok(out)
}
fn checked_stages(
    driver: &Driver,
    sender: &c::VerifiedCatalogPrefix,
    recipient: &c::VerifiedCatalogPrefix,
    domain: usize,
) -> Result<()> {
    for (work, prefix) in [
        (&driver.sender.work, sender),
        (&driver.recipient.work, recipient),
    ] {
        let mut count = 0;
        for entry in std::fs::read_dir(work).map_err(|_| Error::StorageUnavailable)? {
            count += 1;
            l::need(count <= 64)?;
            let entry = entry.map_err(|_| Error::StorageUnavailable)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::Invalid)?;
            pndr_mailbox::private_root(&entry.path())?;
            if name == "admitted-delivery" {
                let mut leaves = 0;
                for leaf in
                    std::fs::read_dir(entry.path()).map_err(|_| Error::StorageUnavailable)?
                {
                    leaves += 1;
                    l::need(leaves <= 2048)?;
                    let leaf = leaf.map_err(|_| Error::StorageUnavailable)?;
                    let name = leaf.file_name().into_string().map_err(|_| Error::Invalid)?;
                    if let Some(tail) = name.strip_prefix(&format!("request-{domain}-")) {
                        let request = l::read(&leaf.path(), 32)?;
                        l::need(request.len() == 32)?;
                        let receipt = prefix
                            .objects()
                            .iter()
                            .find(|receipt| {
                                receipt.fields().put_request.as_slice() == request.as_slice()
                            })
                            .ok_or(Error::Busy)?;
                        l::need(
                            l::read(
                                &entry.path().join(format!("receipt-{domain}-{tail}")),
                                p::RECEIPT_LEN,
                            )?
                            .as_slice()
                                == receipt.bytes(),
                        )?;
                        let member = a::Association::from_receipt(receipt);
                        l::need(
                            prefix
                                .retained_sets()
                                .iter()
                                .any(|set| set.fields().members.contains(&member)),
                        )?;
                    } else if name.starts_with(&format!("protected-{domain}-")) {
                        let raw = l::read(&leaf.path(), a::MAX_PROTECTED)?;
                        l::need(
                            prefix
                                .retained_sets()
                                .iter()
                                .any(|set| set.bytes() == raw.as_slice()),
                        )?;
                    } else {
                        l::need(
                            [
                                "request-",
                                "receipt-",
                                "admission-",
                                "ticket-",
                                "set-",
                                "set-time-",
                                "expected-",
                                "protected-",
                                "retention-until-",
                                "ticket-response-",
                            ]
                            .iter()
                            .any(|prefix| name.starts_with(prefix)),
                        )?;
                        l::read(&leaf.path(), a::MAX_PROTECTED)?;
                        for kind in ["ticket", "receipt", "admission"] {
                            if let Some(tail) = name.strip_prefix(&format!("{kind}-{domain}-")) {
                                l::read(
                                    &entry.path().join(format!("request-{domain}-{tail}")),
                                    32,
                                )?;
                                l::read(
                                    &entry.path().join(format!("receipt-{domain}-{tail}")),
                                    p::RECEIPT_LEN,
                                )?;
                            }
                        }
                        for kind in ["set-time", "set", "expected"] {
                            if let Some(tail) = name.strip_prefix(&format!("{kind}-{domain}-")) {
                                let raw = l::read(
                                    &entry.path().join(format!("protected-{domain}-{tail}")),
                                    a::MAX_PROTECTED,
                                )?;
                                l::need(
                                    prefix
                                        .retained_sets()
                                        .iter()
                                        .any(|set| set.bytes() == raw.as_slice()),
                                )?;
                            }
                        }
                    }
                }
            } else if let Some(number) = name.strip_prefix("native-") {
                l::need(work == &driver.sender.work)?;
                let number = number.parse::<u64>().map_err(|_| Error::Busy)?;
                l::need(number > 0 && number <= driver.publication_serial)?;
                let raw = l::read(
                    &entry.path().join("committed"),
                    driver.sender.pair.capacity.max_body(),
                )?;
                let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
                let committed = certificate(&driver.sender.pair, &transaction)?;
                let binding = checked(w::NativeBinding::parse(&l::read(
                    &entry.path().join("native-binding"),
                    201,
                )?))?;
                l::need(
                    committed.statement().native == binding
                        && committed.statement().kind == w::PUBLISH,
                )?;
            } else {
                l::need(
                    work == &driver.sender.work
                        && name.strip_prefix("discovery-").is_some_and(|tail| {
                            tail.len() == 64 && tail.bytes().all(|b| b.is_ascii_hexdigit())
                        }),
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn workflow(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    l::need(j5(&driver.sender.work) && upload_only(&driver.sender.work, &driver.recipient.work))?;
    let mut request = l::Cursor::new(body);
    request.tag(CAPACITY)?;
    let remaining = usize::from(request.byte()?);
    let recipient_key = u32::from_be_bytes(request.array()?);
    let sender_key = u32::from_be_bytes(request.array()?);
    let until = u64::from_be_bytes(request.array()?);
    let reserve = u64::from_be_bytes(request.array()?);
    request.end()?;
    l::need(
        (1..=6).contains(&remaining)
            && driver.publication_serial + remaining as u64 <= PUBLICATION_LIMIT
            && reserve >= 32768,
    )?;
    let run = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    let plan = Plan::parse(&l::read(&run.join("provider-setup-plan"), 16384)?)?;
    let owner = if driver.sender.work == run.join("p/send") {
        0
    } else {
        1
    };
    let receive = l::read(&plan.owners[owner + 1].receive, 65536)?;
    let change = l::read(&plan.owners[owner].change, 65536)?;
    l::need(
        receive.len() == recipient_key as usize
            && change.len() == sender_key as usize
            && driver.sender.pair.original.as_slice()
                == l::read(&plan.owners[owner].original, 160)?.as_slice(),
    )?;
    let now = driver.sender.now()?;
    let mut response = CAPACITY_RESULT.to_vec();
    response.extend(checked(driver.sender.pair.identity())?);
    response.extend(now.to_be_bytes());
    response.extend(until.to_be_bytes());
    response.push(driver.publication_serial as u8);
    response.push(remaining as u8);
    response.extend(STREAM_LIMIT.to_be_bytes());
    response.push(PUBLICATION_LIMIT as u8);
    for domain in 0..2 {
        let sender = driver.sender.catalog(domain)?;
        let recipient = driver.recipient.catalog(domain)?;
        checked_stages(driver, &sender, &recipient, domain)?;
        l::need(
            recipient.objects().len() == 1
                && recipient.objects()[0].fields().digest == p::hash(&receive, &driver.sender.m)
                && recipient.objects()[0].fields().length == recipient_key,
        )?;
        let service = &driver.sender.services[domain];
        let query = l::random()?;
        let observed = driver.sender.call(
            domain,
            v::OBSERVE,
            &service.read,
            query,
            &v::observe_body(0, checked(driver.sender.pair.identity())?),
        )?;
        let observation = v::Observation::parse(&observed, &driver.sender.pair)?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &driver.sender.pair,
            query,
            domain as u8,
        ))?;
        l::need(snapshot.fields().pending == [0; 32])?;
        let root = driver.sender.work.parent().ok_or(Error::Denied)?;
        let policy = l::original_funding_policy(
            &root.join(if domain == 0 { "sa" } else { "sb" }),
            &service.catalog,
        )?;
        let report = preflight::project_mode(
            &service.catalog,
            &service.puts,
            &service.funded,
            &sender,
            &policy,
            now,
            until,
            reserve,
            remaining,
            sender_key,
            true,
            STREAM_LIMIT,
            false,
            false,
            true,
            &driver.sender.m,
        )?;
        for value in report {
            response.extend(value.to_be_bytes());
        }
        let service = &driver.recipient.services[domain];
        let policy_root = if root == run.join("r") {
            run.join("q")
        } else {
            root.to_path_buf()
        };
        let policy = l::original_funding_policy(
            &policy_root.join(if domain == 0 { "ra" } else { "rb" }),
            &service.catalog,
        )?;
        let permissions = [service.stage.clone(), service.sponsor.clone()];
        let report = preflight::project_mode(
            &service.catalog,
            std::slice::from_ref(&service.put),
            &permissions,
            &recipient,
            &policy,
            now,
            until,
            reserve,
            remaining,
            recipient_key,
            false,
            STREAM_LIMIT,
            false,
            false,
            true,
            &driver.recipient.m,
        )?;
        for value in report {
            response.extend(value.to_be_bytes());
        }
    }
    Ok(response)
}
/// Bounded offline read-only proof that retained renewal capabilities do or
/// do not match the exact set identities already selected by this execution.
pub(super) fn renewal_audit(root: &Path) -> Result<()> {
    l::need(l::current_local_root(root).as_deref() == Some(root) && l::is_s28_path(root))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut namespaces = 0u64;
    let mut grants = 0u64;
    let mut sets = 0u64;
    let mut matching = 0u64;
    for role in ["p", "q", "r"] {
        let endpoint = root.join(role);
        let raw = l::read(&endpoint.join("original-recovery-kit"), 16384)?;
        let mut cursor = l::Cursor::new(&raw);
        cursor.tag(b"PNDRS19SK\x01")?;
        let pair = checked(w::Pair::parse_for_capacity(
            cursor.blob(4096)?,
            w::Capacity::S18LabV1,
        ))?;
        let recipient = checked(w::Pair::parse_for_capacity(
            cursor.blob(4096)?,
            w::Capacity::S18LabV1,
        ))?;
        for domain in 0..2 {
            cursor.array::<32>()?;
            let sender = s19::load_sender(&mut cursor, &pair, domain, &Metrics::default())?;
            let receiver =
                s19::load_recipient(&mut cursor, &recipient, domain, &Metrics::default())?;
            for (socket, catalog, work) in [
                (&sender.endpoint, &sender.catalog, endpoint.join("send")),
                (&receiver.endpoint, &receiver.catalog, endpoint.join("recv")),
            ] {
                if !seen.insert(*catalog.namespace()) {
                    continue;
                }
                let mut requests = Vec::new();
                let mut folders = Vec::new();
                if work.is_dir() {
                    for entry in std::fs::read_dir(&work).map_err(|_| Error::StorageUnavailable)? {
                        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
                        let name = entry
                            .file_name()
                            .into_string()
                            .map_err(|_| Error::Invalid)?;
                        if name == "admitted-delivery"
                            || name
                                .strip_prefix("native-")
                                .is_some_and(|n| n.parse::<u64>().is_ok_and(|n| n > 0 && n <= 10))
                        {
                            folders.push(entry.path());
                        }
                    }
                }
                l::need(folders.len() <= 11)?;
                for folder in folders {
                    pndr_mailbox::private_root(&folder)?;
                    let mut count = 0;
                    for entry in std::fs::read_dir(folder).map_err(|_| Error::StorageUnavailable)? {
                        count += 1;
                        l::need(count <= 2048)?;
                        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
                        let name = entry
                            .file_name()
                            .into_string()
                            .map_err(|_| Error::Invalid)?;
                        if name
                            .strip_prefix(&format!("set-{domain}-"))
                            .is_some_and(|n| n.parse::<usize>().is_ok())
                        {
                            let raw = l::read(&entry.path(), 32)?;
                            requests.push(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
                        }
                    }
                }
                let service_root = socket.parent().ok_or(Error::Invalid)?;
                let (n, m) = l::original_renewal_match_counts(service_root, catalog, &requests)?;
                namespaces += 1;
                grants += n;
                sets += requests.len() as u64;
                matching += m;
            }
        }
        cursor.end()?;
    }
    println!(
        "{{\"schema\":\"cec-current-local-renewal-audit-v1\",\"provider_databases_opened\":0,\"issuer_seeds_read\":0,\"authenticated_namespaces\":{namespaces},\"right3_capabilities\":{grants},\"retained_set_requests\":{sets},\"matching_renewal_set_requests\":{matching},\"any_matching_renewal_authority\":{}}}",
        matching > 0
    );
    Ok(())
}

pub(super) fn run(raw: &[u8]) -> Result<()> {
    if raw.get(TAG.len()) == Some(&2) {
        return provider(raw);
    }
    let plan = Plan::parse(raw)?;
    l::need(immutable_executable_hash(&plan.worker)? == plan.worker_hash)?;
    pndr_mailbox::private_root(&plan.root)?;
    s26::stable(&plan.root.join("provider-setup-plan"), raw)?;
    let originals: Vec<Vec<u8>> = plan
        .owners
        .iter()
        .map(|owner| l::read(&owner.original, 160).map(|b| b.to_vec()))
        .collect::<Result<_>>()?;
    let network = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    let mut inputs = Zeroizing::new(raw.to_vec());
    for owner in &plan.owners {
        for path in [
            &owner.original,
            &owner.backend,
            &owner.receive,
            &owner.change,
        ] {
            l::blob(&mut inputs, &l::read(path, 65536)?)?;
        }
    }
    s26::stable(
        &plan.root.join("provider-setup-inputs"),
        &p::hash(&inputs, &Metrics::default()),
    )?;
    let mut seeds = Zeroizing::new([
        *s26::retained_random(&plan.root.join("service-a"))?,
        *s26::retained_random(&plan.root.join("service-b"))?,
    ]);
    if ed25519_dalek::SigningKey::from_bytes(&seeds[0])
        .verifying_key()
        .to_bytes()
        > ed25519_dalek::SigningKey::from_bytes(&seeds[1])
            .verifying_key()
            .to_bytes()
    {
        seeds.swap(0, 1);
    }
    let domains = [
        *s26::retained_random(&plan.root.join("domain-a"))?,
        *s26::retained_random(&plan.root.join("domain-b"))?,
    ];
    l::need(domains[0] != domains[1])?;
    let p_root = plan.root.join("p");
    let q_root = plan.root.join("q");
    let r_root = plan.root.join("r");
    for root in [&p_root, &q_root, &r_root] {
        s26::directory(root)?;
        let mut pin = Vec::new();
        path_blob(&mut pin, &plan.worker)?;
        pin.extend(plan.worker_hash);
        s26::stable(&root.join("archive-worker-pin"), &pin)?;
    }
    let roots = [
        p_root.join("sa"),
        p_root.join("sb"),
        p_root.join("ra"),
        p_root.join("rb"),
        q_root.join("sa"),
        q_root.join("sb"),
        q_root.join("ra"),
        q_root.join("rb"),
        r_root.join("sa"),
        r_root.join("sb"),
    ];
    let sessions = [
        *s26::retained_random(&plan.root.join("session-a"))?,
        *s26::retained_random(&plan.root.join("session-b"))?,
        *s26::retained_random(&plan.root.join("session-c"))?,
    ];
    let domain = |index: usize, session: usize, delivery: bool| {
        s26::domain(
            &roots[index],
            network,
            sessions[session],
            &plan.clock,
            &seeds[index % 2],
            delivery,
        )
    };
    // Each sender's archive pair is fixed for its entire wallet lifetime.
    let mut a = assemble_driver(
        &p_root,
        plan.owners[0].original.clone(),
        plan.clock.clone(),
        plan.owners[0].backend.clone(),
        plan.worker.clone(),
        plan.worker_hash,
        [originals[0].clone(), originals[1].clone()],
        domain(0, 0, false)?,
        domain(2, 1, true)?,
        domain(1, 0, false)?,
        domain(3, 1, true)?,
        domains,
    )?;
    let mut b = assemble_driver(
        &q_root,
        plan.owners[1].original.clone(),
        plan.clock.clone(),
        plan.owners[1].backend.clone(),
        plan.worker.clone(),
        plan.worker_hash,
        [originals[1].clone(), originals[2].clone()],
        domain(4, 1, false)?,
        domain(6, 2, true)?,
        domain(5, 1, false)?,
        domain(7, 2, true)?,
        domains,
    )?;
    let mut c = assemble_driver(
        &r_root,
        plan.owners[2].original.clone(),
        plan.clock.clone(),
        plan.owners[2].backend.clone(),
        plan.worker.clone(),
        plan.worker_hash,
        [originals[2].clone(), originals[2].clone()],
        domain(8, 2, false)?,
        l::reopen_s28_domain(&roots[6], &plan.clock)?,
        domain(9, 2, false)?,
        l::reopen_s28_domain(&roots[7], &plan.clock)?,
        domains,
    )?;
    for driver in [&a, &b, &c] {
        let root = driver.sender.work.parent().ok_or(Error::Invalid)?;
        let kit = s19::encode_original(driver)?;
        s26::stable(&root.join("original-recovery-kit"), &kit)?;
        s26::stable(
            &root.join("original-kit-binding"),
            &p::hash(&kit, &driver.sender.m),
        )?;
        let checked = s19::load_original_bytes(
            &kit,
            root,
            driver.owner_backend.clone(),
            plan.clock.clone(),
            &plan.worker,
            plan.worker_hash,
            true,
        )?;
        l::need(
            checked.sender.pair == driver.sender.pair
                && checked.recipient.pair == driver.recipient.pair,
        )?;
    }
    let mut providers = Providers::start(&plan.root, &plan.clock, &roots)?;
    for driver in [&mut a, &mut b, &mut c] {
        s26::restore_inventory(driver)?;
    }
    // Initial recipient keys only. Outbound change keys are protected by the
    // ordinary candidate upload and retained full snapshot before release.
    s26::protect_keys(
        &mut a,
        Some(&l::read(&plan.owners[1].receive, 65536)?),
        None,
    )?;
    s26::protect_keys(
        &mut b,
        Some(&l::read(&plan.owners[2].receive, 65536)?),
        None,
    )?;
    let listeners = [
        s26::listener(&p_root)?,
        s26::listener(&q_root)?,
        s26::listener(&r_root)?,
    ];
    for root in [&p_root, &q_root, &r_root] {
        s26::stable(
            &root.join("bootstrap-ready"),
            b"CURRENT_LOCAL_REAL_KEY_PROTECTION_READY_NOT_NATIVE_AUTHORITY\n",
        )?;
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let outcome = (|| {
        while !STOP.load(Ordering::SeqCst) {
            providers.check()?;
            for (listener, driver) in listeners.iter().zip([&mut a, &mut b, &mut c]) {
                s18::serve_request(
                    listener.listener.as_ref().ok_or(Error::IntegrityFailure)?,
                    driver,
                    true,
                    false,
                )?;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    let mut close = Ok(());
    for listener in listeners {
        close = close.and(listener.close());
    }
    outcome.and(close).and(providers.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_graph_selects_only_its_exact_roles_and_codecs() {
        assert!(j5(&base().join("p/send")) && j5(&base().join("q/send")));
        assert!(j6(&base().join("r/send")));
        assert!(!j6(&base().join("q/send")) && !j5(&base().join("r/send")));
        assert!(upload_only(&base().join("q/send"), &base().join("q/recv")));
        assert!(!upload_only(&base().join("p/send"), &base().join("q/recv")));
        assert!(!j5(&base().join("q/../p/send")));
        assert!(!l::is_s28_path(&base().join("../run-02")));
        let second = base().parent().unwrap().join("run-02");
        assert!(j5(&second.join("p/send")) && j6(&second.join("r/send")));
        assert!(!upload_only(&base().join("q/send"), &second.join("q/recv")));
        assert!(!l::is_s28_path(
            &base().parent().unwrap().join("run-03/p/send")
        ));
        assert_eq!(STREAM_LIMIT, 851968);
        assert_eq!(PUBLICATION_LIMIT, 10);
    }
}
