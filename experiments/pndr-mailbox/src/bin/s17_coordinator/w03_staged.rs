//! Finite W03 S07 provisioning. Original self-receive plans are per account;
//! later peers add delivery routes without changing any original enrollment.
use super::*;
pub(super) const TAG: &[u8] = b"PNDRW03STAGE\x01";
pub(super) const S08_TAG: &[u8] = b"PNDRW08STAGE\x01";
const ROUTE: &[u8] = b"PNDRW03ROUTE\x01";
const S02_RESTORED: u8 = 4;
pub(super) fn is_root(root: &Path) -> bool {
    if l::is_wallet_s01b_root(root)
        || l::is_dpos_s02_root(root)
        || l::is_wallet_s08_root(root)
        || l::is_dpos_b04_root(root)
        || l::is_dpos_b06_root(root)
        || l::is_wallet_s09_root(root)
        || l::is_wallet_s05b_root(root)
        || l::is_wallet_gui_s11_root(root)
        || l::is_wallet_s07r1_root(root)
        || l::is_wallet_w06_s06_root(root)
        || l::is_wallet_w06_s09_root(root)
        || l::is_wallet_w06_s10_root(root)
        || l::is_wallet_s10_root(root)
    {
        return true;
    }
    pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
        .iter()
        .chain(pndr_mailbox::pndr_s28_grant::WALLET_W03_S08_ROOTS.iter())
        .any(|r| root == Path::new(r))
}
struct Selection {
    mode: u8,
    root: PathBuf,
    clock: PathBuf,
    worker: PathBuf,
    hash: p::Id,
    owners: Vec<usize>,
    restored_fence: Option<p::Id>,
}
impl Selection {
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = l::Cursor::new(raw);
        let s08 = raw.starts_with(S08_TAG);
        r.tag(if s08 { S08_TAG } else { TAG })?;
        let mode = r.byte()?;
        let root = r.path()?;
        let clock = r.path()?;
        let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
        let hash = r.array()?;
        let count = r.byte()? as usize;
        l::need(
            (matches!(mode, 1..=3) || (mode == S02_RESTORED && l::is_dpos_s02_root(&root)))
                && is_root(&root)
                && s08 == l::is_wallet_s08_root(&root)
                && (!pndr_mailbox::pndr_s28_grant::WALLET_W03_S08_ROOTS
                    .iter()
                    .any(|r| root == Path::new(r))
                    || mode == 1)
                && clock == root.join("clock")
                && worker.is_absolute()
                && hash != [0; 32]
                && (1..=2).contains(&count),
        )?;
        let protected = l::is_wallet_s01b_root(&root)
            || l::is_dpos_s02_root(&root)
            || l::is_dpos_b04_root(&root)
            || l::is_dpos_b06_root(&root)
            || l::is_wallet_s09_root(&root)
            || l::is_wallet_s05b_root(&root)
            || l::is_wallet_gui_s11_root(&root)
            || l::is_wallet_s07r1_root(&root)
            || l::is_wallet_w06_s06_root(&root)
            || l::is_wallet_w06_s09_root(&root)
            || l::is_wallet_w06_s10_root(&root)
            || l::is_wallet_s10_root(&root)
            || s08;
        if protected {
            super::super::wallet_s01b::admission(&root)?;
            // Historical fixtures retain one original. B04 selects its two
            // independent originals, read-only providers, or one imported
            // original. Only S02 selects its protected restored owner here.
            l::need(if l::is_dpos_b04_root(&root) {
                (matches!(mode, 1 | 2) && (1..=2).contains(&count)) || (mode == 3 && count == 1)
            } else if l::is_dpos_s02_root(&root) {
                matches!(mode, 1 | S02_RESTORED) && count == 1
            } else {
                mode == 1 && count == 1
            })?;
        }
        let mut owners = Vec::new();
        for _ in 0..count {
            owners.push(r.byte()? as usize);
        }
        let restored_fence = if mode == S02_RESTORED {
            let digest = r.array()?;
            l::need(digest != [0; 32])?;
            Some(digest)
        } else {
            None
        };
        r.end()?;
        if protected {
            l::need(protected_owner_selection(&root, mode, &owners))?;
        }
        l::need(if mode == 3 {
            owners.len() == 1 && owners[0] < 2
        } else {
            owners == [0] || owners == [0, 1]
        })?;
        Ok(Self {
            mode,
            root,
            clock,
            worker,
            hash,
            owners,
            restored_fence,
        })
    }
    fn label(n: usize) -> &'static str {
        ["p", "q"][n]
    }
    fn original_owner(&self, n: usize) -> Owner {
        let p = self.root.join("w").join(Self::label(n));
        Owner {
            original: p.join("original"),
            backend: p.join("recovery-backend"),
            receive: p.join("receive-key.cipher"),
            change: p.join("change-key.cipher"),
        }
    }
    fn imported_owner(&self, n: usize) -> Owner {
        let p = self
            .root
            .join("imports")
            .join(Self::label(n))
            .join("originals");
        Owner {
            original: p.join("original"),
            backend: p.join("software-backend"),
            receive: p.join("receive-key-cipher"),
            change: p.join("change-key-cipher"),
        }
    }
    fn plan(&self, n: usize) -> Result<Vec<u8>> {
        let mut out = super::TAG.to_vec();
        out.push(1);
        for p in [&self.root, &self.clock, &self.worker] {
            path_blob(&mut out, p)?;
        }
        out.extend(self.hash);
        let owner = self.original_owner(n);
        for p in [
            &owner.original,
            &owner.backend,
            &owner.receive,
            &owner.change,
        ] {
            path_blob(&mut out, p)?;
        }
        Ok(out)
    }
}
fn protected_owner_selection(root: &Path, mode: u8, owners: &[usize]) -> bool {
    if l::is_dpos_b04_root(root) {
        match mode {
            1 | 2 => owners == [0] || owners == [0, 1],
            3 => owners == [0] || owners == [1],
            _ => false,
        }
    } else if l::is_dpos_s02_root(root) {
        matches!(mode, 1 | S02_RESTORED) && owners == [0]
    } else {
        mode == 1 && owners == [0]
    }
}
const CATALOG_READY: &[u8] = b"PNDRW03CAT\x01";
fn catalog_readiness_bytes(
    pair: &w::Pair,
    domain: usize,
    catalog: &c::Enrollment,
) -> Result<Vec<u8>> {
    let mut out = CATALOG_READY.to_vec();
    l::blob(&mut out, &checked(pair.encode())?)?;
    out.push(domain as u8);
    s19::save_catalog(&mut out, catalog);
    Ok(out)
}
fn checked_catalog_readiness(raw: &[u8], domain: usize, config: &[u8]) -> Result<c::Enrollment> {
    let mut r = l::Cursor::new(raw);
    r.tag(CATALOG_READY)?;
    let pair = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::DposI5LocalV1,
    ))?;
    l::need(domain < 2 && r.byte()? as usize == domain)?;
    let metrics = Metrics::default();
    let catalog = s19::load_catalog(&mut r, &pair, domain, &metrics)?;
    r.end()?;
    l::need(p::hash(config, &metrics) == *catalog.config_digest())?;
    Ok(catalog)
}
fn public_catalog_scopes(roots: &[PathBuf]) -> Result<Vec<(PathBuf, c::Enrollment)>> {
    public_catalog_scopes_with(roots, |path, limit| Ok(l::read(path, limit)?.to_vec()))
}
fn public_catalog_scopes_with(
    roots: &[PathBuf],
    mut read: impl FnMut(&Path, usize) -> Result<Vec<u8>>,
) -> Result<Vec<(PathBuf, c::Enrollment)>> {
    roots
        .iter()
        .map(|root| {
            let domain = match root.file_name().and_then(|n| n.to_str()) {
                Some("sa" | "ra") => 0,
                Some("sb" | "rb") => 1,
                _ => return Err(Error::Denied),
            };
            let raw = read(&root.join("catalog-readiness"), 16384)?;
            let config = read(&root.join("config"), j::MAX_CONFIG12)?;
            Ok((
                root.join("m.sock"),
                checked_catalog_readiness(&raw, domain, &config)?,
            ))
        })
        .collect()
}
fn route_bytes(d: &Driver) -> Result<Vec<u8>> {
    let mut out = ROUTE.to_vec();
    l::blob(&mut out, &checked(d.recipient.pair.encode())?)?;
    for s in &d.recipient.services {
        path_blob(&mut out, &s.endpoint)?;
        s19::save_catalog(&mut out, &s.catalog);
        out.extend(s.put.bytes());
        out.extend(s.stage.bytes());
        out.extend(s.sponsor.bytes());
    }
    Ok(out)
}
fn route(raw: &[u8], root: &Path, clock: &Path) -> Result<RecipientDelivery> {
    let mut r = l::Cursor::new(raw);
    r.tag(ROUTE)?;
    let pair = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::DposI5LocalV1,
    ))?;
    let m = Metrics::default();
    let a = s19::load_recipient(&mut r, &pair, 0, &m)?;
    let b = s19::load_recipient(&mut r, &pair, 1, &m)?;
    r.end()?;
    s26::directory(root)?;
    RecipientDelivery::from_recovery(pair, [a, b], root.to_path_buf(), clock.to_path_buf(), true)
}
fn original_plan(s: &Selection, n: usize, owner: &Owner, imported: bool) -> Result<()> {
    let raw = s.plan(n)?;
    let label = Selection::label(n);
    let path = s.root.join(format!("provider-setup-plan-{label}"));
    let digest = s.root.join(format!("provider-setup-inputs-{label}"));
    let inputs = setup_inputs(&raw, std::slice::from_ref(owner))?;
    let hash = p::hash(&inputs, &Metrics::default());
    if imported {
        check_original_plan_binding(&raw, &hash, &l::read(&path, 16384)?, &l::read(&digest, 32)?)?;
    } else {
        s26::stable(&path, &raw)?;
        s26::stable(&digest, &hash)?;
    }
    Ok(())
}
fn check_original_plan_binding(
    raw: &[u8],
    hash: &p::Id,
    retained_plan: &[u8],
    retained_hash: &[u8],
) -> Result<()> {
    l::need(retained_plan == raw && retained_hash == hash)
}
fn exports_initial_catalog_providers(root: &Path, mode: u8) -> bool {
    mode == 1
        && ((l::is_dpos_b04_root(root) || l::is_dpos_b06_root(root))
            || l::is_dpos_s02_root(root)
            || l::is_wallet_s09_root(root)
            || l::is_wallet_s05b_root(root)
            || l::is_wallet_gui_s11_root(root)
            || l::is_wallet_s07r1_root(root)
            || l::is_wallet_w06_s06_root(root)
            || l::is_wallet_w06_s09_root(root)
            || l::is_wallet_w06_s10_root(root)
            || l::is_wallet_s10_root(root))
}

fn initialize(
    s: &Selection,
    n: usize,
    seeds: &[[u8; 32]; 2],
    domains: [p::Id; 2],
) -> Result<Driver> {
    let label = Selection::label(n);
    let endpoint = s.root.join(label);
    s26::directory(&endpoint)?;
    let owner = s.original_owner(n);
    original_plan(s, n, &owner, false)?;
    let original = l::read(&owner.original, 160)?.to_vec();
    let network = original[..32].try_into().map_err(|_| Error::Invalid)?;
    let session = *s26::retained_random(&s.root.join(format!("session-{}", ["a", "b"][n])))?;
    let roots = ["sa", "sb", "ra", "rb"].map(|p| endpoint.join(p));
    let domain = |i: usize, delivery| {
        s26::domain(
            &roots[i],
            network,
            session,
            &s.clock,
            &seeds[i % 2],
            delivery,
        )
    };
    let mut pin = Vec::new();
    path_blob(&mut pin, &s.worker)?;
    pin.extend(s.hash);
    s26::stable(&endpoint.join("archive-worker-pin"), &pin)?;
    let mut d = assemble_driver(
        &endpoint,
        owner.original.clone(),
        s.clock.clone(),
        owner.backend.clone(),
        s.worker.clone(),
        s.hash,
        [original.clone(), original],
        domain(0, false)?,
        domain(2, true)?,
        domain(1, false)?,
        domain(3, true)?,
        domains,
    )?;
    for domain in 0..2 {
        for (pair, endpoint, catalog) in [
            (
                &d.sender.pair,
                &d.sender.services[domain].endpoint,
                &d.sender.services[domain].catalog,
            ),
            (
                &d.recipient.pair,
                &d.recipient.services[domain].endpoint,
                &d.recipient.services[domain].catalog,
            ),
        ] {
            let root = endpoint.parent().ok_or(Error::Denied)?;
            s26::stable(
                &root.join("catalog-readiness"),
                &catalog_readiness_bytes(pair, domain, catalog)?,
            )?;
        }
    }
    // Self-receive is the original route forever, including P before Q exists.
    let enrolled = l::read(&endpoint.join("enrollment"), 16384)?;
    s26::stable(&endpoint.join("own-receive-enrollment"), &enrolled)?;
    delivery::save_original(
        &endpoint.join("own-receive-original"),
        [
            (
                &d.recipient.services[0].endpoint,
                &d.recipient.services[0].catalog,
            ),
            (
                &d.recipient.services[1].endpoint,
                &d.recipient.services[1].catalog,
            ),
        ],
    )?;
    let kit = s19::encode_original(&d)?;
    s26::stable(&endpoint.join("original-recovery-kit"), &kit)?;
    s26::stable(
        &endpoint.join("original-kit-binding"),
        &p::hash(&kit, &d.sender.m),
    )?;
    s26::stable(&endpoint.join("delivery-route"), &route_bytes(&d)?)?;
    s26::stable(
        &endpoint.join("delivery-key-cipher"),
        &l::read(&owner.receive, 65536)?,
    )?;
    s26::directory(&endpoint.join("own-recv"))?;
    d.own_receive = Some(RecipientDelivery::from_recovery(
        d.recipient.pair.clone(),
        [
            d.recipient.services[0].clone(),
            d.recipient.services[1].clone(),
        ],
        endpoint.join("own-recv"),
        s.clock.clone(),
        true,
    )?);
    Ok(d)
}
fn imported(s: &Selection, n: usize) -> Result<Driver> {
    let owner = s.imported_owner(n);
    original_plan(s, n, &owner, true)?;
    let endpoint = s.root.join(Selection::label(n));
    s26::directory(&endpoint)?;
    let inputs = owner.original.parent().ok_or(Error::Denied)?;
    let kit = l::read(&inputs.join("service-recovery"), 16384)?;
    // On a new denied-device view these exact factor files are materialized
    // from the selected package. No original service kit is opened as fallback.
    s26::stable(&endpoint.join("original-recovery-kit"), &kit)?;
    s26::stable(
        &endpoint.join("original-kit-binding"),
        &p::hash(&kit, &Metrics::default()),
    )?;
    for p in ["send", "recv", "own-recv"] {
        s26::directory(&endpoint.join(p))?;
    }
    let mut d = s19::load_original_bytes(
        &kit,
        &endpoint,
        owner.backend.clone(),
        s.clock.clone(),
        &s.worker,
        s.hash,
        true,
    )?;
    l::need(
        l::read(&owner.original, 160)?.as_slice() == d.sender.pair.original
            && d.sender.pair.original == d.recipient.pair.original,
    )?;
    d.sender.original = owner.original;
    d.own_receive = Some(RecipientDelivery::from_recovery(
        d.recipient.pair.clone(),
        [
            d.recipient.services[0].clone(),
            d.recipient.services[1].clone(),
        ],
        endpoint.join("own-recv"),
        s.clock.clone(),
        true,
    )?);
    Ok(d)
}

fn reopen_s02(s: &Selection, fence_digest: p::Id) -> Result<(Driver, v::Transaction)> {
    let endpoint = s.root.join("p");
    let inputs = endpoint.join("restore-inputs");
    wallet_s01b::tmpfs(&inputs)?;
    let original = l::read(&inputs.join("original"), 160)?;
    let backend = inputs.join("software-backend");
    l::need(original.len() == 160 && l::read(&backend, 234)?.len() == 234)?;
    let kit = l::read(&inputs.join("service-recovery"), 16384)?;

    // The initial live rebind has already selected this existing service view.
    // Keep its worker pin and retained public original identity byte-exact.
    let mut pin = Vec::new();
    path_blob(&mut pin, &s.worker)?;
    pin.extend(s.hash);
    l::need(
        l::read(&endpoint.join("archive-worker-pin"), 2048)?.as_slice() == pin
            && l::read(&endpoint.join("original"), 160)? == original,
    )?;
    for name in ["send", "recv", "own-recv"] {
        pndr_mailbox::private_root(&endpoint.join(name))?;
    }
    let mut d = s19::load_original_bytes(
        &kit,
        &endpoint,
        backend,
        s.clock.clone(),
        &s.worker,
        s.hash,
        true,
    )?;
    l::need(
        d.sender.pair.original == d.recipient.pair.original
            && d.sender.pair.original.as_slice() == original.as_slice()
            && d.original_enrollment()? == l::read(&endpoint.join("enrollment"), 16384)?.as_slice(),
    )?;
    d.sender.original = inputs.join("original");
    d.restored_s02 = true;
    d.own_receive = Some(RecipientDelivery::from_recovery(
        d.recipient.pair.clone(),
        d.recipient.services.clone(),
        endpoint.join("own-recv"),
        s.clock.clone(),
        true,
    )?);

    let directory = d.sender.work.join("fence");
    let capacity = d.sender.pair.capacity;
    let saved = l::read(&directory.join("committed"), capacity.max_body())?;
    l::need(p::hash(&saved, &d.sender.m) == fence_digest)?;
    let fence = v::Transaction::parse(&saved, &d.sender.pair)?;
    let proof = certificate(&d.sender.pair, &fence)?;
    let statement = proof.statement();
    l::need(statement.kind == w::FENCE && statement.native.parent == statement.native.head)?;
    let control = l::read(&directory.join("control"), control_bytes(capacity) as usize)?;
    let intent = s26::open_rebound_control(&d, &endpoint, &control)?;
    l::need(checked(intent.finish(statement.intents))? == *statement)?;
    Ok((d, fence))
}
fn restored_rebind_request_with(
    s: &Selection,
    n: usize,
    mut read: impl FnMut(&Path, usize) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Vec<u8>> {
    l::need(s.mode == 3 && is_root(&s.root) && n < 2 && s.owners == [n])?;
    let label = Selection::label(n);
    let imported = s.root.join("imports").join(label).join("originals");
    let restored = s.root.join("restored").join(label).join("original-inputs");
    let mut request = Vec::new();
    for (name, limit) in [
        ("original", 160),
        ("software-backend", 234),
        ("service-recovery", 16384),
    ] {
        let destination = restored.join(name);
        l::need(read(&imported.join(name), limit)? == read(&destination, limit)?)?;
        path_blob(&mut request, &destination)?;
    }
    Ok(request)
}
fn b04_retained_rebind_with(
    s: &Selection,
    n: usize,
    mut read: impl FnMut(&Path, usize) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Vec<u8>> {
    // Only the original owner's supported recovery may have selected a FENCE.
    // The independent recipient remains a normal original writer.
    l::need(s.mode == 3 && l::is_dpos_b04_root(&s.root) && n == 0 && s.owners == [n])?;
    let imported = s.root.join("imports/p/originals");
    let retained = s.root.join("p/restore-inputs");
    let mut body = b"PNDRW09REBIND\x01".to_vec();
    for (name, limit) in [
        ("original", 160),
        ("software-backend", 234),
        ("service-recovery", 16384),
    ] {
        let original = read(&imported.join(name), limit)?;
        l::need(original == read(&retained.join(name), limit)?)?;
        l::blob(&mut body, &original)?;
    }
    Ok(body)
}
fn normalize_restored_factors(s: &Selection, n: usize, d: &mut Driver) -> Result<()> {
    l::need(s.mode == 3 && is_root(&s.root) && n < 2 && s.owners == [n])?;
    if l::is_dpos_b04_root(&s.root) {
        let retained = s.root.join(Selection::label(n)).join("restore-inputs");
        if retained
            .try_exists()
            .map_err(|_| Error::StorageUnavailable)?
        {
            let body = b04_retained_rebind_with(s, n, l::read)?;
            s26::rebind(d, &body)?;
        }
        return Ok(());
    }
    let restored = s
        .root
        .join("restored")
        .join(Selection::label(n))
        .join("original-inputs");
    if restored
        .try_exists()
        .map_err(|_| Error::StorageUnavailable)?
    {
        let request = restored_rebind_request_with(s, n, l::read)?;
        // Restore already selected these exact package factors. Reopen a real
        // protected control through the existing rebind before validating the
        // retained byte-exact owner requests at their original restored paths.
        s26::rebind(d, &request)?;
    }
    Ok(())
}
fn provider_paths(s: &Selection) -> (Vec<PathBuf>, Vec<(PathBuf, c::Enrollment)>) {
    let mut paths = Vec::new();
    for &n in &s.owners {
        for p in ["sa", "sb", "ra", "rb"] {
            paths.push(s.root.join(Selection::label(n)).join(p));
        }
    }
    (paths, Vec::new())
}
pub(super) fn run(raw: &[u8]) -> Result<()> {
    let s = startup("STAGED_PLAN", || Selection::parse(raw))?;
    if s.restored_fence.is_none() {
        startup("STAGED_ARCHIVE_PIN", || {
            l::need(immutable_executable_hash(&s.worker)? == s.hash)
        })?;
    }
    let (roots, mut scopes) = provider_paths(&s);
    if s.mode == 2 {
        // Dedicated service owner: opens no original wallet, kit, backend,
        // setup input, service issuer seed, or host owner coordinator state.
        // Complete signed scopes are retained at original provisioning. Their
        // codec contains only DISCOVER/READ capabilities and no journal writer,
        // recovery factor, issuer seed or mutable database state.
        let scopes = public_catalog_scopes(&roots)?;
        let mut providers = Providers::start(&s.root, &s.clock, &roots, &scopes)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        for root in &roots {
            while !root
                .join("m.sock")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
            {
                providers.check()?;
                l::need(Instant::now() < deadline)?;
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        // Socket existence is process readiness only. The imported owner then
        // authenticates every signed head and complete object audit itself.
        signals();
        while !STOP.load(Ordering::SeqCst) {
            providers.check()?;
            std::thread::sleep(Duration::from_millis(20));
        }
        return providers.finish();
    }
    let mut drivers = Vec::new();
    let mut restored_fence = None;
    if s.mode == 1 {
        let mut seeds = Zeroizing::new([
            *s26::retained_random(&s.root.join("service-a"))?,
            *s26::retained_random(&s.root.join("service-b"))?,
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
            *s26::retained_random(&s.root.join("domain-a"))?,
            *s26::retained_random(&s.root.join("domain-b"))?,
        ];
        l::need(domains[0] != domains[1])?;
        for &n in &s.owners {
            drivers.push(startup(
                if n == 0 { "ASSEMBLE_P" } else { "ASSEMBLE_Q" },
                || initialize(&s, n, &seeds, domains),
            )?);
        }
    } else if let Some(digest) = s.restored_fence {
        let (driver, fence) = startup("S02_RESTORED_FACTORS", || reopen_s02(&s, digest))?;
        drivers.push(driver);
        restored_fence = Some(fence);
    } else {
        drivers.push(imported(&s, s.owners[0])?);
    }
    for d in &drivers {
        for service in &d.sender.services {
            scopes.push((service.endpoint.clone(), service.catalog.clone()));
        }
        for service in &d.recipient.services {
            scopes.push((service.endpoint.clone(), service.catalog.clone()));
        }
    }
    if exports_initial_catalog_providers(&s.root, s.mode) {
        // Exact original object-service capability bytes select initial Catalog
        // enrollment. The native fixture reads this private tmpfs record; it is
        // never mounted into source-denied recovery and grants no account writer.
        l::need(drivers.len() == 1 || (l::is_dpos_b04_root(&s.root) && drivers.len() == 2))?;
        for (index, driver) in drivers.iter().enumerate() {
            let services = &driver.sender.services;
            l::need(services.len() == 2)?;
            let mut providers = b"PNDRW09CATS\x01".to_vec();
            for service in services {
                let pin = service.catalog.pin();
                providers.extend(pin.service());
                providers.extend(pin.public_key());
                providers.extend(pin.network());
                let cap = service
                    .puts
                    .iter()
                    .find(|cap| cap.grant().right == 1)
                    .ok_or(Error::Denied)?
                    .bytes();
                l::need(cap.len() <= 492)?;
                providers.extend((cap.len() as u16).to_be_bytes());
                providers.extend(cap);
            }
            let name = if l::is_dpos_b04_root(&s.root) && s.owners[index] == 1 {
                "catalog-provider-enrollment-q"
            } else {
                "catalog-provider-enrollment"
            };
            s26::stable(&s.root.join(name), &providers)?;
        }
    }
    let mut providers = if s.mode == 1 || restored_fence.is_some() {
        let stage = if restored_fence.is_some() {
            "S02_RESTORED_PROVIDERS"
        } else {
            "STAGED_PROVIDERS"
        };
        Some(startup(stage, || {
            Providers::start(&s.root, &s.clock, &roots, &scopes)
        })?)
    } else {
        None
    };
    let mut peers = Vec::new();
    let peer_names: &[&str] = if l::is_dpos_s02_root(&s.root) {
        &["p"]
    } else {
        &["p", "q"]
    };
    for name in peer_names {
        let endpoint = s.root.join(name);
        let path = endpoint.join("delivery-route");
        if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
            continue;
        }
        peers.push((
            route(
                &l::read(&path, 16384)?,
                &endpoint.join("route-view"),
                &s.clock,
            )?,
            l::read(&endpoint.join("delivery-key-cipher"), 65536)?.to_vec(),
        ));
    }
    let mut listeners = Vec::new();
    for (i, d) in drivers.iter_mut().enumerate() {
        let n = s.owners[i];
        let endpoint = s.root.join(Selection::label(n));
        if let Some(fence) = &restored_fence {
            startup("S02_RESTORED_INVENTORY", || {
                s19::discover_s02_restored_startup(d, fence)
            })?;
            startup("STAGED_ROUTES", || {
                multi_routes::initialize_staged(
                    d,
                    &l::read(&endpoint.join("original-change-key-cipher"), 65536)?,
                    &peers,
                )
            })?;
            listeners.push(startup("STAGED_LISTENER", || s26::listener(&endpoint))?);
            continue;
        }
        let owner = if s.mode == 1 {
            s.original_owner(n)
        } else {
            s.imported_owner(n)
        };
        startup("STAGED_ADMISSION", || s30::install_original_admission(d))?;
        if s.mode == 3 {
            normalize_restored_factors(&s, n, d)?;
        }
        let device_fence_pending = startup("S08_FENCE_STARTUP", || device_fence::restart(d))?;
        if !device_fence_pending {
            startup(if n == 0 { "INVENTORY_P" } else { "INVENTORY_Q" }, || {
                s26::restore_current_startup_inventory(d)
            })?;
            if s.mode == 3 && n == 1 && l::is_dpos_b04_root(&s.root) {
                startup("B04_HEALTHY_Q_WRITER", || {
                    d.restore_healthy_b04_recipient_writer()
                })?;
            }
        }
        startup("STAGED_ROUTES", || {
            multi_routes::initialize_staged(d, &l::read(&owner.change, 65536)?, &peers)
        })?;
        if s.mode == 1 && !device_fence_pending {
            startup(if n == 0 { "KEY_P" } else { "KEY_Q" }, || {
                s26::protect_keys(
                    d,
                    Some(&l::read(&owner.receive, 65536)?),
                    Some(&l::read(&owner.change, 65536)?),
                )
            })?;
        }
        listeners.push(startup("STAGED_LISTENER", || s26::listener(&endpoint))?);
        s26::stable(
            &endpoint.join("bootstrap-ready"),
            b"CURRENT_LOCAL_REAL_KEY_PROTECTION_READY_NOT_NATIVE_AUTHORITY\n",
        )?;
    }
    signals();
    let result = (|| {
        while !STOP.load(Ordering::SeqCst) {
            if let Some(p) = providers.as_mut() {
                p.check()?;
            }
            for (d, l) in drivers.iter_mut().zip(&listeners) {
                s18::serve_request(
                    l.listener.as_ref().ok_or(Error::IntegrityFailure)?,
                    d,
                    true,
                    false,
                )?;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    let mut cleanup = Ok(());
    for listener in listeners {
        cleanup = cleanup.and(listener.close());
    }
    if let Some(mut p) = providers {
        cleanup = cleanup.and(p.finish());
    }
    result.and(cleanup)
}
fn signals() {
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
}
pub(super) fn recovery_inputs(d: &Driver) -> Result<[PathBuf; 3]> {
    let root = l::current_local_root(&d.sender.work).ok_or(Error::Denied)?;
    l::need(
        pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
            .iter()
            .any(|r| root == Path::new(r)),
    )?;
    let endpoint = d.sender.work.parent().ok_or(Error::Denied)?;
    let name = ["p", "q"]
        .into_iter()
        .find(|name| endpoint == root.join(name))
        .ok_or(Error::Denied)?;
    let source = d.sender.original.parent().ok_or(Error::Denied)?;
    l::need(
        source == root.join("imports").join(name).join("originals")
            || source == root.join("restored").join(name).join("original-inputs")
            || source == root.join("w").join(name),
    )?;
    let base = root.join("restored").join(name).join("original-inputs");
    Ok([
        base.join("original"),
        base.join("software-backend"),
        base.join("service-recovery"),
    ])
}
#[test]
fn restored_factor_normalization_requires_exact_selected_paths_and_all_three_bytes() {
    use std::os::unix::fs::DirBuilderExt;
    let fixture = std::env::temp_dir().join(format!(
        "cec-w03-restored-factors-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&fixture)
        .unwrap();
    for root in pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS {
        for n in 0..2 {
            let root = Path::new(root);
            let label = Selection::label(n);
            let mut s = Selection {
                mode: 3,
                root: root.to_path_buf(),
                clock: root.join("clock"),
                worker: PathBuf::from("/immutable/worker"),
                hash: [1; 32],
                owners: vec![n],
                restored_fence: None,
            };
            let imported = PathBuf::from("imports").join(label).join("originals");
            let restored = PathBuf::from("restored")
                .join(label)
                .join("original-inputs");
            for base in [&imported, &restored] {
                std::fs::create_dir_all(fixture.join(base)).unwrap();
                for (name, bytes) in [
                    ("original", vec![1; 160]),
                    ("software-backend", vec![2; 234]),
                    ("service-recovery", vec![3; 512]),
                ] {
                    std::fs::write(fixture.join(base).join(name), bytes).unwrap();
                }
            }
            let read = |path: &Path, limit: usize| -> Result<Zeroizing<Vec<u8>>> {
                let relative = path.strip_prefix(root).map_err(|_| Error::Denied)?;
                let raw =
                    std::fs::read(fixture.join(relative)).map_err(|_| Error::MissingObject)?;
                l::need(raw.len() <= limit)?;
                Ok(Zeroizing::new(raw))
            };
            let request = restored_rebind_request_with(&s, n, read).unwrap();
            let mut cursor = l::Cursor::new(&request);
            for name in ["original", "software-backend", "service-recovery"] {
                assert_eq!(cursor.path().unwrap(), root.join(&restored).join(name));
                let path = fixture.join(&restored).join(name);
                let original = std::fs::read(&path).unwrap();
                let mut changed = original.clone();
                changed[0] ^= 1;
                std::fs::write(&path, changed).unwrap();
                assert!(restored_rebind_request_with(&s, n, read).is_err());
                std::fs::write(&path, original).unwrap();
            }
            cursor.end().unwrap();
            let path = fixture.join(&restored).join("service-recovery");
            std::fs::remove_file(&path).unwrap();
            assert!(restored_rebind_request_with(&s, n, read).is_err());
            s.owners = vec![1 - n];
            assert!(restored_rebind_request_with(&s, n, |_, _| panic!("UNSELECTED_READ")).is_err());
            s.owners = vec![n];
            s.mode = 1;
            assert!(
                restored_rebind_request_with(&s, n, |_, _| panic!("ORIGINAL_MODE_READ")).is_err()
            );
            s.mode = 3;
            s.root = root.parent().unwrap().join("r3");
            assert!(
                restored_rebind_request_with(&s, n, |_, _| panic!("FOREIGN_ROOT_READ")).is_err()
            );
        }
    }
    std::fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn b04_imported_coordinator_selects_one_original_and_preserves_old_profiles() {
    let root = Path::new(pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT);
    for owners in [&[0][..], &[1][..]] {
        assert!(protected_owner_selection(root, 3, owners));
    }
    for owners in [&[][..], &[0, 1][..], &[1, 0][..], &[0, 0][..], &[2][..]] {
        assert!(!protected_owner_selection(root, 3, owners));
    }
    assert!(protected_owner_selection(root, 1, &[0, 1]));
    assert!(protected_owner_selection(root, 2, &[0, 1]));
    assert!(!protected_owner_selection(root, 1, &[1]));
    assert!(!protected_owner_selection(root, 2, &[1]));
    for other in [
        PathBuf::from(pndr_mailbox::pndr_s28_grant::DPOS_B06_ROOT),
        root.join("child"),
        root.parent().unwrap().join("financial-02"),
    ] {
        assert!(!protected_owner_selection(&other, 3, &[0]));
        assert!(!protected_owner_selection(&other, 3, &[1]));
    }
    for n in 0..2 {
        let selection = Selection {
            mode: 3,
            root: root.into(),
            clock: root.join("clock"),
            worker: "/immutable/archive".into(),
            hash: [7; 32],
            owners: vec![n],
            restored_fence: None,
        };
        let imported = selection.imported_owner(n);
        let base = root
            .join("imports")
            .join(Selection::label(n))
            .join("originals");
        assert_eq!(imported.original, base.join("original"));
        assert_eq!(imported.backend, base.join("software-backend"));
        assert_eq!(imported.receive, base.join("receive-key-cipher"));
        assert_eq!(imported.change, base.join("change-key-cipher"));
    }
}

#[test]
fn b04_imported_coordinator_requires_original_plan_and_input_hash() {
    let root = Path::new(pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT);
    let selection = Selection {
        mode: 3,
        root: root.into(),
        clock: root.join("clock"),
        worker: "/immutable/archive".into(),
        hash: [7; 32],
        owners: vec![0],
        restored_fence: None,
    };
    let raw = selection.plan(0).unwrap();
    let mut inputs = raw.clone();
    for bytes in [&[1; 160][..], &[2; 234][..], &[3; 64][..], &[4; 64][..]] {
        l::blob(&mut inputs, bytes).unwrap();
    }
    let hash = p::hash(&inputs, &Metrics::default());
    check_original_plan_binding(&raw, &hash, &raw, &hash).unwrap();
    let mut changed_plan = raw.clone();
    changed_plan[0] ^= 1;
    assert!(check_original_plan_binding(&raw, &hash, &changed_plan, &hash).is_err());
    let mut changed_inputs = inputs.clone();
    *changed_inputs.last_mut().unwrap() ^= 1;
    let changed_hash = p::hash(&changed_inputs, &Metrics::default());
    assert!(check_original_plan_binding(&raw, &changed_hash, &raw, &hash).is_err());
    let crossed_plan = selection.plan(1).unwrap();
    assert!(check_original_plan_binding(&crossed_plan, &hash, &raw, &hash).is_err());
}

#[test]
fn b04_imported_coordinator_normalizes_only_exact_retained_recovery_factors() {
    let root = Path::new(pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT);
    let mut selection = Selection {
        mode: 3,
        root: root.into(),
        clock: root.join("clock"),
        worker: "/immutable/archive".into(),
        hash: [7; 32],
        owners: vec![0],
        restored_fence: None,
    };
    let input = root.join("imports/p/originals");
    let retained = root.join("p/restore-inputs");
    let roles: [(&str, usize); 3] = [
        ("original", 160),
        ("software-backend", 234),
        ("service-recovery", 512),
    ];
    let reader = |changed: Option<&'static str>| {
        let input = &input;
        let retained = &retained;
        let roles = &roles;
        move |path: &Path, limit: usize| -> Result<Zeroizing<Vec<u8>>> {
            let name = path.file_name().and_then(|v| v.to_str()).unwrap();
            assert!(
                path == input.join(name) || path == retained.join(name),
                "source-private read attempted"
            );
            let (index, (_, len)) = roles
                .iter()
                .enumerate()
                .find(|(_, (role, _))| *role == name)
                .unwrap();
            assert!(*len <= limit);
            let mut bytes = vec![index as u8 + 1; *len];
            if changed == Some(name) && path.starts_with(&retained) {
                bytes[0] ^= 1;
            }
            Ok(Zeroizing::new(bytes))
        }
    };
    let body = b04_retained_rebind_with(&selection, 0, reader(None)).unwrap();
    assert!(body.starts_with(b"PNDRW09REBIND\x01"));
    for (name, _) in roles {
        assert!(b04_retained_rebind_with(&selection, 0, reader(Some(name))).is_err());
    }
    selection.owners = vec![1];
    assert!(
        b04_retained_rebind_with(&selection, 1, |_, _| panic!(
            "recipient rebind must refuse before reads"
        ))
        .is_err()
    );
    selection.owners = vec![0];
    selection.mode = 1;
    assert!(
        b04_retained_rebind_with(&selection, 0, |_, _| panic!(
            "wrong mode must refuse before reads"
        ))
        .is_err()
    );
}

#[test]
fn staged_envelope_refuses_foreign_root_extra_owner_or_crossed_clock() {
    let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS[0]);
    let build = |mode: u8, owners: &[u8], clock: &Path| {
        let mut b = TAG.to_vec();
        b.push(mode);
        for p in [root, clock, Path::new("/immutable/worker")] {
            path_blob(&mut b, p).unwrap();
        }
        b.extend([1; 32]);
        b.push(owners.len() as u8);
        b.extend(owners);
        b
    };
    assert!(Selection::parse(&build(1, &[0], &root.join("clock"))).is_ok());
    assert!(Selection::parse(&build(1, &[0, 1], &root.join("clock"))).is_ok());
    assert!(Selection::parse(&build(3, &[1], &root.join("clock"))).is_ok());
    for (mode, owners) in [
        (1, &[1][..]),
        (3, &[0, 1][..]),
        (1, &[0, 0][..]),
        (4, &[0][..]),
    ] {
        assert!(Selection::parse(&build(mode, owners, &root.join("clock"))).is_err());
    }
    assert!(Selection::parse(&build(1, &[0], &root.join("other-clock"))).is_err());
}

#[test]
fn independent_replacement_staged_route_accepts_only_original_mode_and_r1() {
    let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W03_S08_ROOTS[0]);
    let build = |root: &Path, mode: u8, owners: &[u8]| {
        let mut b = TAG.to_vec();
        b.push(mode);
        for p in [root, &root.join("clock"), Path::new("/immutable/worker")] {
            path_blob(&mut b, p).unwrap();
        }
        b.extend([1; 32]);
        b.push(owners.len() as u8);
        b.extend(owners);
        b
    };
    assert!(Selection::parse(&build(root, 1, &[0])).is_ok());
    assert!(Selection::parse(&build(root, 1, &[0, 1])).is_ok());
    for mode in [0, 2, 3, 4] {
        assert!(Selection::parse(&build(root, mode, &[0])).is_err());
    }
    for refused in [root.join("child"), root.parent().unwrap().join("r2")] {
        assert!(!is_root(&refused));
        assert!(Selection::parse(&build(&refused, 1, &[0, 1])).is_err());
    }
}

#[test]
fn provider_only_readiness_authenticates_all_fixed_scopes_without_owner_or_issuer_inputs()
-> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    let metrics = Metrics::default();
    let keys = [
        SigningKey::from_bytes(&[21; 32]),
        SigningKey::from_bytes(&[22; 32]),
    ];
    let pins = [
        p::Pin::new([1; 32], keys[0].verifying_key().to_bytes(), &metrics)?,
        p::Pin::new([1; 32], keys[1].verifying_key().to_bytes(), &metrics)?,
    ];
    let pair = w::Pair {
        capacity: w::Capacity::DposI5LocalV1,
        original: [1; 160],
        domains: std::array::from_fn(|i| w::Domain {
            service: *pins[i].service(),
            key: *pins[i].public_key(),
            enrollment: [31 + i as u8; 32],
        }),
    };
    let sign = |domain: &[u8], mut body: Vec<u8>, i: usize| {
        let mut msg = domain.to_vec();
        msg.push(1);
        msg.extend((body.len() as u32).to_be_bytes());
        msg.extend(&body);
        body.extend(keys[i].sign(&msg).to_bytes());
        body
    };
    let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS[0]);
    let roots = [
        "p/sa", "p/sb", "p/ra", "p/rb", "q/sa", "q/sb", "q/ra", "q/rb",
    ]
    .map(|name| root.join(name));
    let mut files = std::collections::BTreeMap::new();
    for (index, namespace_root) in roots.iter().enumerate() {
        let domain = index % 2;
        let pin = &pins[domain];
        let ns = [40 + index as u8; 32];
        let catalog_id = [60 + index as u8; 32];
        let config = format!("independent signed-config digest fixture {index}").into_bytes();
        let mut read = b"PNDRS09C\x04".to_vec();
        read.extend(pin.network());
        read.extend(pin.service());
        read.extend(ns);
        read.extend([70; 32]);
        read.push(2);
        read.extend(65536u32.to_be_bytes());
        read.extend(524288u64.to_be_bytes());
        read.extend(8u32.to_be_bytes());
        read.extend(1u64.to_be_bytes());
        let read =
            p::Capability::parse(&sign(b"CEC-PNDR-S09-AUTH\x01", read, domain), pin, &metrics)?;
        let mut discover = b"PNDRS11C\x01".to_vec();
        for id in [pin.network(), pin.service(), &ns, &catalog_id, &[71; 32]] {
            discover.extend(id);
        }
        discover.extend(1u64.to_be_bytes());
        discover.extend([1, 8]);
        let discover = c::Discover::parse(
            &sign(b"CEC-PNDR-S11-AUTH\x01", discover, domain),
            pin,
            &metrics,
        )?;
        let enrollment = c::Enrollment::new(
            pin.clone(),
            ns,
            catalog_id,
            p::hash(&config, &metrics),
            10,
            [72; 32],
            [73; 32],
            1,
            discover,
            read,
            &metrics,
        )?;
        let bytes = catalog_readiness_bytes(&pair, domain, &enrollment)?;
        assert!(checked_catalog_readiness(&bytes, 1 - domain, &config).is_err());
        let mut changed = bytes.clone();
        *changed.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(checked_catalog_readiness(&changed, domain, &config).is_err());
        assert!(checked_catalog_readiness(&bytes, domain, b"foreign config").is_err());
        files.insert(namespace_root.join("catalog-readiness"), bytes);
        files.insert(namespace_root.join("config"), config);
    }
    let mut reads = Vec::new();
    let scopes = public_catalog_scopes_with(&roots, |path, _| {
        reads.push(path.to_path_buf());
        files.get(path).cloned().ok_or(Error::MissingObject)
    })?;
    assert_eq!(scopes.len(), roots.len());
    assert_eq!(reads.len(), 2 * roots.len());
    for (root, (endpoint, _)) in roots.iter().zip(&scopes) {
        assert_eq!(*endpoint, root.join("m.sock"));
    }
    assert!(reads.iter().all(|path| matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("config" | "catalog-readiness")
    )));
    files.remove(&roots[7].join("catalog-readiness"));
    assert!(
        public_catalog_scopes_with(&roots, |p, _| files
            .get(p)
            .cloned()
            .ok_or(Error::MissingObject))
        .is_err()
    );
    Ok(())
}

#[test]
fn initial_catalog_provider_export_selects_exact_protected_routes() {
    for root in [
        pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT,
        pndr_mailbox::pndr_s28_grant::DPOS_B06_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S09_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S10_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S05B_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_GUI_S11_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S07R1_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S06_ROOT,
        pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[0],
        pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[1],
        pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S06_R3_ROOT,
    ]
    .into_iter()
    .chain(pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S06_R4_ROUTES.map(|r| r.root))
    .chain(pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S06_R5_ROUTES.map(|r| r.root))
    .chain(pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES.map(|r| r.root))
    .chain(pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES.map(|r| r.root))
    {
        let root = Path::new(root);
        assert!(exports_initial_catalog_providers(root, 1));
        for mode in [0, 2, 3, 4] {
            assert!(!exports_initial_catalog_providers(root, mode));
        }
        for refused in [
            root.join("child"),
            root.join("p"),
            PathBuf::from(format!("{}-other", root.display())),
        ] {
            assert!(!exports_initial_catalog_providers(&refused, 1));
        }
    }
}
