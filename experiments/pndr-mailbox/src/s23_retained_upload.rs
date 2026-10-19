//! One exact rescue continuation: twelve cached delivery receipts, three
//! complete batch-zero protections, and sender B's original set/time only.
//! This is not a general partial-upload retry or a source of replacement IDs.
use super::*;
struct Object {
    scope: u8,
    slot: u8,
    role: u8,
    length: u32,
    sha256: p::Id,
}
struct Manifest {
    pin_sha256: p::Id,
    projection_sha256: p::Id,
    delivery: Vec<Object>,
    native: Vec<(u8, u32, p::Id)>,
}
fn selected_root(root: &Path) -> Result<()> {
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))
}
pub(super) fn evidence_path(path: &Path, serving: bool) -> Result<()> {
    let control = Path::new(l::PRIVATE_S23).join("rescue-01/control");
    l::need(if serving {
        path == control.join("rescue-provider-reopen-01")
    } else {
        path == control.join("rescue-provider-retained-01")
            || path == control.join("rescue-provider-retained-check-01")
    })
}
pub(super) fn complete_evidence_path(path: &Path, serving: bool) -> Result<()> {
    let control = Path::new(l::PRIVATE_S23).join("rescue-01/control");
    l::need(if serving {
        path == control.join("rescue-provider-reopen-02")
    } else {
        path == control.join("rescue-provider-retained-02")
            || path == control.join("rescue-provider-retained-check-02")
    })
}
struct CompletePlan {
    original_inventory_hash: p::Id,
    discovery: PathBuf,
    discovery_hash: p::Id,
}
struct ProbeState {
    deadline: Instant,
    gate_budget: Duration,
    refresh_budgets: [Duration; 2],
    challenges: Vec<p::Id>,
    requests: Vec<p::Id>,
    responses: Vec<p::Id>,
    denominators: Vec<(usize, usize)>,
    failed: bool,
}
pub(super) struct Plan {
    manifest: PathBuf,
    manifest_hash: p::Id,
    inspection_hash: Option<p::Id>,
    complete: Option<CompletePlan>,
}
impl Plan {
    pub(super) fn parse(r: &mut l::Cursor<'_>, serving: bool) -> Result<Self> {
        let manifest = r.path()?;
        l::need(
            manifest
                == Path::new(l::PRIVATE_S23)
                    .join("rescue-01/control/rescue-retained-01/upload-manifest.bin"),
        )?;
        Ok(Self {
            manifest,
            manifest_hash: r.array()?,
            inspection_hash: if serving { Some(r.array()?) } else { None },
            complete: None,
        })
    }
    pub(super) fn parse_complete(r: &mut l::Cursor<'_>, serving: bool) -> Result<Self> {
        let mut plan = Self::parse(r, serving)?;
        let original_inventory_hash = r.array()?;
        let discovery = r.path()?;
        l::need(
            discovery.parent()
                == Some(Path::new(l::PRIVATE_S23).join("rescue-01/p/send").as_path())
                && discovery_name(discovery.file_name().ok_or(Error::Denied)?),
        )?;
        plan.complete = Some(CompletePlan {
            original_inventory_hash,
            discovery,
            discovery_hash: r.array()?,
        });
        Ok(plan)
    }
}
fn empty() -> Upload {
    Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    }
}
pub(super) struct Cache {
    manifest: Manifest,
    pub(super) inventory: Vec<u8>,
    delivery: [Upload; 4],
    native: [Upload; 2],
    copies: Vec<(u8, Vec<u8>)>,
    committed: Vec<u8>,
    pending_set: [u8; 64],
    files: Vec<(PathBuf, usize, p::Id)>,
    upload_dispatched: bool,
    complete: bool,
    probe: Option<ProbeState>,
    repeat_discovery_started: bool,
}
impl Cache {
    pub(super) fn check_inspection(&self, plan: &Plan) -> Result<()> {
        let old = retained_evidence_file(
            &Path::new(l::PRIVATE_S23).join(if self.complete {
                "rescue-01/control/rescue-provider-retained-02/inventory.bin"
            } else {
                "rescue-01/control/rescue-provider-retained-01/inventory.bin"
            }),
            16384,
            None,
        )?;
        l::need(
            old.as_slice() == self.inventory.as_slice()
                && p::hash(&old, &Metrics::default())
                    == plan.inspection_hash.ok_or(Error::Denied)?,
        )
    }
    fn check_frozen(&self, root: &Path) -> Result<()> {
        for (path, maximum, digest) in &self.files {
            l::need(
                p::hash(
                    &retained_evidence_file(path, *maximum, None)?,
                    &Metrics::default(),
                ) == *digest,
            )?;
        }
        for scope in 0..2 {
            let dir = root
                .join(if scope == 0 { "recv" } else { "send" })
                .join("admitted-delivery");
            l::need(retained_directory_entries(&dir, 26)? == names_for(scope, self.complete))?;
        }
        if self.complete {
            complete_layout(root, true)?;
        }
        Ok(())
    }
}
pub(super) fn complete_layout(root: &Path, post_bootstrap: bool) -> Result<RetainedWorkLayout> {
    selected_root(root)?;
    let send = retained_directory_entries(&root.join("send"), 3)?;
    let discoveries = send
        .iter()
        .filter(|name| discovery_name(name))
        .map(|name| root.join("send").join(name))
        .collect::<Vec<_>>();
    l::need(
        post_bootstrap
            && send.len() == 3
            && discoveries.len() == 1
            && send.contains(&std::ffi::OsString::from("native-1"))
            && send.contains(&std::ffi::OsString::from("admitted-delivery"))
            && retained_directory_entries(&root.join("recv"), 1)?
                == [std::ffi::OsString::from("admitted-delivery")],
    )?;
    Ok(RetainedWorkLayout {
        discoveries,
        postupload: false,
    })
}

pub(super) fn layout(root: &Path, post_bootstrap: bool) -> Result<RetainedWorkLayout> {
    selected_root(root)?;
    l::need(
        post_bootstrap
            && retained_directory_entries(&root.join("send"), 2)?
                == ["admitted-delivery", "native-1"].map(std::ffi::OsString::from)
            && retained_directory_entries(&root.join("recv"), 1)?
                == [std::ffi::OsString::from("admitted-delivery")],
    )?;
    Ok(RetainedWorkLayout {
        discoveries: vec![],
        postupload: false,
    })
}

fn names(scope: usize) -> Vec<std::ffi::OsString> {
    names_for(scope, false)
}
fn names_for(scope: usize, complete: bool) -> Vec<std::ffi::OsString> {
    let mut out = retained_admission_names(0);
    if scope == 1 && !complete {
        out.retain(|name| name != "expected-1-0" && name != "protected-1-0");
    }
    out
}
fn object_matches(
    object: &Object,
    scope: usize,
    slot: usize,
    length: u32,
    digest: p::Id,
) -> Result<()> {
    l::need(
        object.scope as usize == scope
            && object.slot as usize == slot
            && object.role as usize == slot
            && object.length == length
            && object.sha256 == digest,
    )
}
fn load_manifest(plan: &Plan, committed: &[u8], archive: &[u8]) -> Result<Manifest> {
    let metrics = Metrics::default();
    let raw = retained_evidence_file(&plan.manifest, 16384, None)?;
    l::need(p::hash(&raw, &metrics) == plan.manifest_hash)?;
    let mut reader = l::Cursor::new(&raw);
    reader.tag(b"PNDRS23UP\x01")?;
    let pin_sha256 = reader.array()?;
    let projection_sha256 = reader.array()?;
    // These four identities are endorsed by the independently guarded wallet
    // snapshot. The serving wallet rebuilds the identical pinned manifest.
    for _ in 0..4 {
        reader.array::<32>()?;
    }
    l::need(
        reader.array::<32>()? == p::hash(committed, &metrics)
            && reader.array::<32>()? == p::hash(archive, &metrics)
            && reader.byte()? == 6,
    )?;
    let mut delivery = Vec::new();
    for scope in 0..2 {
        for slot in 0..3 {
            let object = Object {
                scope: reader.byte()?,
                slot: reader.byte()?,
                role: reader.byte()?,
                length: u32::from_be_bytes(reader.array()?),
                sha256: reader.array()?,
            };
            object_matches(&object, scope, slot, object.length, object.sha256)?;
            l::need(object.length > 0 && object.length <= 65536)?;
            delivery.push(object);
        }
    }
    let count = reader.byte()? as usize;
    l::need((3..=25).contains(&count))?;
    let mut native = Vec::new();
    for _ in 0..count {
        native.push((
            reader.byte()?,
            u32::from_be_bytes(reader.array()?),
            reader.array()?,
        ));
    }
    reader.end()?;
    let manifest = Manifest {
        pin_sha256,
        projection_sha256,
        delivery,
        native,
    };
    let parent = plan.manifest.parent().ok_or(Error::Invalid)?;
    let pin = retained_evidence_file(&parent.join("expected-pin.json"), 32768, None)?;
    let projection = retained_evidence_file(
        &parent.join("financial-projection.json"),
        2 * 1024 * 1024,
        None,
    )?;
    l::need(
        manifest.pin_sha256 == p::hash(&pin, &metrics)
            && manifest.projection_sha256 == p::hash(&projection, &metrics),
    )?;
    Ok(manifest)
}

/// Offline: signed original inputs and exact local DATA only. No Store, socket,
/// writer installation or public-to-private signing-history reconstruction.
pub(super) fn inspect(
    root: &Path,
    plan: &Plan,
    pair: &w::Pair,
    native_dir: &Path,
    senders: [&Service; 2],
    recipients: [&delivery::DeliveryService; 2],
) -> Result<Cache> {
    selected_root(root)?;
    let complete = plan.complete.is_some();
    let metrics = Metrics::default();
    let mut inventory = if complete {
        b"PNDRS23CACHE\x02".to_vec()
    } else {
        b"PNDRS23CACHE\x01".to_vec()
    };
    inventory.extend(plan.manifest_hash);
    let mut aliases = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    let mut read = |path: &Path, maximum: usize| -> Result<Vec<u8>> {
        let raw = retained_evidence_file(path, maximum, Some(&mut aliases))?;
        path_blob(&mut inventory, path)?;
        let digest = p::hash(&raw, &metrics);
        inventory.extend(digest);
        files.push((path.to_path_buf(), maximum, digest));
        Ok(raw.to_vec())
    };
    let committed = read(&native_dir.join("committed"), pair.capacity.max_body())?;
    let tx = v::Transaction::parse(&committed, pair)?;
    certificate(pair, &tx)?;
    let statement = read(&native_dir.join("statement"), pair.capacity.max_statement())?;
    l::need(statement == checked(tx.statement.encode())?)?;
    let context = read(&root.join("writer-context"), 40)?;
    check_bootstrap_statement(pair, &tx.statement, &context)?;
    let archive = read(&native_dir.join("archive"), 1_300_000)?;
    let capsule = read(&native_dir.join("capsule"), 5623)?;
    let stream = read(&native_dir.join("stream"), 1_500_000)?;
    let control = read(&native_dir.join("control"), 65536)?;
    let mut copies = vec![(0, capsule)];
    copies.extend(stream.chunks(65536).map(|bytes| (1, bytes.to_vec())));
    copies.push((2, control));
    check_bootstrap_content(
        &tx.statement,
        &archive,
        &copies
            .iter()
            .map(|(kind, bytes)| (*kind, bytes.as_slice()))
            .collect::<Vec<_>>(),
    )?;
    let manifest = load_manifest(plan, &committed, &archive)?;
    for (path, expected) in [
        (plan.manifest.clone(), plan.manifest_hash),
        (
            plan.manifest
                .parent()
                .ok_or(Error::Denied)?
                .join("expected-pin.json"),
            manifest.pin_sha256,
        ),
        (
            plan.manifest
                .parent()
                .ok_or(Error::Denied)?
                .join("financial-projection.json"),
            manifest.projection_sha256,
        ),
    ] {
        l::need(p::hash(&read(&path, 2 * 1024 * 1024)?, &metrics) == expected)?;
    }
    l::need(manifest.native.len() == copies.len())?;
    for ((kind, bytes), (expected_kind, length, digest)) in copies.iter().zip(&manifest.native) {
        l::need(
            kind == expected_kind
                && bytes.len() == *length as usize
                && p::hash(bytes, &metrics) == *digest,
        )?;
    }
    let mut native = [empty(), empty()];
    for domain in 0..2 {
        let closure = &tx.statement.closure[domain];
        native[domain].members = closure
            .members
            .iter()
            .map(decode_association)
            .collect::<Result<Vec<_>>>()?;
        native[domain].sets = closure.sets.clone();
        let batches = (copies.len() - 1).div_ceil(8);
        l::need(closure.sets.len() == batches + 1)?;
        let mut native_members = Vec::new();
        for batch in (0..batches).chain(std::iter::once(127)) {
            let expected = read(
                &native_dir.join(format!("expected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            )?;
            let raw = read(
                &native_dir.join(format!("protected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            )?;
            let protected = a::Protected::verify_saved_body(
                &raw,
                senders[domain].catalog.pin(),
                &expected,
                &metrics,
            )?;
            protected.current_at(100)?;
            let fields = protected.fields();
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&fields.original_request);
            l::need(
                reference == closure.sets[native[domain].receipts.len()]
                    && fields.namespace == *senders[domain].catalog.namespace()
                    && fields.account == *senders[domain].catalog.account()
                    && fields.policy == *senders[domain].catalog.policy()
                    && fields.generation == 1,
            )?;
            native_members.extend(fields.members.iter().map(encode_association));
            native[domain].receipts.push((expected, raw));
        }
        native_members.sort();
        let mut expected = closure.members.clone();
        expected.sort();
        l::need(native_members == expected && expected.windows(2).all(|w| w[0] != w[1]))?;
    }
    let mut delivery: [Upload; 4] = std::array::from_fn(|_| empty());
    let mut pending_set = [0; 64];
    let mut requests = std::collections::BTreeSet::new();
    for scope in 0..2 {
        let dir = root
            .join(if scope == 0 { "recv" } else { "send" })
            .join("admitted-delivery");
        l::need(retained_directory_entries(&dir, 26)? == names_for(scope, complete))?;
        for domain in 0..2 {
            let index = domain * 2 + scope;
            let enrollment = if scope == 0 {
                &recipients[domain].catalog
            } else {
                &senders[domain].catalog
            };
            let put = if scope == 0 {
                recipients[domain].put.grant().id
            } else {
                senders[domain].puts[0].grant().id
            };
            let sponsor = if scope == 0 {
                recipients[domain].sponsor.fields().grant
            } else {
                senders[domain]
                    .funded
                    .iter()
                    .find(|p| p.fields().right == 2 && p.fields().stage == put)
                    .ok_or(Error::Denied)?
                    .fields()
                    .grant
            };
            for slot in 0..3 {
                let request: p::Id = read(&dir.join(format!("request-{domain}-{slot:02}")), 32)?
                    .try_into()
                    .map_err(|_| Error::Invalid)?;
                l::need(requests.insert(request))?;
                l::need(
                    read(&dir.join(format!("admission-{domain}-{slot:02}")), 8)?
                        == 100u64.to_be_bytes(),
                )?;
                let raw = read(
                    &dir.join(format!("receipt-{domain}-{slot:02}")),
                    p::RECEIPT_LEN,
                )?;
                let receipt = p::Receipt::verify(
                    &raw,
                    enrollment.pin(),
                    enrollment.namespace(),
                    &request,
                    &metrics,
                )?;
                let fields = receipt.fields();
                l::need(
                    fields.put_grant == put
                        && fields.put_request == request
                        && fields.generation == 1,
                )?;
                object_matches(
                    &manifest.delivery[scope * 3 + slot],
                    scope,
                    slot,
                    fields.length,
                    fields.digest,
                )?;
                delivery[index]
                    .members
                    .push(a::Association::from_receipt(&receipt));
            }
            let set: p::Id = read(&dir.join(format!("set-{domain}-0")), 32)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            l::need(requests.insert(set))?;
            l::need(read(&dir.join(format!("set-time-{domain}-0")), 8)? == 100u64.to_be_bytes())?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&sponsor);
            reference[32..].copy_from_slice(&set);
            if scope == 1 && domain == 1 && !complete {
                pending_set = reference;
                continue;
            }
            let mut members = delivery[index].members.clone();
            members.sort_by_key(|member| member.object);
            let units = a::set_units(&members)?;
            let fields = a::ProtectedFields {
                namespace: *enrollment.namespace(),
                account: *enrollment.account(),
                policy: *enrollment.policy(),
                original_grant: sponsor,
                original_request: set,
                operation_grant: sponsor,
                operation_request: set,
                previous: [0; 32],
                generation: 1,
                admitted_at: 100,
                recorded_at: 100,
                until: 180,
                charge: a::cost(units, 100, 180)?,
                units,
                step: 0,
                members,
            };
            let expected = read(&dir.join(format!("expected-{domain}-0")), a::MAX_PROTECTED)?;
            l::need(expected == fields.expected_body(enrollment.pin())?)?;
            let raw = read(&dir.join(format!("protected-{domain}-0")), a::MAX_PROTECTED)?;
            a::Protected::verify(&raw, enrollment.pin(), &fields, &metrics)?;
            delivery[index].sets.push(reference);
            delivery[index].receipts.push((expected, raw));
        }
    }
    let original_inventory = if let Some(binding) = &plan.complete {
        l::need(complete_layout(root, true)?.discoveries == [binding.discovery.clone()])?;
        let prior = read(&original_inventory_path(), 16384)?;
        l::need(p::hash(&prior, &metrics) == binding.original_inventory_hash)?;
        let intent = read(&native_dir.join("intent"), pair.capacity.max_statement())?;
        let mut canonical = b"PNDRS23DISC\x01".to_vec();
        let expected = |names: &[&str]| {
            let mut v = names
                .iter()
                .map(|name| std::ffi::OsString::from(*name))
                .collect::<Vec<_>>();
            v.sort();
            v
        };
        l::need(
            retained_directory_entries(&binding.discovery, 3)?
                == expected(&["control-0", "intent-0", "owner-0"])
                && retained_directory_entries(&binding.discovery.join("owner-0"), 4)?
                    == expected(&[
                        "owner-5.request",
                        "owner-5.stdout",
                        "owner-5.stderr",
                        "owner-5.exit",
                    ]),
        )?;
        for (relative, maximum) in discovery_leaves(pair.capacity) {
            let raw = read(&binding.discovery.join(relative), maximum)?;
            l::blob(&mut canonical, relative.as_bytes())?;
            canonical.extend(p::hash(&raw, &metrics));
            if relative == "control-0" {
                l::need(raw == copies.last().ok_or(Error::Denied)?.1)?;
            }
            if relative == "intent-0" {
                l::need(raw == intent)?;
                let original = checked(w::Intent::parse_for_capacity(&raw, pair.capacity))?;
                l::need(
                    checked(checked(original.finish(tx.statement.intents))?.encode())? == statement,
                )?;
            }
        }
        l::need(p::hash(&canonical, &metrics) == binding.discovery_hash)?;
        Some(prior)
    } else {
        None
    };
    if let (Some(prior), Some(binding)) = (&original_inventory, &plan.complete) {
        original_files_unchanged(prior, &files, root, &binding.discovery, plan.manifest_hash)?;
    }
    l::need(inventory.len() <= 16384)?;
    Ok(Cache {
        manifest,
        inventory,
        delivery,
        native,
        copies,
        committed,
        pending_set,
        files,
        upload_dispatched: false,
        complete,
        probe: None,
        repeat_discovery_started: false,
    })
}

fn original_inventory_path() -> PathBuf {
    Path::new(l::PRIVATE_S23).join("rescue-01/control/rescue-provider-retained-01/inventory.bin")
}
fn discovery_leaves(capacity: w::Capacity) -> [(&'static str, usize); 6] {
    [
        ("control-0", 65536),
        ("intent-0", capacity.max_statement()),
        ("owner-0/owner-5.request", 4026),
        ("owner-0/owner-5.stdout", 4096),
        ("owner-0/owner-5.stderr", 0),
        ("owner-0/owner-5.exit", 32),
    ]
}
fn original_files_unchanged(
    prior: &[u8],
    files: &[(PathBuf, usize, p::Id)],
    root: &Path,
    discovery: &Path,
    manifest_hash: p::Id,
) -> Result<()> {
    let mut reader = l::Cursor::new(prior);
    reader.tag(b"PNDRS23CACHE\x01")?;
    l::need(reader.array::<32>()? == manifest_hash)?;
    let mut old = std::collections::BTreeMap::new();
    while reader.end().is_err() {
        l::need(old.len() < 128)?;
        let path = reader.path()?;
        let digest: p::Id = reader.array()?;
        l::need(old.insert(path, digest).is_none())?;
    }
    let additions = [
        root.join("send/admitted-delivery/expected-1-0"),
        root.join("send/admitted-delivery/protected-1-0"),
        root.join("send/native-1/intent"),
        original_inventory_path(),
    ];
    let expected = files
        .iter()
        .filter(|(path, _, _)| !additions.contains(path) && !path.starts_with(discovery))
        .map(|(path, _, digest)| (path.clone(), *digest))
        .collect::<std::collections::BTreeMap<_, _>>();
    l::need(old == expected)
}

fn exact_inventory(
    prefix: &c::VerifiedCatalogPrefix,
    delivery: &Upload,
    native: Option<&Upload>,
    pending: Option<[u8; 64]>,
) -> Result<()> {
    let mut members = delivery
        .members
        .iter()
        .map(encode_association)
        .collect::<Vec<_>>();
    let mut protected = delivery
        .receipts
        .iter()
        .map(|(_, raw)| raw.as_slice())
        .collect::<Vec<_>>();
    if let Some(native) = native {
        members.extend(native.members.iter().map(encode_association));
        protected.extend(native.receipts.iter().map(|(_, raw)| raw.as_slice()));
    }
    let actual = prefix
        .objects()
        .iter()
        .map(|receipt| encode_association(&a::Association::from_receipt(receipt)))
        .collect::<Vec<_>>();
    match_inventory(
        actual,
        prefix
            .retained_sets()
            .iter()
            .map(|saved| saved.bytes())
            .collect(),
        members,
        protected,
    )?;
    for saved in prefix.retained_sets() {
        if let Some(pending) = pending {
            l::need(
                saved.fields().original_grant != pending[..32]
                    || saved.fields().original_request != pending[32..],
            )?;
        }
    }
    Ok(())
}

fn match_inventory(
    mut actual: Vec<[u8; 140]>,
    actual_sets: Vec<&[u8]>,
    mut expected: Vec<[u8; 140]>,
    expected_sets: Vec<&[u8]>,
) -> Result<()> {
    actual.sort();
    expected.sort();
    l::need(
        actual == expected
            && expected.windows(2).all(|w| w[0] != w[1])
            && actual_sets.len() == expected_sets.len(),
    )?;
    for saved in actual_sets {
        l::need(expected_sets.iter().filter(|raw| **raw == saved).count() == 1)?;
    }
    Ok(())
}

struct Observation {
    objects: usize,
    bytes: usize,
    providers: [Vec<([u8; 140], Vec<u8>)>; 2],
}
fn readonly_gate(
    sender: &Coordinator,
    recipient: &RecipientDelivery,
    cache: &Cache,
    evidence: &Path,
) -> Result<(usize, usize)> {
    readonly_snapshot(sender, recipient, cache, evidence)
        .map(|observed| (observed.objects, observed.bytes))
}
fn readonly_snapshot(
    sender: &Coordinator,
    recipient: &RecipientDelivery,
    cache: &Cache,
    evidence: &Path,
) -> Result<Observation> {
    cache.check_frozen(sender.work.parent().ok_or(Error::Denied)?)?;
    let transaction = v::Transaction::parse(&cache.committed, &sender.pair)?;
    certificate(&sender.pair, &transaction)?;
    let mut objects = 0;
    let mut bytes_read = 0;
    let mut providers = [vec![], vec![]];
    for domain in 0..2 {
        let raw = sender.call(
            domain,
            v::CURRENT,
            &sender.services[domain].read,
            l::random()?,
            &[],
        )?;
        l::write(&evidence.join(format!("current-{domain}.raw")), &raw)?;
        let current = v::Transaction::parse(&raw, &sender.pair)?;
        if cache.complete {
            certificate(&sender.pair, &current)?;
        }
        l::need(
            checked(current.statement.encode())? == checked(transaction.statement.encode())?
                && !current.records.is_empty()
                && current.records.iter().any(|r| {
                    matches!(
                        r.fields().phase,
                        w::COMMIT | w::SETTLED_COMMIT | w::RESOLVED_COMMIT
                    )
                }),
        )?;
        for record in &current.records {
            l::need(
                transaction
                    .records
                    .iter()
                    .any(|original| original.bytes() == record.bytes()),
            )?;
        }
        for scope in 0..2 {
            let prefix = if scope == 0 {
                recipient.catalog(domain)?
            } else {
                sender.catalog(domain)?
            };
            if cache.complete {
                complete_event_history(
                    prefix.count(),
                    prefix.objects().len(),
                    prefix.retained_sets().len(),
                    prefix.renewal_count(),
                )?;
            }
            let mut material = b"PNDRS23OBS\x01".to_vec();
            for receipt in prefix.objects() {
                l::blob(&mut material, receipt.bytes())?;
            }
            for protected in prefix.retained_sets() {
                l::blob(&mut material, protected.bytes())?;
            }
            l::write(
                &evidence.join(format!("catalog-material-{domain}-{scope}")),
                &material,
            )?;
            exact_inventory(
                &prefix,
                &cache.delivery[domain * 2 + scope],
                if scope == 1 {
                    Some(&cache.native[domain])
                } else {
                    None
                },
                if scope == 1 && domain == 1 && !cache.complete {
                    Some(cache.pending_set)
                } else {
                    None
                },
            )?;
            let enrollment = if scope == 0 {
                &recipient.services[domain].catalog
            } else {
                &sender.services[domain].catalog
            };
            let endpoint = if scope == 0 {
                &recipient.services[domain].endpoint
            } else {
                &sender.services[domain].endpoint
            };
            for (ordinal, receipt) in prefix.objects().iter().enumerate() {
                let query = l::random()?;
                let request =
                    p::request(2, enrollment.read(), query, receipt.fields().object, &[])?;
                let response = l::exchange(endpoint, &request, p::MAX_RESPONSE)?;
                l::write(
                    &evidence.join(format!("get-{domain}-{scope}-{ordinal:02}.raw")),
                    &response,
                )?;
                let (actual, bytes) = p::verify_get(
                    &response,
                    &query,
                    enrollment.namespace(),
                    &receipt.fields().object,
                    enrollment.pin(),
                    &sender.m,
                )?;
                l::need(actual.bytes() == receipt.bytes())?;
                if let Some(slot) = cache.delivery[domain * 2 + scope]
                    .members
                    .iter()
                    .position(|m| m.object == receipt.fields().object)
                {
                    object_matches(
                        &cache.manifest.delivery[scope * 3 + slot],
                        scope,
                        slot,
                        bytes.len() as u32,
                        p::hash(&bytes, &sender.m),
                    )?;
                } else {
                    let position = cache.native[domain]
                        .members
                        .iter()
                        .position(|m| m.object == receipt.fields().object)
                        .ok_or(Error::Denied)?;
                    l::need(scope == 1 && bytes == cache.copies[position].1)?;
                }
                objects += 1;
                bytes_read += bytes.len();
                if scope == 1 {
                    providers[domain].push((
                        encode_association(&a::Association::from_receipt(&actual)),
                        bytes,
                    ));
                }
            }
        }
    }
    cache.check_frozen(sender.work.parent().ok_or(Error::Denied)?)?;
    Ok(Observation {
        objects,
        bytes: bytes_read,
        providers,
    })
}
fn complete_event_history(count: u64, objects: usize, sets: usize, renewals: u64) -> Result<()> {
    l::need(renewals == 0 && count == (objects + sets) as u64)
}

fn discovery_response(
    cache: &Cache,
    observed: &Observation,
    capacity: w::Capacity,
) -> Result<Vec<u8>> {
    let mut response = b"PNDRS19RD\x01".to_vec();
    l::blob(&mut response, &cache.committed)?;
    response.push(1);
    l::blob(&mut response, &cache.committed)?;
    for domain in 0..2 {
        l::need(observed.providers[domain].len() <= capacity.max_members())?;
        response.push(observed.providers[domain].len() as u8);
        for (association, bytes) in &observed.providers[domain] {
            response.extend(association);
            l::blob(&mut response, bytes)?;
        }
    }
    l::need(coordinator_response_length_allowed(
        capacity,
        response.len(),
    ))?;
    Ok(response)
}

fn check_upload(body: &[u8], cache: &Cache) -> Result<()> {
    let mut reader = l::Cursor::new(body);
    let count = reader.byte()? as usize;
    l::need(count == 6 + cache.copies.len())?;
    let mut seen = std::collections::BTreeSet::new();
    let mut copies = std::collections::BTreeSet::new();
    for _ in 0..count {
        let scope = reader.byte()? as usize;
        let slot = reader.byte()? as usize;
        let bytes = reader.blob(65536)?;
        l::need(scope < 2 && seen.insert((scope, slot)))?;
        if slot < 3 {
            object_matches(
                &cache.manifest.delivery[scope * 3 + slot],
                scope,
                slot,
                bytes.len() as u32,
                p::hash(bytes, &Metrics::default()),
            )?;
        } else {
            l::need(scope == 1 && slot < 3 + cache.copies.len())?;
            let index = cache
                .copies
                .iter()
                .position(|(_, expected)| expected.as_slice() == bytes)
                .ok_or(Error::Denied)?;
            l::need(copies.insert(index))?;
        }
    }
    reader.end()?;
    l::need(
        copies.len() == cache.copies.len()
            && (0..2).all(|scope| (0..3).all(|slot| seen.contains(&(scope, slot)))),
    )
}

/// The actual flow has one initial resume discovery and exactly one following
/// Tor restoration. A failed snapshot consumes that attempt and poisons the
/// gate; neither a probe nor a partial-state role receives the repeat path.
fn complete_discovery_attempt<T>(
    state: &mut DiscoveryState,
    complete: bool,
    probe: bool,
    repeat_started: &mut bool,
    body: &[u8],
    action: impl FnOnce(bool) -> Result<T>,
) -> Result<T> {
    l::need(complete && body.is_empty())?;
    let repeated = match *state {
        DiscoveryState::Pending => false,
        DiscoveryState::Ready if !probe && !*repeat_started => {
            *repeat_started = true;
            true
        }
        _ => return Err(Error::Denied),
    };
    *state = DiscoveryState::Failed;
    let response = action(repeated)?;
    *state = DiscoveryState::Ready;
    Ok(response)
}
fn fresh_repeat_discovery_evidence(parent: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let root = parent.join("repeat-discovery");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| Error::StorageUnavailable)?;
    pndr_mailbox::private_root(&root)?;
    File::open(parent)
        .map_err(|_| Error::StorageUnavailable)?
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)?;
    Ok(root)
}

pub(super) fn dispatch(
    driver: &mut Driver,
    gate: &mut RetainedPostBootstrap,
    op: u8,
    body: &[u8],
) -> Result<Vec<u8>> {
    if op == 32 && gate.rescue.as_ref().is_some_and(|cache| cache.complete) {
        let cache = gate.rescue.as_ref().ok_or(Error::Denied)?;
        let mut repeated = cache.repeat_discovery_started;
        let result = complete_discovery_attempt(
            &mut gate.state,
            cache.complete,
            cache.probe.is_some(),
            &mut repeated,
            body,
            |repeat| {
                let started = Instant::now();
                let deadline = cache
                    .probe
                    .as_ref()
                    .map(|probe| probe.deadline.min(started + probe.gate_budget));
                // The existing local_request absolute handler deadline remains
                // active for role21. Probe22 may only shorten its own parent.
                let _scope = deadline.map(l::s23_request_scope);
                let repeat_root;
                let evidence = if repeat {
                    // Exclusive creation: never overwrite the first snapshot,
                    // a prior repeat, or a previously failed repeat's evidence.
                    repeat_root = fresh_repeat_discovery_evidence(&driver.child_receipt_root)?;
                    repeat_root.as_path()
                } else {
                    driver.child_receipt_root.as_path()
                };
                let observed =
                    readonly_snapshot(&driver.sender, &driver.recipient, cache, evidence);
                if cache.probe.is_some() || repeat {
                    phase_result(evidence, "discovery", started, &observed)?;
                }
                let observed = observed?;
                let response = discovery_response(cache, &observed, driver.sender.pair.capacity)?;
                if repeat {
                    l::write(&evidence.join("response"), &response)?;
                    l::write(
                        &evidence.join("complete"),
                        b"S23_RESCUE_COMPLETE_REPEAT_DISCOVERY_PASS\n",
                    )?;
                } else {
                    driver.native_upload = cache.native.clone();
                    driver.native_copies = cache.copies.clone();
                    driver.upload = Some(cache.delivery.clone());
                    driver.publication_serial = 1;
                }
                Ok(response)
            },
        );
        gate.rescue
            .as_mut()
            .ok_or(Error::Denied)?
            .repeat_discovery_started = repeated;
        return result;
    }
    if gate.state == DiscoveryState::Pending {
        l::need(op == 32 && body.is_empty())?;
        gate.state = DiscoveryState::Failed;
        let cache = gate.rescue.as_ref().ok_or(Error::Denied)?;
        readonly_gate(
            &driver.sender,
            &driver.recipient,
            cache,
            &driver.child_receipt_root,
        )?;
        // Existing terminal synchronization is admitted only after the full
        // read-only inventory gate. It cannot propose another publication.
        let response = s19::discover(driver)?;
        check_bootstrap_discovery(gate, driver, &response)?;
        driver.native_upload = cache.native.clone();
        driver.native_copies = cache.copies.clone();
        driver.upload = Some(std::array::from_fn(|_| empty()));
        gate.state = DiscoveryState::Ready;
        return Ok(response);
    }
    l::need(gate.state == DiscoveryState::Ready)?;
    if gate
        .rescue
        .as_ref()
        .is_some_and(|cache| cache.probe.is_some())
    {
        return match op {
            24 => driver.handle(op, body),
            21 => probe_refresh(driver, gate.rescue.as_mut().ok_or(Error::Denied)?, body),
            _ => Err(Error::Denied),
        };
    }
    match op {
        18 | 32 | 33 | 25..=29 => Err(Error::Denied),
        34 if !gate.rescue.as_ref().ok_or(Error::Denied)?.complete => {
            let cache = gate.rescue.as_mut().ok_or(Error::Denied)?;
            l::need(!cache.upload_dispatched)?;
            cache.check_frozen(driver.sender.work.parent().ok_or(Error::Denied)?)?;
            check_upload(body, cache)?;
            cache.upload_dispatched = true;
            gate.state = DiscoveryState::Failed;
            driver.upload_objects(body)?;
            gate.state = DiscoveryState::Ready;
            Ok(UPLOAD_ACK.to_vec())
        }
        _ if post_bootstrap_operation_allowed(gate.state, op, body) => driver.handle(op, body),
        _ => Err(Error::Denied),
    }
}

fn phase_result<T>(root: &Path, name: &str, started: Instant, result: &Result<T>) -> Result<()> {
    let (status, class) = match result {
        Ok(_) => ("PASS", 0),
        Err(error) => ("FAIL", *error as u8),
    };
    l::write(
        &root.join(format!("{name}.result")),
        format!(
            "{status} fixed_class={class} elapsed_ms={}\n",
            started.elapsed().as_millis()
        )
        .as_bytes(),
    )
}
fn evidence_denominators(
    raw: &[u8],
    challenges: &[u8],
    driver: &Driver,
    delivery: &[Upload; 4],
    native: &[Upload; 2],
) -> Result<(usize, usize)> {
    l::need(challenges.len() == 128)?;
    let mut reader = l::Cursor::new(raw);
    reader.tag(b"PNDRS17CV\x01")?;
    l::need(reader.blob(4096)? == checked(driver.sender.pair.encode())?.as_slice())?;
    let mut objects = 0;
    let mut bytes = 0;
    for index in 0..4 {
        l::need(reader.byte()? == (index % 2) as u8)?;
        let catalog = if index % 2 == 0 {
            &driver.recipient.services[index / 2].catalog
        } else {
            &driver.sender.services[index / 2].catalog
        };
        let mut expected_enrollment = Vec::new();
        enrollment(
            &mut expected_enrollment,
            catalog,
            driver.declared_domain(index / 2),
        )?;
        l::need(reader.take(expected_enrollment.len())? == expected_enrollment.as_slice())?;
        let query: p::Id = reader.array()?;
        l::need(query.as_slice() == &challenges[index * 32..index * 32 + 32])?;
        let head = reader.blob(c::HEAD_LEN)?;
        let events = u16::from_be_bytes(reader.array()?) as usize;
        l::need(events <= 256)?;
        let mut retained = Vec::new();
        for _ in 0..events {
            retained.push(reader.blob(c::MAX_EVENT)?.to_vec());
        }
        let prefix = c::Verifier::from_retained_events(
            catalog.clone(),
            head,
            query,
            &retained,
            &driver.sender.m,
        )
        .map_err(|_| Error::Denied)?;
        complete_event_history(
            prefix.count(),
            prefix.objects().len(),
            prefix.retained_sets().len(),
            prefix.renewal_count(),
        )?;
        exact_inventory(
            &prefix,
            &delivery[index],
            if index % 2 == 1 {
                Some(&native[index / 2])
            } else {
                None
            },
            None,
        )?;
        let mut upload = delivery[index].clone();
        if index % 2 == 1 {
            upload.members.extend(native[index / 2].members.clone());
            upload.receipts.extend(native[index / 2].receipts.clone());
        }
        let sets = reader.byte()? as usize;
        l::need(sets == upload.receipts.len())?;
        for (expected, protected) in &upload.receipts {
            l::need(
                reader.blob(a::MAX_PROTECTED)? == expected.as_slice()
                    && reader.blob(a::MAX_PROTECTED)? == protected.as_slice(),
            )?;
        }
        let members = reader.byte()? as usize;
        l::need(members == upload.members.len())?;
        for member in &upload.members {
            l::need(reader.take(140)? == encode_association(member))?;
            let payload = reader.blob(65536)?;
            l::need(
                payload.len() == member.length as usize
                    && p::hash(payload, &driver.sender.m) == member.digest,
            )?;
            bytes += payload.len();
            objects += 1;
        }
    }
    reader.end()?;
    Ok((objects, bytes))
}
fn append_challenges(seen: &mut Vec<p::Id>, body: &[u8]) -> Result<()> {
    l::need(body.len() == 128)?;
    for raw in body.chunks_exact(32) {
        let challenge: p::Id = raw.try_into().map_err(|_| Error::Invalid)?;
        l::need(challenge != [0; 32] && !seen.contains(&challenge))?;
        seen.push(challenge);
    }
    Ok(())
}
fn probe_refresh(driver: &mut Driver, cache: &mut Cache, body: &[u8]) -> Result<Vec<u8>> {
    let started = Instant::now();
    let expected_objects = 12 + cache.copies.len() * 2;
    let expected_bytes = cache
        .manifest
        .delivery
        .iter()
        .map(|object| object.length as usize)
        .sum::<usize>()
        * 2
        + cache
            .copies
            .iter()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>()
            * 2;
    let probe = cache.probe.as_mut().ok_or(Error::Denied)?;
    let index = probe.requests.len();
    l::need(index < 2 && !probe.failed)?;
    probe.failed = true;
    let name = ["first-refresh", "second-refresh"][index];
    // Retain the actual wallet-generated challenge request before validation.
    l::write(
        &driver.child_receipt_root.join(format!("{name}.request")),
        body,
    )?;
    let result = (|| {
        append_challenges(&mut probe.challenges, body)?;
        let deadline = probe.deadline.min(started + probe.refresh_budgets[index]);
        l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
        let _scope = l::s23_request_scope(deadline);
        let raw = driver.handle(21, body)?;
        l::write(
            &driver.child_receipt_root.join(format!("{name}.response")),
            &raw,
        )?;
        let observed = evidence_denominators(&raw, body, driver, &cache.delivery, &cache.native)?;
        l::need(
            observed == (expected_objects, expected_bytes)
                && !STOP.load(Ordering::SeqCst)
                && Instant::now() < deadline,
        )?;
        probe.requests.push(p::hash(body, &driver.sender.m));
        probe.responses.push(p::hash(&raw, &driver.sender.m));
        probe.denominators.push(observed);
        probe.failed = false;
        Ok(raw)
    })();
    phase_result(&driver.child_receipt_root, name, started, &result)?;
    result
}

fn complete_probe_paths_allowed(output: &Path, socket: &Path) -> bool {
    [
        (
            "rescue-01/control/rescue-provider-probe-02",
            "rescue-01/j2/c.sock",
        ),
        (
            "rescue-01/control/rescue-provider-probe-03",
            "rescue-01/j3/c.sock",
        ),
    ]
    .iter()
    .any(|(output_suffix, socket_suffix)| {
        output.as_os_str() == Path::new(l::PRIVATE_S23).join(output_suffix).as_os_str()
            && socket.as_os_str() == Path::new(l::PRIVATE_S23).join(socket_suffix).as_os_str()
            && socket.as_os_str().len() <= 100
    })
}

/// Role22 is a finite read-only server for the actual wallet verifier. Its
/// owner-worker fd is inert and no provider Store or signing history is opened.
/// The wallet must separately verify both returned challenged protections.
pub(super) fn complete_probe(reader: &mut l::Cursor<'_>) -> Result<()> {
    let root = reader.path()?;
    selected_root(&root)?;
    let opened = reader.path()?;
    l::need(
        opened
            == Path::new(l::PRIVATE_S23)
                .join("rescue-01/control/rescue-provider-retained-02/original-opened"),
    )?;
    let opened_hash: p::Id = reader.array()?;
    let clock = reader.path()?;
    l::need(clock == root.parent().ok_or(Error::Denied)?.join("clock"))?;
    let plan = Plan::parse_complete(reader, true)?;
    let output = reader.path()?;
    let socket = reader.path()?;
    l::need(complete_probe_paths_allowed(&output, &socket))?;
    let total_ms = u32::from_be_bytes(reader.array()?);
    let budgets = [
        u32::from_be_bytes(reader.array()?),
        u32::from_be_bytes(reader.array()?),
        u32::from_be_bytes(reader.array()?),
    ];
    reader.end()?;
    l::need(
        (1..=1800000).contains(&total_ms)
            && budgets.iter().all(|budget| (1..=600000).contains(budget))
            && budgets.iter().map(|budget| u64::from(*budget)).sum::<u64>() <= u64::from(total_ms),
    )?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(total_ms));
    pndr_mailbox::private_root(&output)?;
    l::need(retained_directory_entries(&output, 0)?.is_empty())?;
    let raw = retained_evidence_file(&opened, b::MAX_BYTES, None)?;
    let metrics = Metrics::default();
    l::need(
        p::hash(&raw, &metrics) == opened_hash
            && retained_evidence_file(&clock, 8, None)?.as_slice() == 100u64.to_be_bytes(),
    )?;
    let bootstrap = b::Bootstrap::decode(&raw)?;
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let mut senders = Vec::new();
    let mut recipients = Vec::new();
    let mut domains = [[0; 32]; 2];
    let mut namespace_hashes = Vec::new();
    for domain in 0..2 {
        domains[domain] = kit.array()?;
        let sender = s19::load_sender(&mut kit, &pair, domain, &metrics)?;
        let recipient = s19::load_recipient(&mut kit, &recipient_pair, domain, &metrics)?;
        l::need(
            sender.writer.is_none()
                && sender.endpoint == root.join(format!("g{}/m.sock", domain * 2))
                && recipient.endpoint == root.join(format!("g{}/m.sock", domain * 2 + 1)),
        )?;
        namespace_hashes.extend([
            *sender.catalog.config_digest(),
            *recipient.catalog.config_digest(),
        ]);
        senders.push(sender);
        recipients.push(recipient);
    }
    kit.end()?;
    l::need(domains[0] != domains[1])?;
    let mut gateway_hashes = Vec::new();
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        let raw = retained_evidence_file(
            &root.join(format!("gateway-{slot}.config")),
            b::MAX_CONFIG,
            None,
        )?;
        l::need(
            raw.as_slice() == config.encode().map_err(|_| Error::Denied)?.as_slice()
                && config.listen_socket == root.join(format!("g{slot}/m.sock")),
        )?;
        let (start, end) = config.route_validity().map_err(|_| Error::Denied)?;
        remaining_authority(start, end, time()?, u64::from(total_ms).div_ceil(1000) + 60)?;
        gateway_hashes.push(p::hash(&raw, &metrics));
    }
    inspect_original_funding(&root, &bootstrap)?;
    complete_layout(&root, true)?;
    let mut cache = inspect(
        &root,
        &plan,
        &pair,
        &root.join("send/native-1"),
        [&senders[0], &senders[1]],
        [&recipients[0], &recipients[1]],
    )?;
    cache.check_inspection(&plan)?;
    cache.probe = Some(ProbeState {
        deadline,
        gate_budget: Duration::from_millis(u64::from(budgets[0])),
        refresh_budgets: [
            Duration::from_millis(u64::from(budgets[1])),
            Duration::from_millis(u64::from(budgets[2])),
        ],
        challenges: vec![],
        requests: vec![],
        responses: vec![],
        denominators: vec![],
        failed: false,
    });
    let sender = coordinator(
        pair,
        senders.try_into().map_err(|_| Error::Invalid)?,
        root.join("send"),
        PathBuf::new(),
        clock.clone(),
    );
    let recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        recipients.try_into().map_err(|_| Error::Invalid)?,
        root.join("recv"),
        clock.clone(),
        true,
    )?;
    let mut gate = retained_bootstrap(
        &sender.pair,
        &root.join("send/native-1"),
        &retained_evidence_file(&root.join("writer-context"), 40, None)?,
    )?;
    gate.version = RetainedVersion::RescueComplete;
    gate.rescue = Some(cache);
    let mut post_bootstrap = Some(gate);
    let mut driver = Driver {
        sender,
        recipient,
        domains,
        children: vec![],
        child_receipt_root: output.clone(),
        upload: None,
        draft: None,
        owner_backend: PathBuf::new(),
        owner_worker: File::open("/dev/null").map_err(|_| Error::StorageUnavailable)?,
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| empty()),
        native_copies: vec![],
        evidence_fault: controls::EvidenceFault::None,
        same_failure_domain: false,
        lose_escape_ack: false,
        omit_reply: false,
        upload_domains: 3,
        skip_upload: None,
    };
    with_owned_probe_listener(&socket, |listener, socket_parent| {
        // Every fallible setup action after ownership is recorded shares the
        // same cleanup boundary as request handling and evidence persistence.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        socket_parent
            .sync_all()
            .map_err(|_| Error::PersistenceUncertain)?;
        l::write(
            &output.join("ready"),
            b"S23_RESCUE_COMPLETE_PROTECTION_PROBE_READY\n",
        )?;
        loop {
            l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
            match listener.accept() {
                Ok((mut stream, _)) => local_request(
                    &mut stream,
                    &mut driver,
                    false,
                    false,
                    &mut post_bootstrap,
                    deadline,
                )?,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => return Err(Error::StorageUnavailable),
            }
            let cache = post_bootstrap
                .as_ref()
                .and_then(|gate| gate.rescue.as_ref())
                .ok_or(Error::Denied)?;
            let probe = cache.probe.as_ref().ok_or(Error::Denied)?;
            l::need(
                !probe.failed
                    && post_bootstrap.as_ref().ok_or(Error::Denied)?.state
                        != DiscoveryState::Failed,
            )?;
            if probe.responses.len() == 2 {
                break;
            }
        }
        let cache = post_bootstrap
            .as_ref()
            .and_then(|gate| gate.rescue.as_ref())
            .ok_or(Error::Denied)?;
        cache.check_frozen(&root)?;
        let probe = cache.probe.as_ref().ok_or(Error::Denied)?;
        l::need(
            probe.challenges.len() == 8
                && probe.denominators.len() == 2
                && probe.denominators[0] == probe.denominators[1],
        )?;
        inspect_original_funding(&root, &bootstrap)?;
        for (slot, expected) in gateway_hashes.iter().enumerate() {
            l::need(
                p::hash(
                    &retained_evidence_file(
                        &root.join(format!("gateway-{slot}.config")),
                        b::MAX_CONFIG,
                        None,
                    )?,
                    &metrics,
                ) == *expected,
            )?;
        }
        let hashes = |values: &[p::Id]| {
            values
                .iter()
                .map(|hash| format!("\"{}\"", hex_id(hash)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let complete = plan.complete.as_ref().ok_or(Error::Denied)?;
        let (objects, bytes) = probe.denominators[0];
        let receipt = format!(
            concat!(
                "{{\"schema\":\"cec-pndr-s23-complete-provider-probe-v1\",\"status\":\"PASS\",",
                "\"provider_domains\":2,\"namespaces\":4,\"delivery_objects\":12,\"delivery_protected_sets\":4,",
                "\"objects_per_refresh\":{},\"bytes_per_refresh\":{},\"fresh_refreshes\":2,\"fresh_challenges\":8,\"distinct_challenges\":8,",
                "\"upload_requests\":0,\"application_mutations\":0,\"wallet_mutations\":0,\"signing_store_opened\":false,\"owner_worker_invocations\":0,",
                "\"upload_manifest_sha256\":\"{}\",\"inventory_sha256\":\"{}\",\"original_inventory_sha256\":\"{}\",\"discovery_sha256\":\"{}\",\"opened_sha256\":\"{}\",",
                "\"gateway_config_sha256\":[{}],\"namespace_config_sha256\":[{}],\"refresh_request_sha256\":[{}],\"refresh_response_sha256\":[{}]}}\n"
            ),
            objects,
            bytes,
            hex_id(&plan.manifest_hash),
            hex_id(&plan.inspection_hash.ok_or(Error::Denied)?),
            hex_id(&complete.original_inventory_hash),
            hex_id(&complete.discovery_hash),
            hex_id(&opened_hash),
            hashes(&gateway_hashes),
            hashes(&namespace_hashes),
            hashes(&probe.requests),
            hashes(&probe.responses)
        );
        l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
        l::write(&output.join("receipt.json"), receipt.as_bytes())?;
        l::write(
            &output.join("complete"),
            b"S23_RESCUE_COMPLETE_PROTECTION_PROBE_PASS\n",
        )?;
        println!("S23_RESCUE_COMPLETE_PROTECTION_PROBE_PASS");
        Ok(())
    })
}

fn with_owned_probe_listener<T>(
    socket: &Path,
    action: impl FnOnce(&UnixListener, &File) -> Result<T>,
) -> Result<T> {
    let socket_parent = pndr_mailbox::private_root(socket.parent().ok_or(Error::Denied)?)?;
    l::need(
        matches!(std::fs::symlink_metadata(socket),Err(error) if error.kind()==std::io::ErrorKind::NotFound),
    )?;
    let listener = UnixListener::bind(socket).map_err(|_| Error::StorageUnavailable)?;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let owned = std::fs::symlink_metadata(socket).map_err(|_| Error::StorageUnavailable)?;
    let result = action(&listener, &socket_parent);
    drop(listener);
    let current = std::fs::symlink_metadata(socket).map_err(|_| Error::StorageUnavailable)?;
    l::need(
        current.file_type().is_socket()
            && current.dev() == owned.dev()
            && current.ino() == owned.ino(),
    )?;
    std::fs::remove_file(socket).map_err(|_| Error::StorageUnavailable)?;
    socket_parent
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)?;
    result
}

/// Pre-debit probe shares the exact serving gate, using only the already opened
/// original context. No owner helper, Store or publication mutation is present.
pub(super) fn probe(reader: &mut l::Cursor<'_>) -> Result<()> {
    let root = reader.path()?;
    selected_root(&root)?;
    let opened = reader.path()?;
    l::need(
        opened
            == Path::new(l::PRIVATE_S23)
                .join("rescue-01/control/rescue-provider-retained-01/original-opened"),
    )?;
    let opened_hash: p::Id = reader.array()?;
    let clock = reader.path()?;
    l::need(clock == root.parent().ok_or(Error::Denied)?.join("clock"))?;
    let plan = Plan::parse(reader, true)?;
    let output = reader.path()?;
    l::need(
        output == Path::new(l::PRIVATE_S23).join("rescue-01/control/rescue-provider-probe-01"),
    )?;
    let remaining_ms = u32::from_be_bytes(reader.array()?);
    reader.end()?;
    l::need((1..=600000).contains(&remaining_ms))?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(remaining_ms));
    pndr_mailbox::private_root(&output)?;
    l::need(retained_directory_entries(&output, 0)?.is_empty())?;
    let raw = retained_evidence_file(&opened, b::MAX_BYTES, None)?;
    let metrics = Metrics::default();
    l::need(
        p::hash(&raw, &metrics) == opened_hash
            && retained_evidence_file(&clock, 8, None)?.as_slice() == 100u64.to_be_bytes(),
    )?;
    let bootstrap = b::Bootstrap::decode(&raw)?;
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let mut senders = Vec::new();
    let mut recipients = Vec::new();
    let mut gateway_hashes = Vec::new();
    let mut namespace_hashes = Vec::new();
    for domain in 0..2 {
        kit.array::<32>()?;
        let sender = s19::load_sender(&mut kit, &pair, domain, &metrics)?;
        let recipient = s19::load_recipient(&mut kit, &recipient_pair, domain, &metrics)?;
        l::need(
            sender.writer.is_none()
                && sender.endpoint == root.join(format!("g{}/m.sock", domain * 2))
                && recipient.endpoint == root.join(format!("g{}/m.sock", domain * 2 + 1)),
        )?;
        namespace_hashes.push(*sender.catalog.config_digest());
        namespace_hashes.push(*recipient.catalog.config_digest());
        senders.push(sender);
        recipients.push(recipient);
    }
    kit.end()?;
    let now = time()?;
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        let raw = retained_evidence_file(
            &root.join(format!("gateway-{slot}.config")),
            b::MAX_CONFIG,
            None,
        )?;
        l::need(
            raw.as_slice() == config.encode().map_err(|_| Error::Denied)?.as_slice()
                && config.listen_socket == root.join(format!("g{slot}/m.sock")),
        )?;
        let (start, end) = config.route_validity().map_err(|_| Error::Denied)?;
        remaining_authority(start, end, now, (u64::from(remaining_ms) + 999) / 1000 + 60)?;
        gateway_hashes.push(p::hash(&raw, &metrics));
    }
    inspect_original_funding(&root, &bootstrap)?;
    layout(&root, true)?;
    let cache = inspect(
        &root,
        &plan,
        &pair,
        &root.join("send/native-1"),
        [&senders[0], &senders[1]],
        [&recipients[0], &recipients[1]],
    )?;
    cache.check_inspection(&plan)?;
    let sender = coordinator(
        pair,
        senders.try_into().map_err(|_| Error::Invalid)?,
        root.join("send"),
        PathBuf::new(),
        clock.clone(),
    );
    let recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        recipients.try_into().map_err(|_| Error::Invalid)?,
        root.join("recv"),
        clock.clone(),
        true,
    )?;
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    let observed = {
        let _scope = l::s23_request_scope(deadline);
        readonly_gate(&sender, &recipient, &cache, &output)
    };
    l::write(
        &output.join("probe.result"),
        if observed.is_ok() {
            b"PASS\n"
        } else {
            b"FAIL\n"
        },
    )?;
    let (objects, bytes) = observed?;
    for (slot, expected) in gateway_hashes.iter().enumerate() {
        l::need(
            p::hash(
                &retained_evidence_file(
                    &root.join(format!("gateway-{slot}.config")),
                    b::MAX_CONFIG,
                    None,
                )?,
                &metrics,
            ) == *expected,
        )?;
    }
    inspect_original_funding(&root, &bootstrap)?;
    l::need(
        !STOP.load(Ordering::SeqCst)
            && Instant::now() < deadline
            && retained_evidence_file(&clock, 8, None)?.as_slice() == 100u64.to_be_bytes(),
    )?;
    let hashes = |values: &[p::Id]| {
        values
            .iter()
            .map(|hash| format!("\"{}\"", hex_id(hash)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let result = format!(
        concat!(
            "{{\"schema\":\"cec-pndr-s23-rescue-provider-probe-v1\",\"status\":\"PASS\",",
            "\"provider_domains\":2,\"namespaces\":4,\"delivery_objects\":12,\"delivery_protected_sets\":3,",
            "\"fourth_delivery_set_absent\":true,\"objects_read\":{},\"bytes_read\":{},",
            "\"application_mutations\":0,\"wallet_mutations\":0,\"signing_store_opened\":false,",
            "\"upload_manifest_sha256\":\"{}\",\"inventory_sha256\":\"{}\",\"opened_sha256\":\"{}\",",
            "\"gateway_config_sha256\":[{}],\"namespace_config_sha256\":[{}]}}\n"
        ),
        objects,
        bytes,
        hex_id(&plan.manifest_hash),
        hex_id(&plan.inspection_hash.ok_or(Error::Denied)?),
        hex_id(&opened_hash),
        hashes(&gateway_hashes),
        hashes(&namespace_hashes)
    );
    l::write(&output.join("receipt.json"), result.as_bytes())?;
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    l::write(
        &output.join("complete"),
        b"S23_RESCUE_RETAINED_UPLOAD_PROBE_PASS\n",
    )?;
    println!("S23_RESCUE_RETAINED_UPLOAD_PROBE_PASS");
    Ok(())
}

#[cfg(test)]
mod rescue_complete_protection_tests {
    use super::*;

    #[test]
    fn complete_serving_discovery_admits_only_initial_and_one_readonly_repeat() {
        let mut state = DiscoveryState::Pending;
        let mut repeated = false;
        let mut observations = vec![];
        for expected in [false, true] {
            let response =
                complete_discovery_attempt(&mut state, true, false, &mut repeated, &[], |repeat| {
                    observations.push(repeat);
                    Ok(vec![u8::from(repeat)])
                })
                .unwrap();
            assert_eq!(response, [u8::from(expected)]);
            assert!(state == DiscoveryState::Ready);
        }
        assert_eq!(observations, [false, true]);
        assert!(repeated);
        assert!(
            complete_discovery_attempt(
                &mut state,
                true,
                false,
                &mut repeated,
                &[],
                |_| -> Result<()> { panic!("third discovery must not read providers") }
            )
            .is_err()
        );
        let mut probe_state = DiscoveryState::Pending;
        let mut probe_repeat = false;
        complete_discovery_attempt(
            &mut probe_state,
            true,
            true,
            &mut probe_repeat,
            &[],
            |repeat| {
                assert!(!repeat);
                Ok(())
            },
        )
        .unwrap();
        assert!(probe_state == DiscoveryState::Ready && !probe_repeat);
        assert!(
            complete_discovery_attempt(
                &mut probe_state,
                true,
                true,
                &mut probe_repeat,
                &[],
                |_| -> Result<()> { panic!("probe permits only its initial discovery") }
            )
            .is_err()
        );
        for (complete, probe, initial, body) in [
            (true, true, DiscoveryState::Ready, vec![]),
            (false, false, DiscoveryState::Ready, vec![]),
            (true, false, DiscoveryState::Ready, vec![1]),
            (true, false, DiscoveryState::Pending, vec![1]),
        ] {
            let mut state = initial;
            let mut repeated = false;
            assert!(
                complete_discovery_attempt(
                    &mut state,
                    complete,
                    probe,
                    &mut repeated,
                    &body,
                    |_| -> Result<()> { panic!("refused discovery must not read providers") }
                )
                .is_err()
            );
        }
    }

    #[test]
    fn failed_complete_repeat_is_consumed_and_cannot_reopen_the_gate() {
        let mut state = DiscoveryState::Ready;
        let mut repeated = false;
        let response: Result<()> =
            complete_discovery_attempt(&mut state, true, false, &mut repeated, &[], |repeat| {
                assert!(repeat);
                Err(Error::StorageUnavailable)
            });
        assert_eq!(response, Err(Error::StorageUnavailable));
        assert!(repeated && state == DiscoveryState::Failed);
        assert!(
            complete_discovery_attempt(
                &mut state,
                true,
                false,
                &mut repeated,
                &[],
                |_| -> Result<()> { panic!("failed repeated snapshot cannot be replayed") }
            )
            .is_err()
        );
    }

    #[test]
    fn repeat_discovery_evidence_is_fresh_and_never_overwrites_the_initial_snapshot() {
        let parent = std::env::temp_dir().join(format!(
            "s23-repeat-discovery-{}-{}",
            std::process::id(),
            hex_id(&l::random().unwrap())
        ));
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let original = parent.join("current-0.raw");
        std::fs::write(&original, b"first-authenticated-snapshot").unwrap();
        let root = fresh_repeat_discovery_evidence(&parent).unwrap();
        assert_eq!(root, parent.join("repeat-discovery"));
        let retained = root.join("current-0.raw");
        std::fs::write(&retained, b"second-authenticated-snapshot").unwrap();
        assert!(fresh_repeat_discovery_evidence(&parent).is_err());
        assert_eq!(
            std::fs::read(&original).unwrap(),
            b"first-authenticated-snapshot"
        );
        assert_eq!(
            std::fs::read(&retained).unwrap(),
            b"second-authenticated-snapshot"
        );
        std::fs::remove_file(retained).unwrap();
        std::fs::remove_dir(root).unwrap();
        std::fs::remove_file(original).unwrap();
        std::fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn complete_probe_paths_require_exact_paired_generations() {
        let root = Path::new(l::PRIVATE_S23);
        let output_two = root.join("rescue-01/control/rescue-provider-probe-02");
        let output_three = root.join("rescue-01/control/rescue-provider-probe-03");
        let socket_two = root.join("rescue-01/j2/c.sock");
        let socket_three = root.join("rescue-01/j3/c.sock");
        assert!(complete_probe_paths_allowed(&output_two, &socket_two));
        assert!(complete_probe_paths_allowed(&output_three, &socket_three));
        for (output, socket) in [
            (output_two.clone(), socket_three.clone()),
            (output_three.clone(), socket_two.clone()),
            (
                root.join("rescue-01/control/rescue-provider-probe-04"),
                socket_three.clone(),
            ),
            (output_three.clone(), root.join("rescue-01/j4/c.sock")),
            (output_three.join("."), socket_three.clone()),
            (output_three.clone(), root.join("rescue-01/j3/./c.sock")),
            (output_three.clone(), root.join("rescue-01/j3/../j3/c.sock")),
            (
                PathBuf::from(format!(
                    "{}//rescue-01/control/rescue-provider-probe-03",
                    l::PRIVATE_S23
                )),
                socket_three.clone(),
            ),
            (
                output_three.clone(),
                PathBuf::from(format!("{}//rescue-01/j3/c.sock", l::PRIVATE_S23)),
            ),
            (
                root.join("rescue-02/control/rescue-provider-probe-03"),
                socket_three.clone(),
            ),
            (output_three.clone(), root.join("rescue-02/j3/c.sock")),
        ] {
            assert!(!complete_probe_paths_allowed(&output, &socket));
        }
    }

    #[test]
    fn failed_postbind_setup_removes_only_the_owned_probe_socket() {
        let root = std::env::temp_dir().join(format!(
            "s23-probe-cleanup-{}-{}",
            std::process::id(),
            hex_id(&l::random().unwrap())
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("p.sock");
        let result: Result<()> = with_owned_probe_listener(&socket, |listener, _| {
            listener.set_nonblocking(true).unwrap();
            // A setup/evidence failure occurs before the accept loop starts.
            Err(Error::StorageUnavailable)
        });
        assert_eq!(result, Err(Error::StorageUnavailable));
        assert!(
            matches!(std::fs::symlink_metadata(&socket),Err(error) if error.kind()==std::io::ErrorKind::NotFound)
        );
        let mut replacement = None;
        let result: Result<()> = with_owned_probe_listener(&socket, |_, _| {
            std::fs::remove_file(&socket).unwrap();
            replacement = Some(UnixListener::bind(&socket).unwrap());
            Err(Error::StorageUnavailable)
        });
        assert!(result.is_err());
        use std::os::unix::fs::FileTypeExt;
        assert!(
            std::fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        drop(replacement);
        std::fs::remove_file(&socket).unwrap();
        std::fs::remove_dir(&root).unwrap();
    }

    fn inventory_fixture() -> (Vec<u8>, Vec<(PathBuf, usize, p::Id)>, PathBuf, PathBuf) {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let discovery = root
            .join("send")
            .join(format!("discovery-{}", "a".repeat(64)));
        let mut prior = b"PNDRS23CACHE\x01".to_vec();
        prior.extend([17; 32]);
        let mut files = Vec::new();
        for scope in 0..2 {
            let dir = root
                .join(if scope == 0 { "recv" } else { "send" })
                .join("admitted-delivery");
            for (index, name) in names(scope).into_iter().enumerate() {
                let path = dir.join(name);
                let hash = [1 + (scope * 26 + index) as u8; 32];
                path_blob(&mut prior, &path).unwrap();
                prior.extend(hash);
                files.push((path, 865, hash));
            }
        }
        assert_eq!(files.len(), 50);
        for path in [
            root.join("send/admitted-delivery/expected-1-0"),
            root.join("send/admitted-delivery/protected-1-0"),
            root.join("send/native-1/intent"),
            original_inventory_path(),
            discovery.join("intent-0"),
        ] {
            files.push((path, 865, [99; 32]));
        }
        (prior, files, root, discovery)
    }

    #[test]
    fn completed_inventory_retains_all_fifty_original_hashes_and_only_adds_original_pair() {
        let (prior, files, root, discovery) = inventory_fixture();
        assert!(original_files_unchanged(&prior, &files, &root, &discovery, [17; 32]).is_ok());
        let mut changed = files.clone();
        changed[17].2 = [88; 32];
        assert!(original_files_unchanged(&prior, &changed, &root, &discovery, [17; 32]).is_err());
        let mut missing = files.clone();
        missing.remove(4);
        assert!(original_files_unchanged(&prior, &missing, &root, &discovery, [17; 32]).is_err());
        let mut extra = files.clone();
        extra.push((
            root.join("send/admitted-delivery/request-1-03"),
            32,
            [7; 32],
        ));
        assert!(original_files_unchanged(&prior, &extra, &root, &discovery, [17; 32]).is_err());
        assert!(original_files_unchanged(&prior, &files, &root, &discovery, [18; 32]).is_err());
        let mut duplicate = prior;
        path_blob(&mut duplicate, &files[0].0).unwrap();
        duplicate.extend(files[0].2);
        assert!(original_files_unchanged(&duplicate, &files, &root, &discovery, [17; 32]).is_err());
        assert_eq!(names_for(0, true).len() + names_for(1, true).len(), 52);
        assert!(names_for(1, true).contains(&std::ffi::OsString::from("expected-1-0")));
        assert!(names_for(1, true).contains(&std::ffi::OsString::from("protected-1-0")));
    }

    #[test]
    fn complete_history_rejects_hidden_extra_or_renewal_events() {
        assert!(complete_event_history(24, 20, 4, 0).is_ok());
        assert!(complete_event_history(4, 3, 1, 0).is_ok());
        for (count, objects, sets, renewals) in [
            (25, 20, 4, 0),
            (24, 20, 4, 1),
            (23, 20, 4, 0),
            (24, 19, 4, 0),
            (24, 20, 3, 0),
        ] {
            assert!(complete_event_history(count, objects, sets, renewals).is_err());
        }
    }

    #[test]
    fn two_actual_refresh_requests_require_eight_distinct_nonzero_challenges() {
        let first = (1..=4u8).flat_map(|value| [value; 32]).collect::<Vec<_>>();
        let second = (5..=8u8).flat_map(|value| [value; 32]).collect::<Vec<_>>();
        let mut seen = vec![];
        append_challenges(&mut seen, &first).unwrap();
        append_challenges(&mut seen, &second).unwrap();
        assert_eq!(seen.len(), 8);
        assert!(append_challenges(&mut seen, &first).is_err());
        let mut duplicated = second.clone();
        duplicated[32..64].copy_from_slice(&second[..32]);
        assert!(append_challenges(&mut vec![], &duplicated).is_err());
        let mut zero = second;
        zero[..32].fill(0);
        assert!(append_challenges(&mut vec![], &zero).is_err());
        assert!(append_challenges(&mut vec![], &first[..127]).is_err());
    }
}

#[cfg(test)]
mod rescue_partial_upload_tests {
    use super::*;

    fn body_fixture() -> (Cache, Vec<u8>) {
        let payloads = (1..=6u8)
            .map(|value| vec![value; value as usize])
            .collect::<Vec<_>>();
        let delivery = payloads
            .iter()
            .enumerate()
            .map(|(index, bytes)| Object {
                scope: (index / 3) as u8,
                slot: (index % 3) as u8,
                role: (index % 3) as u8,
                length: bytes.len() as u32,
                sha256: p::hash(bytes, &Metrics::default()),
            })
            .collect();
        let copies = vec![(0, vec![7; 3]), (1, vec![8; 4]), (2, vec![9; 5])];
        let mut body = vec![9];
        for (index, bytes) in payloads.iter().enumerate() {
            body.extend([(index / 3) as u8, (index % 3) as u8]);
            l::blob(&mut body, bytes).unwrap();
        }
        for (index, (_, bytes)) in copies.iter().enumerate() {
            body.extend([1, 3 + index as u8]);
            l::blob(&mut body, bytes).unwrap();
        }
        (
            Cache {
                manifest: Manifest {
                    pin_sha256: [0; 32],
                    projection_sha256: [0; 32],
                    delivery,
                    native: vec![],
                },
                inventory: vec![],
                delivery: std::array::from_fn(|_| empty()),
                native: [empty(), empty()],
                copies,
                committed: vec![],
                pending_set: [0; 64],
                files: vec![],
                upload_dispatched: false,
                complete: false,
                probe: None,
                repeat_discovery_started: false,
            },
            body,
        )
    }

    #[test]
    fn exact_upload_rejects_foreign_extra_reordered_slot_and_changed_native_bytes() {
        let (cache, body) = body_fixture();
        assert!(check_upload(&body, &cache).is_ok());
        for (offset, value) in [(0, 10), (1, 1), (2, 1), (body.len() - 1, 10)] {
            let mut wrong = body.clone();
            wrong[offset] = value;
            assert!(check_upload(&wrong, &cache).is_err());
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(check_upload(&trailing, &cache).is_err());
        let mut extra = body;
        extra[0] += 1;
        extra.extend([1, 6]);
        l::blob(&mut extra, b"foreign").unwrap();
        assert!(check_upload(&extra, &cache).is_err());
    }

    #[test]
    fn authenticated_inventory_requires_exact_members_and_three_completed_sets() {
        let members = vec![[1; 140], [2; 140], [3; 140]];
        let sets = vec![
            b"original-A".as_slice(),
            b"original-B".as_slice(),
            b"original-C".as_slice(),
        ];
        assert!(
            match_inventory(members.clone(), sets.clone(), members.clone(), sets.clone()).is_ok()
        );
        let mut extra = sets.clone();
        extra.push(b"pending-fourth");
        assert!(match_inventory(members.clone(), extra, members.clone(), sets.clone()).is_err());
        let mut foreign = members.clone();
        foreign[1] = [4; 140];
        assert!(match_inventory(foreign, sets.clone(), members.clone(), sets.clone()).is_err());
        assert!(
            match_inventory(
                members[..2].to_vec(),
                sets.clone(),
                members.clone(),
                sets.clone()
            )
            .is_err()
        );
        let duplicated = vec![[1; 140], [1; 140], [3; 140]];
        assert!(
            match_inventory(duplicated.clone(), sets.clone(), duplicated, sets.clone()).is_err()
        );
        let mut wrong = sets.clone();
        wrong[1] = b"foreign-set";
        assert!(match_inventory(members.clone(), wrong, members, sets).is_err());
    }
    #[test]
    fn exact_fifty_file_shape_preserves_original_ids_and_missing_pair() {
        let recipient = names(0);
        let sender = names(1);
        assert_eq!(recipient.len() + sender.len(), 50);
        for name in [
            "set-1-0",
            "set-time-1-0",
            "receipt-1-00",
            "request-1-00",
            "admission-1-00",
        ] {
            assert!(sender.contains(&name.into()));
        }
        assert!(!sender.contains(&"expected-1-0".into()));
        assert!(!sender.contains(&"protected-1-0".into()));
        assert!(recipient.contains(&"protected-1-0".into()));
        let mut wrong = sender.clone();
        wrong.push("protected-1-0".into());
        wrong.sort();
        assert_ne!(wrong, names(1));
        let mut missing = sender;
        missing.retain(|name| name != "request-1-00");
        assert_ne!(missing, names(1));
    }
    #[test]
    fn independent_manifest_rejects_wrong_scope_slot_role_length_and_digest() {
        let mut object = Object {
            scope: 1,
            slot: 2,
            role: 2,
            length: 3,
            sha256: [17; 32],
        };
        assert!(object_matches(&object, 1, 2, 3, [17; 32]).is_ok());
        for (scope, slot, length, digest) in [
            (0, 2, 3, [17; 32]),
            (1, 1, 3, [17; 32]),
            (1, 2, 4, [17; 32]),
            (1, 2, 3, [18; 32]),
        ] {
            assert!(object_matches(&object, scope, slot, length, digest).is_err());
        }
        object.role = 1;
        assert!(object_matches(&object, 1, 2, 3, [17; 32]).is_err());
    }
}
