//! One stopped S30 census. RocksDB itself enforces read-only access; the owner
//! additionally runs this ignored diagnostic inside read-only filesystem mounts.
//! No maintenance request, signature, WAL barrier or migration action is made.
use super::*;
use std::fmt::Write as _;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01";
struct Clock(u64);
impl admission::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(self.0)
    }
}

fn read_only_store(root: &Path, now: u64) -> Result<Store> {
    private_root(root)?;
    let raw = private_read(root, "config", journal::MAX_CONFIG12)?;
    let namespace = catalog::config_sections(journal::config_sections(&raw)?.0)?.0;
    let (capacity, offset) = namespace_config_capacity(namespace)?;
    if capacity != Capacity::S28LocalV1 {
        return Err(Error::Denied);
    }
    let network = namespace[offset..offset + 32]
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let seed = private_read(root, "seed", 32)?;
    let fixed = Zeroizing::new(seed.as_slice().try_into().map_err(|_| Error::Invalid)?);
    let metrics = Arc::new(Metrics::default());
    let signer = ServiceSigner::from_seed(&fixed, network, metrics.clone())?;
    let config = Config::parse(raw, &signer, &metrics)?;
    verify_db_files(&root.join("db"))?;
    let db = DB::open_for_read_only(&options(false), root.join("db"), false)
        .map_err(|_| Error::StorageUnavailable)?;
    Ok(Store {
        root: root.to_owned(),
        db,
        config,
        audit_pin: signer.pin.for_store_audit(),
        signer,
        write: Mutex::new(()),
        clock: Arc::new(Clock(now)),
        admission_free_bytes: 0,
        poisoned: AtomicBool::new(false),
            copy_repair: OnceLock::new(),
            copy_missing: AtomicBool::new(false),
            copy_nonce: Mutex::new(None),
        metrics,
        hook: None,
    })
}

// Same authenticated active history assembled by migration_discover, without
// its final WAL barrier or migration_anchor's optional directory-floor write.
fn active_anchor(
    store: &Store,
    config: &Configuration,
    now: u64,
    expected_generation: u64,
) -> Result<(wire::NativeAnchor, usize, u64)> {
    let id = store.required(ACTIVE, 32)?;
    let id: Id = id.as_slice().try_into().map_err(|_| Error::Invalid)?;
    let raw = store.required(&mk(32, &id), wire::MAX_PROOF_BYTES + 12)?;
    let mut reader = Reader::new(&raw);
    reader.u64()?;
    let mut proof = check(wire::AnchorProof::parse(
        reader.blob(wire::MAX_PROOF_BYTES)?,
    ))?;
    reader.end()?;
    let epoch = proof.epochs.last_mut().ok_or(Error::IntegrityFailure)?;
    for tx in store.publication_history_data()? {
        let item = wire::HistoryProof {
            statement: tx.statement.encode().map_err(|_| Error::IntegrityFailure)?,
            records: tx.records.iter().map(|r| r.bytes().to_vec()).collect(),
        };
        if let Some(old) = epoch
            .history
            .iter_mut()
            .find(|old| old.statement == item.statement)
        {
            if old.records.len() > item.records.len()
                || !old.records.iter().zip(&item.records).all(|(a, b)| a == b)
            {
                return Err(Error::IntegrityFailure);
            }
            *old = item;
        } else {
            epoch.history.push(item);
        }
    }
    let directory = store.required(&mk(31, &ZERO), pndr_directory::MAX_ROSTER_BYTES)?;
    let mut trust = pndr_directory::DirectoryTrust::from_retained(
        config.enrollment.network,
        config.enrollment.directory_key,
        &directory,
    )
    .map_err(|_| Error::IntegrityFailure)?;
    let anchor = check(proof.verify(&config.enrollment, &mut trust, now))?;
    if anchor.arrangement_generation() != expected_generation {
        return Err(Error::Denied);
    }
    if expected_generation == 1 {
        // The postloss source is the genuinely active B/C arrangement, with
        // its complete current signed history, not merely the initial import.
        check(anchor.activation_state())?;
        let (head, generation, session, pending) = store.publication_migration_binding()?;
        if anchor.arrangement_identity() != id
            || anchor.native_head() != head
            || anchor.writer_generation() != generation
            || anchor.session() != session
            || pending != ZERO
            || proof.epochs.len() != 2
            || proof.epochs[0]
                .transition
                .as_ref()
                .map(|t| t.intent.new.slots)
                != Some([1, 2])
        {
            return Err(Error::IntegrityFailure);
        }
    }
    let proof_bytes = check(proof.encode())?.len();
    let control_bytes = migration_control_bytes(&proof)?;
    Ok((anchor, proof_bytes, control_bytes))
}

fn row_kind(key: &[u8]) -> Result<&'static str> {
    Ok(match key[0] {
        b'O' => "objects",
        b'C' | b'H' => "catalog",
        b'P' | b'E' | b'M' => "protection",
        b'V' => "pending",
        b'e' | b'j' => "manifest",
        b'x' | b'y' | b't' | b'i' | b'v' | b'w' | b'h' => "publication",
        b'm' => "migration",
        b'g' => "writer_registry",
        b'r' => "journal_retries",
        b'I' | b'R' | b'Q' | b'U' | b'L' | b'T' | b'A' | b'D' | b'Z' | b'K' => "control",
        b'N' => "configuration",
        _ => return Err(Error::IntegrityFailure),
    })
}

fn census(
    store: &Store,
    name: &str,
    slot: u8,
    now: u64,
    source_generation: Option<u64>,
) -> Result<String> {
    let _lock = store.write.lock().map_err(|_| Error::StorageUnavailable)?;
    let physical = store.audit_inner()?;
    let config = store.migration_config()?.ok_or(Error::Denied)?;
    if config.slot != slot {
        return Err(Error::Denied);
    }
    let source = source_generation.is_some();
    if source && store.migration_frozen_current()? {
        return Err(Error::Denied);
    }
    let mut categories = BTreeMap::<&str, (u64, u64)>::new();
    let mut historical = BTreeSet::new();
    let mut local_receipts = BTreeSet::new();
    let mut projected_records = 0u64;
    let mut projected_metadata = 0u64;
    let mut pending_objects = 0u64;
    let mut pending_bytes = 0u64;
    let mut m_rows = 0u64;
    let mut m_bytes = 0u64;
    let mut aliases = 0u64;
    let mut own_aliases = 0u64;
    let mut subtype = BTreeMap::<u8, u64>::new();
    let mut it = store.db.raw_iterator();
    it.seek_to_first();
    let mut seen = 0usize;
    while it.valid() {
        seen += 1;
        if seen > store.catalog_row_limit()? {
            return Err(Error::IntegrityFailure);
        }
        let k = it.key().ok_or(Error::IntegrityFailure)?;
        let v = it.value().ok_or(Error::IntegrityFailure)?;
        let category = row_kind(k)?;
        let entry = categories.entry(category).or_default();
        entry.0 += 1;
        entry.1 += (k.len() + v.len()) as u64;
        if k[0] == b'm' {
            m_rows += 1;
            *subtype.entry(k[2]).or_default() += 1;
            if !matches!(k[2], 15 | 26) {
                m_bytes += (k.len() + v.len()) as u64;
            }
            if k.starts_with(b"m\x01\x23") {
                historical.insert(v.to_vec());
                aliases += 1;
                if v[74..106] == store.config.namespace {
                    own_aliases += 1;
                }
            }
            if k.starts_with(b"m\x01\x11") {
                let mut r = Reader::new(v);
                r.id()?;
                historical.insert(r.blob(318)?.to_vec());
                historical.insert(r.blob(318)?.to_vec());
                r.end()?;
            }
        }
        if source {
            if k[0] == b'O' {
                let object: Id = k[34..66].try_into().map_err(|_| Error::Invalid)?;
                let raw = store.required(&key(b'I', &[&store.config.namespace, &object]), 318)?;
                local_receipts.insert(raw);
                projected_records += 1;
                projected_metadata += 93 + 318;
            } else if k != N
                && k != journal::REGISTRY
                && k != CONFIG
                && !matches!(k[0], b'r' | b'g')
            {
                projected_records += 1;
                projected_metadata += 93 + 8 + (k.len() + v.len()) as u64;
                if k[0] == b'V'
                    && v.len() == admission::TICKET_LEN + 16
                    && v[admission::TICKET_LEN..] == [0; 16]
                {
                    pending_objects += 1;
                    pending_bytes +=
                        u32::from_be_bytes(v[306..310].try_into().map_err(|_| Error::Invalid)?)
                            as u64;
                }
            }
        }
        it.next();
    }
    it.status().map_err(|_| Error::IntegrityFailure)?;
    let extra_aliases = historical.difference(&local_receipts).count() as u64;
    let mut anchor_records = 0;
    let mut publications = 0;
    let mut proof_bytes = 0;
    let mut next_control_bytes = 0;
    let mut writer_generation = 0;
    if let Some(generation) = source_generation {
        let (anchor, encoded, control) = active_anchor(store, &config, now, generation)?;
        proof_bytes = encoded;
        next_control_bytes = control;
        writer_generation = anchor.writer_generation();
        let entry = check(anchor.freeze_anchor().inventory_entry())?;
        projected_records += extra_aliases + 1;
        projected_metadata += extra_aliases * (93 + 318 + 318) + 93 + entry.length;
        anchor_records = 1;
        publications = store.publication_history_data()?.len();
    }
    let funded_raw = store.required(admission::ACCOUNTING, 128)?;
    let mut funded = [0u64; 16];
    for (i, n) in funded_raw.chunks_exact(8).enumerate() {
        funded[i] = u64::from_be_bytes(n.try_into().map_err(|_| Error::Invalid)?);
    }
    let policy = &store.fc()?.policy;
    let holds = store.migration_remaining_hold()?;
    let allocations = store.migration_pending_allocation()?;
    if slot == 3
        && (store.read(ACTIVE, 32)?.is_some()
            || physical.objects != 0
            || physical.bytes != 0
            || m_rows != 2
            || store.migration_spent()? != 0
            || holds != (0, 0)
            || allocations != (0, 0)
            || funded[..15].iter().any(|n| *n != 0)
            || funded[15] != 1)
    {
        return Err(Error::Denied);
    }
    let anticipated_records = projected_records
        + 4
        + 4 * pending_objects
        + 3 * (u64::from(physical.objects) + pending_objects);
    let anticipated_metadata = projected_metadata
        + 1219
        + 1896 * pending_objects
        + 1702 * (u64::from(physical.objects) + pending_objects);
    let mut out = format!(
        "{{\"namespace\":\"{name}\",\"slot\":{slot},\"read_only_open\":true,\"full_audit_pass\":true,\"logical_now\":{now},\"physical_objects\":{},\"physical_payload_bytes\":{},\"physical_limit_objects\":{},\"physical_limit_bytes\":{},\"m_rows\":{m_rows},\"m_metadata_bytes\":{m_bytes},\"migration_profile_records\":{},\"migration_profile_bytes\":{},\"aliases\":{aliases},\"own_aliases\":{own_aliases},\"peer_inventory_associations\":{extra_aliases},\"completed_publications\":{publications},\"raw_inventory_projection\":{{\"available\":{source},\"records\":{projected_records},\"metadata_bytes\":{projected_metadata},\"anchor_records\":{anchor_records},\"pending_objects\":{pending_objects},\"pending_bytes\":{pending_bytes},\"no_freeze_or_reservation_performed\":true}},\"migration_spent\":{},\"migration_holds\":{:?},\"pending_allocation\":{:?},\"funded_accounting\":{:?},\"policy_prepaid\":{},\"policy_new_admission_until\":{},\"policy_funded_until\":{},\"categories\":{{",
        physical.objects,
        physical.bytes,
        store.config.limits.objects,
        store.config.limits.bytes,
        config.profile.metadata_records,
        config.profile.metadata_bytes,
        store.migration_spent()?,
        [holds.0, holds.1],
        [allocations.0, allocations.1],
        funded,
        policy.prepaid,
        policy.new_admission_until,
        policy.max_funded_until
    );
    for (i, (category, (rows, bytes))) in categories.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write!(
            out,
            "\"{category}\":{{\"rows\":{rows},\"key_value_bytes\":{bytes}}}"
        )
        .map_err(|_| Error::Invalid)?;
    }
    write!(out,"}},\"freeze_anticipated_projection\":{{\"available\":{source},\"records\":{anticipated_records},\"metadata_bytes\":{anticipated_metadata},\"source_row_growth\":{},\"target_exact_object_row_growth\":{}}},\"migration_subtype_rows\":{{",
        anticipated_records+ROW_PHASE_CONTROL,
        anticipated_records+u64::from(physical.objects)+pending_objects+ROW_PHASE_CONTROL).map_err(|_| Error::Invalid)?;
    for (i, (kind, count)) in subtype.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write!(out, "\"{kind}\":{count}").map_err(|_| Error::Invalid)?;
    }
    out.push_str("},\"grants\":[");
    for (i, cap) in store.config.grants.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let g = cap.grant();
        write!(
            out,
            "{{\"right\":{},\"max_object\":{},\"max_objects\":{},\"max_bytes\":{}}}",
            g.right, g.max_object, g.max_objects, g.max_bytes
        )
        .map_err(|_| Error::Invalid)?;
    }
    write!(out,"],\"source_anchor\":{{\"available\":{source},\"arrangement_generation\":{},\"writer_generation\":{writer_generation},\"complete_proof_bytes\":{proof_bytes},\"next_control_bytes\":{next_control_bytes}}}}}",
        source_generation.map_or_else(|| "null".to_owned(), |n| n.to_string())).map_err(|_| Error::Invalid)?;
    Ok(out)
}

#[test]
#[ignore = "stopped original S30 stores; parent enforces read-only mounts; no services or financial action"]
fn s30_read_only_complete_capacity_census() -> Result<()> {
    let root = std::path::PathBuf::from(
        std::env::var_os("CEC_PNDR_S30_CAPACITY_ROOT").ok_or(Error::Denied)?,
    );
    if root != Path::new(ROOT) || root.canonicalize().map_err(|_| Error::Denied)? != root {
        return Err(Error::Denied);
    }
    let now = u64::from_be_bytes(
        private_read(&root, "clock", 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let mut rows = Vec::new();
    for name in ["q/s", "p/r", "q/r", "r/s", "p/s"] {
        for (slot, suffix) in [(1, 'b'), (2, 'c')] {
            let store =
                read_only_store(&root.join(format!("{name}{suffix}")), now).inspect_err(|_| {
                    eprintln!(
                        "S30_CAPACITY_CENSUS_FAIL namespace={name} slot={slot} stage=READ_ONLY_OPEN"
                    );
                })?;
            rows.push(census(&store, name, slot, now, (slot == 1).then_some(0)).inspect_err(|_| {
                eprintln!("S30_CAPACITY_CENSUS_FAIL namespace={name} slot={slot} stage=AUTHENTICATED_CENSUS");
            })?);
        }
    }
    println!(
        "S30_CAPACITY_CENSUS_JSON {{\"schema\":\"cec-pndr-s30-read-only-capacity-census-v1\",\"stores\":[{}]}}",
        rows.join(",")
    );
    Ok(())
}

#[test]
#[ignore = "stopped postloss S30 C/D stores; read-only mounts; no migration or financial action"]
fn s30_read_only_postloss_c_d_capacity_census() -> Result<()> {
    let root = std::path::PathBuf::from(
        std::env::var_os("CEC_PNDR_S30_CAPACITY_ROOT").ok_or(Error::Denied)?,
    );
    if root != Path::new(ROOT) || root.canonicalize().map_err(|_| Error::Denied)? != root {
        return Err(Error::Denied);
    }
    let now = u64::from_be_bytes(
        private_read(&root, "clock", 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let mut rows = Vec::new();
    for name in ["q/s", "p/r", "q/r", "r/s", "p/s"] {
        for (slot, suffix) in [(2, 'c'), (3, 'd')] {
            let store =
                read_only_store(&root.join(format!("{name}{suffix}")), now).inspect_err(|_| {
                    eprintln!(
                        "S30_POSTLOSS_CENSUS_FAIL namespace={name} slot={slot} stage=READ_ONLY_OPEN"
                    )
                })?;
            rows.push(census(&store, name, slot, now, (slot == 2).then_some(1))
                .inspect_err(|_| eprintln!("S30_POSTLOSS_CENSUS_FAIL namespace={name} slot={slot} stage=AUTHENTICATED_CENSUS"))?);
        }
    }
    println!(
        "S30_POSTLOSS_CAPACITY_CENSUS_JSON {{\"schema\":\"cec-pndr-s30-read-only-postloss-c-d-capacity-census-v1\",\"stores\":[{}]}}",
        rows.join(",")
    );
    Ok(())
}

#[test]
#[ignore = "stopped S30 native31 C/D decision; read-only mounts and no network or effects"]
fn s30_read_only_native31_decision() -> Result<()> {
    let root = std::path::PathBuf::from(
        std::env::var_os("CEC_PNDR_S30_CAPACITY_ROOT").ok_or(Error::Denied)?,
    );
    if root != Path::new(ROOT) || root.canonicalize().map_err(|_| Error::Denied)? != root {
        return Err(Error::Denied);
    }
    let now = u64::from_be_bytes(
        private_read(&root, "clock", 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let work = root.join("recovery/q/arrangement-2");
    let proof = check(wire::AnchorProof::parse(&private_read(
        &work,
        "selected-q-s",
        wire::MAX_PROOF_BYTES,
    )?))?;
    let intent = check(wire::MigrationIntent::parse(&private_read(
        &work,
        "migration-q-s-intent",
        4096,
    )?))?;
    check(intent.verify(&proof.enrollment))?;
    if intent.new.generation != 2
        || intent.new.slots != [2, 3]
        || intent.survivor != 2
        || intent.target != 3
    {
        return Err(Error::Denied);
    }
    let pair = check(intent.new.pair(&proof.enrollment))?;
    let arrangement = check(intent.new.identity())?;
    let native = work.join("send/native-31");
    let statement = publication::wire::Statement::parse_for_capacity(
        &private_read(&native, "statement", pair.capacity.max_statement())?,
        pair.capacity,
    )
    .map_err(|_| Error::IntegrityFailure)?;
    let binding =
        publication::wire::NativeBinding::parse(&private_read(&native, "native-binding", 201)?)
            .map_err(|_| Error::IntegrityFailure)?;
    if statement.kind != publication::wire::PUBLISH
        || statement.pair != pair.identity().map_err(|_| Error::IntegrityFailure)?
        || statement.native != binding
    {
        return Err(Error::IntegrityFailure);
    }
    let id = statement.identity().map_err(|_| Error::IntegrityFailure)?;
    let mut rows = Vec::new();
    for (domain, suffix) in [(0, 'c'), (1, 'd')] {
        let store = read_only_store(&root.join(format!("q/s{suffix}")), now)?;
        let _lock = store.write.lock().map_err(|_| Error::StorageUnavailable)?;
        store.audit_inner()?;
        let config = store.migration_config()?.ok_or(Error::Denied)?;
        let floor = store.required(&mk(31, &ZERO), pndr_directory::MAX_ROSTER_BYTES)?;
        let mut trust = pndr_directory::DirectoryTrust::from_retained(
            config.enrollment.network,
            config.enrollment.directory_key,
            &floor,
        )
        .map_err(|_| Error::IntegrityFailure)?;
        let anchor = check(proof.verify(&config.enrollment, &mut trust, now))?;
        check(anchor.activation_state())?;
        if config.slot != domain + 2
            || anchor.arrangement_generation() != 2
            || anchor.arrangement_identity() != arrangement
            || anchor.pair() != &pair
            || store.required(ACTIVE, 32)?.as_slice() != arrangement
        {
            return Err(Error::IntegrityFailure);
        }
        let history = store.publication_history_data()?;
        let found = history
            .iter()
            .find(|tx| tx.statement.identity().ok() == Some(id));
        let mut phases = Vec::new();
        if let Some(tx) = found {
            if tx.statement != statement {
                return Err(Error::IntegrityFailure);
            }
            for record in &tx.records {
                let verified = publication::wire::Record::parse(record.bytes(), &pair)
                    .map_err(|_| Error::IntegrityFailure)?;
                verified
                    .matches(&statement, verified.fields().phase)
                    .map_err(|_| Error::IntegrityFailure)?;
                let phase = match verified.fields().phase {
                    publication::wire::PREPARED_A => "PREPARED_A",
                    publication::wire::PREPARED_B => "PREPARED_B",
                    publication::wire::COMMIT => "COMMIT",
                    publication::wire::ABORT => "ABORT",
                    publication::wire::RESOLVED_COMMIT => "RESOLVED_COMMIT",
                    publication::wire::RESOLVED_ABORT => "RESOLVED_ABORT",
                    publication::wire::SETTLED_COMMIT => "SETTLED_COMMIT",
                    publication::wire::SETTLED_ABORT => "SETTLED_ABORT",
                    _ => return Err(Error::IntegrityFailure),
                };
                phases.push(format!(
                    "{{\"phase\":\"{phase}\",\"domain\":{}}}",
                    verified.fields().domain
                ));
            }
        }
        let (head, generation, session, pending) = store.publication_migration_binding()?;
        if generation != statement.generation
            || session != statement.session
            || pending != ZERO && pending != id
            || pending == id && found.is_none()
        {
            return Err(Error::IntegrityFailure);
        }
        rows.push(format!("{{\"domain\":{domain},\"full_read_only_audit\":true,\"native31_present\":{},\"pending_native31\":{},\"selected_native31\":{},\"signed_phases\":[{}]}}",
            found.is_some(), pending == id, head == statement.native.head, phases.join(",")));
    }
    println!(
        "S30_NATIVE31_DECISION_JSON {{\"schema\":\"cec-pndr-s30-read-only-native31-decision-v1\",\"stores\":[{}]}}",
        rows.join(",")
    );
    Ok(())
}
