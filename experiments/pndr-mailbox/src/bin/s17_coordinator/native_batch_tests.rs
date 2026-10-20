//! Genuine funded provider admission regression; no native wallet or candidate.
use super::*;
use std::os::unix::fs::DirBuilderExt;

#[test]
#[ignore = "explicit fresh S17 private test directory required"]
fn native_archive_batches_respect_real_stage_capacity() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("CEC_PNDR_S17_PRIVATE_DIR").ok_or(Error::Invalid)?);
    l::need(l::is_s17_path(&parent))?;
    pndr_mailbox::private_root(&parent)?;
    let nonce = l::random()?;
    let suffix: String = nonce[..8].iter().map(|b| format!("{b:02x}")).collect();
    let root = parent.join(format!("native-batch-{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| Error::StorageUnavailable)?;
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    let domain = l::provision_s17_domain(
        &root.join("provider"),
        l::random()?,
        l::random()?,
        &clock,
        &l::random()?,
        false,
    )?;
    let metrics = Arc::new(Metrics::default());
    let store = Store::open_with_clock(
        &domain.root,
        metrics.clone(),
        Arc::new(l::LogicalClock(clock)),
    )?;
    let put = domain
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 1 && cap.fields().grant == domain.puts[1].grant().id)
        .ok_or(Error::Invalid)?;
    let call = |op, permission: &a::Permission, query, body: &[u8]| -> Result<Vec<u8>> {
        let raw = a::request(op, permission, query, body)?;
        let header = a::Header10::parse(
            raw.len() - 4,
            &raw[4..4 + a::HEADER],
            &store.pin(),
            &metrics,
        )?;
        store.handle10(&header, &raw[4 + a::HEADER..])
    };
    // Capsule followed by eight maximum-sized stream parts: the ninth object
    // exceeds both original staging limits, while lifetime quotas still fit.
    let mut blobs = vec![vec![17; 2000]];
    blobs.extend((0..8).map(|n| vec![n as u8; 65536]));
    let queries: Vec<p::Id> = (0..blobs.len())
        .map(|_| l::random())
        .collect::<Result<_>>()?;
    let reserve = |ordinal: usize| -> Result<Vec<u8>> {
        call(
            1,
            put,
            queries[ordinal],
            &a::reserve_body(
                queries[ordinal],
                blobs[ordinal].len() as u32,
                p::hash(&blobs[ordinal], &metrics),
                140,
            ),
        )
    };
    let materialize = |ordinal: usize, ticket: Vec<u8>| -> Result<(a::Association, p::Receipt)> {
        let mut body = ticket;
        body.extend(&blobs[ordinal]);
        let raw = call(2, put, queries[ordinal], &body)?;
        let receipt = p::Receipt::verify(
            &raw,
            &domain.enrollment.pin,
            &domain.enrollment.namespace,
            &queries[ordinal],
            &metrics,
        )?;
        receipt.verify_bytes(&blobs[ordinal], &metrics)?;
        Ok((a::Association::from_receipt(&receipt), receipt))
    };
    let mut members = Vec::new();
    let mut receipts = Vec::new();
    for ordinal in 0..8 {
        let (member, receipt) = materialize(ordinal, reserve(ordinal)?)?;
        members.push(member);
        receipts.push(receipt);
    }
    // This is the NEW isolated reproduction's actual error, not a claim about
    // the old attempt's unretained socket error.
    l::need(matches!(reserve(8), Err(Error::Busy)))?;
    let protect_batch = |slot: usize, batch: &[a::Association]| -> Result<()> {
        let protect = domain
            .permissions
            .iter()
            .find(|cap| {
                cap.fields().right == 2 && cap.fields().stage == domain.puts[slot].grant().id
            })
            .ok_or(Error::Invalid)?;
        let query = l::random()?;
        let mut sorted = batch.to_vec();
        sorted.sort_by_key(|member| member.object);
        let units = a::set_units(&sorted)?;
        let fields = a::ProtectedFields {
            namespace: domain.enrollment.namespace,
            account: protect.fields().account,
            policy: protect.fields().policy,
            original_grant: protect.fields().grant,
            original_request: query,
            operation_grant: protect.fields().grant,
            operation_request: query,
            previous: [0; 32],
            generation: 1,
            admitted_at: 100,
            recorded_at: 100,
            until: 180,
            charge: a::cost(units, 100, 180)?,
            units,
            step: 0,
            members: sorted,
        };
        let raw = call(3, protect, query, &a::protect_body(180, &fields.members)?)?;
        a::Protected::verify(&raw, &domain.enrollment.pin, &fields, &metrics)?;
        Ok(())
    };
    protect_batch(1, &members)?;
    // The same ninth request succeeds after genuine protection frees staging.
    let (ninth, receipt) = materialize(8, reserve(8)?)?;
    protect_batch(1, std::slice::from_ref(&ninth))?;
    members.push(ninth);
    receipts.push(receipt);
    l::need(members.len() == blobs.len())?;
    for (member, blob) in members.iter().zip(&blobs) {
        l::need(member.length as usize == blob.len() && member.digest == p::hash(blob, &metrics))?;
    }
    // Protection frees staging, but never refunds lifetime grant bytes. A
    // second complete archive cannot fit slot1 and must select slot0 BEFORE
    // its first reservation. Both archives use the original unchanged grants.
    let slot = native_archive_slot(w::Capacity::Legacy, &domain.puts, &receipts, &blobs)?;
    l::need(slot == 0)?;
    let second_put = domain
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 1 && cap.fields().grant == domain.puts[slot].grant().id)
        .ok_or(Error::Invalid)?;
    for chunk in blobs.chunks(8) {
        let mut batch = Vec::new();
        for blob in chunk {
            let query = l::random()?;
            let mut body = call(
                1,
                second_put,
                query,
                &a::reserve_body(query, blob.len() as u32, p::hash(blob, &metrics), 140),
            )?;
            body.extend(blob);
            let raw = call(2, second_put, query, &body)?;
            let receipt = p::Receipt::verify(
                &raw,
                &domain.enrollment.pin,
                &domain.enrollment.namespace,
                &query,
                &metrics,
            )?;
            receipt.verify_bytes(blob, &metrics)?;
            batch.push(a::Association::from_receipt(&receipt));
            receipts.push(receipt);
        }
        protect_batch(slot, &batch)?;
    }
    // A third whole archive uses slot2 only while its next control object and
    // fixed38980 bytes still fit; exhausted whole-archive capacity fails shut.
    l::need(native_archive_slot(w::Capacity::Legacy, &domain.puts, &receipts, &blobs)? == 2)?;
    let oversized = vec![vec![0u8; 65536]; 16];
    l::need(matches!(
        native_archive_slot(w::Capacity::Legacy, &domain.puts, &receipts, &oversized),
        Err(Error::Busy)
    ))?;
    Ok(())
}

/// Admission-only upper-envelope regression. The primary's wallet test exercises
/// real native producers; this deliberately stresses each retained ciphertext
/// allocation at the finite profile's maximum without a network or signer reset.
#[test]
#[ignore = "explicit fresh S18 attempt-02 private test directory required"]
fn s18_six_full_archives_retain_lifetime_capacity_and_control_headroom() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("CEC_PNDR_S18_PRIVATE_DIR").ok_or(Error::Invalid)?);
    l::need(parent.starts_with(l::PRIVATE_S18_NEXT) && l::is_s18_path(&parent))?;
    pndr_mailbox::private_root(&parent)?;
    let nonce = l::random()?;
    let suffix: String = nonce[..8].iter().map(|b| format!("{b:02x}")).collect();
    let root = parent.join(format!("capacity-envelope-{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| Error::StorageUnavailable)?;
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    let capacity = w::Capacity::S18LabV1;
    let domain = l::provision_s18_capacity_domain(
        &root.join("provider"),
        l::random()?,
        l::random()?,
        &clock,
        &l::random()?,
        false,
        capacity,
    )?;
    let metrics = Arc::new(Metrics::default());
    let store = Store::open_with_clock(
        &domain.root,
        metrics.clone(),
        Arc::new(l::LogicalClock(clock)),
    )?;
    l::need(store.publication_capacity()? == capacity)?;
    let call = |op, permission: &a::Permission, query, body: &[u8]| -> Result<Vec<u8>> {
        let raw = a::request(op, permission, query, body)?;
        let header = a::Header10::parse(
            raw.len() - 4,
            &raw[4..4 + a::HEADER],
            &store.pin(),
            &metrics,
        )?;
        store.handle10(&header, &raw[4 + a::HEADER..])
    };
    let catalog_call = |op, query, body: &[u8]| -> Result<Vec<u8>> {
        let raw = c::request(op, domain.catalog.discover(), query, body)?;
        let header = c::Header11::parse(
            raw.len() - 4,
            &raw[4..4 + c::HEADER],
            &store.pin(),
            &metrics,
        )?;
        store.handle11(&header, &raw[4 + c::HEADER..])
    };
    let catalog = || -> Result<c::VerifiedCatalogPrefix> {
        let challenge = l::random()?;
        let raw = catalog_call(1, challenge, &[])?;
        let head = c::Head::verify(&raw, &domain.catalog, &challenge, &metrics)?;
        let mut verifier =
            c::Verifier::begin(domain.catalog.clone(), &raw, challenge, None, &metrics)
                .map_err(|_| Error::Denied)?;
        let mut offset = 0;
        while offset < head.count() {
            let query = l::random()?;
            let limit = domain.catalog.discover().max_page();
            let page = catalog_call(2, query, &c::page_body(&head, offset, limit))?;
            verifier
                .accept(&page, query, limit, &metrics)
                .map_err(|_| Error::Denied)?;
            offset = (offset + u64::from(limit)).min(head.count());
        }
        verifier.finish().map_err(|_| Error::Denied)
    };
    let deposit = |slot: usize, bytes: &[u8]| -> Result<a::Association> {
        let put = domain
            .permissions
            .iter()
            .find(|cap| {
                cap.fields().right == 1 && cap.fields().grant == domain.puts[slot].grant().id
            })
            .ok_or(Error::Invalid)?;
        let query = l::random()?;
        let mut ticket = call(
            1,
            put,
            query,
            &a::reserve_body(query, bytes.len() as u32, p::hash(bytes, &metrics), 140),
        )?;
        ticket.extend(bytes);
        let raw = call(2, put, query, &ticket)?;
        let receipt = p::Receipt::verify(
            &raw,
            &domain.enrollment.pin,
            &domain.enrollment.namespace,
            &query,
            &metrics,
        )?;
        receipt.verify_bytes(bytes, &metrics)?;
        Ok(a::Association::from_receipt(&receipt))
    };
    let protect = |slot: usize, members: &[a::Association]| -> Result<()> {
        let permission = domain
            .permissions
            .iter()
            .find(|cap| {
                cap.fields().right == 2 && cap.fields().stage == domain.puts[slot].grant().id
            })
            .ok_or(Error::Invalid)?;
        let mut members = members.to_vec();
        members.sort_by_key(|member| member.object);
        let query = l::random()?;
        let units = a::set_units(&members)?;
        let expected = a::ProtectedFields {
            namespace: domain.enrollment.namespace,
            account: permission.fields().account,
            policy: permission.fields().policy,
            original_grant: permission.fields().grant,
            original_request: query,
            operation_grant: permission.fields().grant,
            operation_request: query,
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
        let raw = call(
            3,
            permission,
            query,
            &a::protect_body(180, &expected.members)?,
        )?;
        a::Protected::verify(&raw, &domain.enrollment.pin, &expected, &metrics)?;
        Ok(())
    };
    let mut blobs = vec![vec![17; 5623]];
    let stream = vec![23; 1_500_000];
    blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
    l::need(blobs.len() == 24)?;
    let control = vec![29; control_bytes(capacity) as usize];
    for _ in 0..6 {
        let prefix = catalog()?;
        let slot = native_archive_slot(capacity, &domain.puts, prefix.objects(), &blobs)?;
        l::need(slot < 2)?;
        let mut planned = Vec::new();
        for batch in blobs.chunks(8) {
            let permission = domain
                .permissions
                .iter()
                .find(|cap| {
                    cap.fields().right == 2 && cap.fields().stage == domain.puts[slot].grant().id
                })
                .ok_or(Error::Invalid)?;
            planned.push((
                permission.fields().grant,
                l::random()?,
                batch.iter().map(|b| b.len() as u32).collect(),
            ));
        }
        let permission = domain
            .permissions
            .iter()
            .find(|cap| cap.fields().right == 2 && cap.fields().stage == domain.puts[2].grant().id)
            .ok_or(Error::Invalid)?;
        planned.push((
            permission.fields().grant,
            l::random()?,
            vec![control.len() as u32],
        ));
        l::schedule_preflight_for_capacity(&prefix, &planned, 25, capacity)?;
        for batch in blobs.chunks(8) {
            let members = batch
                .iter()
                .map(|b| deposit(slot, b))
                .collect::<Result<Vec<_>>>()?;
            protect(slot, &members)?;
        }
        protect(2, &[deposit(2, &control)?])?;
    }
    // The original ordinary sender triplet and its publication control also fit.
    let ordinary = (0..3)
        .map(|_| deposit(0, &vec![31; 65536]))
        .collect::<Result<Vec<_>>>()?;
    protect(0, &ordinary)?;
    protect(2, &[deposit(2, &control)?])?;
    let prefix = catalog()?;
    l::need(prefix.objects().len() == 154 && prefix.retained_sets().len() == 26)?;
    let more = vec![(l::random()?, l::random()?, vec![65536; 8])];
    l::need(l::schedule_preflight_for_capacity(&prefix, &more, 8, capacity).is_err())?;
    l::need(l::schedule_preflight(&prefix, &[], 0).is_err())?;
    Ok(())
}

#[test]
fn retained_capacity_admits_complete_upload_framing_without_payload_opt_in() {
    let legacy = w::Capacity::Legacy;
    let expanded = w::Capacity::S18LabV1;
    assert_eq!(upload_object_limit(legacy), 54);
    assert_eq!(upload_object_limit(expanded), 163);
    assert!(upload_object_count_allowed(expanded, 163));
    assert!(!upload_object_count_allowed(expanded, 164));
    assert!(upload_object_count_allowed(legacy, 54));
    assert!(!upload_object_count_allowed(legacy, 55));
    assert_eq!(coordinator_request_limit(legacy), 8 * 1024 * 1024);
    let whole_upload = 1 + 163 * (65536 + 6);
    assert_eq!(coordinator_request_limit(expanded), whole_upload);
    assert!(coordinator_request_length_allowed(expanded, whole_upload));
    assert!(!coordinator_request_length_allowed(
        expanded,
        whole_upload + 1
    ));
    assert!(!coordinator_request_length_allowed(legacy, whole_upload));
    assert!(coordinator_request_length_allowed(legacy, 8 * 1024 * 1024));
    assert!(!coordinator_request_length_allowed(
        legacy,
        8 * 1024 * 1024 + 1
    ));
    assert_eq!(coordinator_response_limit(legacy), 16 * 1024 * 1024);
    let whole_evidence = 2 * 163 * (65536 + 144) + 4 * (4096 + 256 * 1623 + 32 * 3130);
    assert_eq!(coordinator_response_limit(expanded), whole_evidence);
    assert!(coordinator_response_length_allowed(
        expanded,
        whole_evidence
    ));
    assert!(!coordinator_response_length_allowed(
        expanded,
        whole_evidence + 1
    ));
    assert!(coordinator_response_length_allowed(
        legacy,
        16 * 1024 * 1024
    ));
    assert!(!coordinator_response_length_allowed(
        legacy,
        16 * 1024 * 1024 + 1
    ));
    assert!(1 + 160 * (65536 + 5) < coordinator_response_limit(expanded));

    // Exercise the same selected CURRENT framing wrappers as public_current.
    // These locally signed fixture bytes grant no enrolled provider authority;
    // the response bodies below are DATA, not accepted native transactions.
    use ed25519_dalek::{Signer, SigningKey};
    let metrics = Metrics::default();
    let key = SigningKey::from_bytes(&[43; 32]);
    let pin = p::Pin::new([41; 32], key.verifying_key().to_bytes(), &metrics).unwrap();
    let namespace = [45; 32];
    let account = [47; 32];
    let policy = [49; 32];
    let lane = [51; 32];
    let mut capability = b"PNDRJ12C\x01".to_vec();
    for id in [
        *pin.network(),
        *pin.service(),
        namespace,
        account,
        policy,
        lane,
        w::s18_config_binding(namespace, account, policy, lane),
        [53; 32],
        [0; 32],
    ] {
        capability.extend(id);
    }
    capability.extend(0u64.to_be_bytes());
    capability.push(j::READ);
    let mut signed = b"CEC-PNDR-S12E-AUTH\x01".to_vec();
    signed.push(1);
    signed.extend((capability.len() as u32).to_be_bytes());
    signed.extend(&capability);
    capability.extend(key.sign(&signed).to_bytes());
    let read = j::Capability12::parse(&capability, &pin, &metrics).unwrap();
    let query = [57; 32];
    let current = v::request_for_capacity(v::CURRENT, &read, query, &[], expanded).unwrap();
    let header = v::Header::parse_for_capacity(
        current.len() - 4,
        &current[4..4 + v::HEADER],
        &pin,
        &metrics,
        expanded,
    )
    .unwrap();
    assert_eq!(header.op, v::CURRENT);
    assert_eq!(header.length, 0);
    let response = |length: usize| {
        let mut raw = vec![0; 4];
        raw.extend(b"PNDRPUBR\x01");
        raw.extend([v::CURRENT, 0]);
        raw.extend(query);
        raw.resize(47 + length, 0);
        let declared = (raw.len() - 4) as u32;
        raw[..4].copy_from_slice(&declared.to_be_bytes());
        raw
    };
    for length in [32769, expanded.max_body()] {
        let raw = response(length);
        assert_eq!(
            v::response_body_for_capacity(&raw, v::CURRENT, &query, expanded)
                .unwrap()
                .len(),
            length
        );
        assert!(v::response_body(&raw, v::CURRENT, &query).is_err());
    }
    assert!(
        v::response_body_for_capacity(
            &response(expanded.max_body() + 1),
            v::CURRENT,
            &query,
            expanded
        )
        .is_err()
    );
}

#[test]
fn closure_legacy_whole_archive_exhaustion_is_not_aggregate_capacity() {
    let requested = (17, 1_045_842);
    let legacy = (65_536, 64, 1_048_576);
    for (used, control) in [
        ((17, 990_600), (0, 0)),
        ((20, 1_017_265), (0, 0)),
        ((2, 21_685), (1, 38_980)),
    ] {
        assert_eq!(
            slot_eligibility(65_536, requested, used, control, legacy),
            (true, true, false)
        );
    }
    assert_eq!(
        slot_eligibility(
            65_536,
            requested,
            (17, 990_600),
            (0, 0),
            (65_536, 128, 8_388_608)
        ),
        (true, true, true)
    );
    assert!(
        !slot_eligibility(
            65_536,
            requested,
            (112, 0),
            (0, 0),
            (65_536, 128, 8_388_608)
        )
        .1
    );
    assert!(!slot_eligibility(65_537, requested, (0, 0), (0, 0), legacy).0);
    assert!(
        !slot_eligibility(
            1,
            (1, 1),
            (u64::MAX, u64::MAX),
            (0, 0),
            (1, u64::MAX, u64::MAX)
        )
        .1
    );
}
