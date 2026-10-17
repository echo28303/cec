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
    let slot = native_archive_slot(&domain.puts, &receipts, &blobs)?;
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
    l::need(native_archive_slot(&domain.puts, &receipts, &blobs)? == 2)?;
    let oversized = vec![vec![0u8; 65536]; 16];
    l::need(matches!(
        native_archive_slot(&domain.puts, &receipts, &oversized),
        Err(Error::Busy)
    ))?;
    Ok(())
}
