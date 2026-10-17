//! Complete case16 in its own fresh native context. No result grants release;
//! all normal actor, provider, original-key recovery and expiry checks still run.
use super::*;
use crate::pndr_send_protection::{self as protect, ProtectionSource};
use crate::runtime_actor::pndr_send_actor::Coordinator;
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    sync::{Arc, Mutex},
};

struct Wire<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("CAPACITY_COPY_BOUND")?;
        let bytes = self.bytes.get(self.at..end).ok_or("CAPACITY_COPY_BOUND")?;
        self.at = end;
        Ok(bytes)
    }
    fn id(&mut self) -> Check<[u8; 32]> {
        self.take(32)?.try_into().map_err(|_| "CAPACITY_COPY_BOUND")
    }
    fn byte(&mut self) -> Check<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, cap: usize) -> Check<&'a [u8]> {
        let n = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| "CAPACITY_COPY_BOUND")?,
        ) as usize;
        need(n <= cap, "CAPACITY_COPY_BOUND")?;
        self.take(n)
    }
    fn end(&self) -> Check {
        need(self.at == self.bytes.len(), "CAPACITY_COPY_TRAILING")
    }
}
fn signature(key: [u8; 32], domain: &[u8], kind: u8, body: &[u8], sig: &[u8]) -> Check {
    cec_core::pndr_send_protection::verify_service_signature(key, domain, kind, body, sig)
        .map_err(|_| "CAPACITY_COPY_SIGNATURE")
}
// Canonical Association is object,length,digest,grant,generation,request.
// S09 receipts place request before object and generation at the end.
fn receipt_association(receipt: &[u8]) -> Check<[u8; 140]> {
    need(receipt.len() == 318, "CAPACITY_COPY_RECEIPT_LENGTH")?;
    let mut out = [0u8; 140];
    let mut at = 0;
    for part in [
        &receipt[170..202],
        &receipt[202..206],
        &receipt[206..238],
        &receipt[106..138],
        &receipt[246..254],
        &receipt[138..170],
    ] {
        out[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    Ok(out)
}
fn audit_copies(
    f: &Fixture,
    raw: &[u8],
    target: &[u8],
    recipient: &crate::pndr_send_contact::CheckedReceivingPolicy,
    recovery: &RecoveryEnrollment,
    worker: &crate::wallet_store::pndr_recovery::PinnedArchiveWorker,
) -> Check {
    need(raw.len() <= 145000, "CAPACITY_COPY_BOUND")?;
    need(
        recipient.locator() == recovery.protected_key.digest(),
        "CAPACITY_COPY_KEY_DEPENDENCY",
    )?;
    let key = worker
        .recover_delivery_key(
            &recovery.original,
            &recovery.backend,
            recovery.protected_key.ciphertext(),
            &f.cases,
        )
        .map_err(|_| "CAPACITY_ORIGINAL_KEY_RECOVERY")?;
    need(
        key.delivery_public() == recipient.delivery_key(),
        "CAPACITY_ORIGINAL_DELIVERY_KEY",
    )?;
    let grant = key.grant(Purpose::Note);
    need(
        grant.context() == recipient.context(),
        "CAPACITY_ORIGINAL_KEY_CONTEXT",
    )?;
    let mut r = Wire { bytes: raw, at: 0 };
    need(
        r.take(11)? == b"PNDRS17CAP\x02" && r.take(5)? == [1u8; 5] && r.byte()? == 2,
        "CAPACITY_FACETS_AND_COPY_COUNT",
    )?;
    let digest: [u8; 32] = Sha256::digest(target).into();
    let mut peers = std::collections::BTreeSet::new();
    for expected_state in 0..2u8 {
        let mut c = Wire {
            bytes: r.blob(70000)?,
            at: 0,
        };
        need(c.byte()? == expected_state, "CAPACITY_COPY_STATE")?;
        let network = c.id()?;
        let service = c.id()?;
        let public = c.id()?;
        let namespace = c.id()?;
        need(
            network == recipient.context().network() && peers.insert((service, namespace)),
            "CAPACITY_COPY_PROVISIONED_SCOPE",
        )?;
        let mut id_bytes = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
        id_bytes.extend(public);
        let service_id: [u8; 32] = Sha256::digest(&id_bytes).into();
        need(service_id == service, "CAPACITY_COPY_SERVICE_PIN")?;
        let association = c.take(140)?;
        let receipt = c.blob(318)?;
        let bytes = c.blob(65536)?;
        let protected = c.blob(1619)?;
        c.end()?;
        need(
            bytes == target && receipt.len() == 318 && receipt.starts_with(b"PNDRS09A\x01\x01"),
            "CAPACITY_COPY_EXACT_READBACK",
        )?;
        need(
            receipt[10..42] == network
                && receipt[42..74] == service
                && receipt[74..106] == namespace,
            "CAPACITY_COPY_EXACT_SCOPE",
        )?;
        signature(
            public,
            b"CEC-PNDR-S09-AUTH\x01",
            2,
            &receipt[..254],
            &receipt[254..],
        )?;
        let actual = receipt_association(receipt)?;
        need(
            actual.as_slice() == association
                && association[36..68] == digest
                && u32::from_be_bytes(
                    association[32..36]
                        .try_into()
                        .map_err(|_| "CAPACITY_COPY_LENGTH")?,
                ) as usize
                    == target.len()
                && u64::from_be_bytes(
                    association[100..108]
                        .try_into()
                        .map_err(|_| "CAPACITY_COPY_GENERATION")?,
                ) == recipient.context().generation(),
            "CAPACITY_COPY_EXACT_ASSOCIATION",
        )?;
        if expected_state == 0 {
            need(protected.is_empty(), "CAPACITY_STAGED_COPY_NOT_MISLABELLED")?;
        } else {
            need(
                protected.len() >= 585 && protected.starts_with(b"PNDRS10P\x01\x02\x01"),
                "CAPACITY_PROTECTED_COPY_RECEIPT",
            )?;
            let end = protected.len() - 64;
            let body = &protected[..end];
            signature(public, b"CEC-PNDR-S10-AUTH\x01", 3, body, &protected[end..])?;
            need(
                body[11..43] == network
                    && body[43..75] == service
                    && body[75..107] == namespace
                    && body[380] == 1
                    && body.len() == 521
                    && body[381..521] == *association,
                "CAPACITY_PROTECTED_COPY_EXACT_MEMBER",
            )?;
        }
        // This scoped child receives only the original recipient delivery key;
        // no key material enters a sender, provider, or seal request.
        let opened = crate::pndr_envelope::open(
            &f.worker,
            &grant,
            bytes,
            std::time::Duration::from_secs(30),
        )
        .map_err(|_| "CAPACITY_INTENDED_RECEIVER_OPEN")?;
        let package = opened.package().map_err(|_| "CAPACITY_CANONICAL_NOTE")?;
        need(
            opened.request_bound()
                && package.role == recipient.context().role()
                && package.generation == recipient.context().generation()
                && package.opening.address == recipient.destination(),
            "CAPACITY_ORIGINAL_NOTE_RECOVERY",
        )?;
    }
    r.end()?;
    // Location inventory is separate from the unique-content obligation DAG.
    // Both copies remain encrypted by the original enrolled recoverable key.
    write_private_new(&f.cases.join("capacity-copy-inventory"), raw)?;
    let context = recipient.context().encode();
    write_private_new(
        &f.cases.join("capacity-copy-dependency"),
        &encode_private(&(context.as_slice(), recipient.locator(), digest))?,
    )
}
pub(super) fn before_upload(
    f: &Fixture,
    endpoint: &Path,
    coordinator: &Arc<Mutex<Coordinator>>,
    actor: &cases::ActorCases<'_>,
    target: &[u8],
    recipient: &crate::pndr_send_contact::CheckedReceivingPolicy,
    recovery: &RecoveryEnrollment,
    worker: &crate::wallet_store::pndr_recovery::PinnedArchiveWorker,
) -> Check {
    actor.guarded_manual_and_export(None)?;
    let (before, dispatch, export, successes) = {
        let mut c = coordinator
            .lock()
            .map_err(|_| "CAPACITY_COORDINATOR_LOCK")?;
        let command = c.command;
        (
            cases::NativeSnapshot::take(&mut c.wallet, command)?,
            cases::sink_bytes(&c.dispatch)?,
            cases::sink_bytes(&c.export)?,
            c.successful_sinks,
        )
    };
    let raw = protect::coordinator_request(endpoint, 28, target)
        .map_err(|_| "CAPACITY_ACTUAL_PROVIDER_FACETS")?;
    audit_copies(f, &raw, target, recipient, recovery, worker)?;
    {
        let mut c = coordinator
            .lock()
            .map_err(|_| "CAPACITY_COORDINATOR_LOCK")?;
        let command = c.command;
        before.matches(&mut c.wallet, command)?;
        need(
            cases::sink_bytes(&c.dispatch)? == dispatch
                && cases::sink_bytes(&c.export)? == export
                && c.successful_sinks == successes,
            "CAPACITY_ACTUAL_PROVIDER_NO_NATIVE_EGRESS",
        )?;
    }
    actor.guarded_manual_and_export(None)
}
pub(super) fn expire(
    f: &Fixture,
    endpoint: &Path,
    enrollment: &[u8],
    obligation: &protect::Obligation,
    archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
    clock: &Path,
    coordinator: &Arc<Mutex<Coordinator>>,
    actor: &cases::ActorCases<'_>,
    observations: &crate::pndr_s17_observed_actor::Observer,
) -> Check {
    let source = |until| {
        protect::SocketProtectionSource::enrolled(
            endpoint.into(),
            enrollment,
            obligation.clone(),
            archive.clone(),
            clock.into(),
            until,
        )
        .map_err(|_| "CAPACITY_ORIGINAL_SOURCE")
    };
    let mut current = source(140)?;
    current
        .refresh()
        .map_err(|_| "CAPACITY_CURRENT_ASSURANCE_POSITIVE")?;
    need(
        read_private(clock, 8)?.as_slice() == 100u64.to_be_bytes(),
        "CAPACITY_CLOCK_INITIAL",
    )?;
    let advanced = clock.with_file_name("clock-expiry-transition");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&advanced)
        .map_err(|_| "CAPACITY_CLOCK_WRITE")?;
    file.write_all(&140u64.to_be_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| "CAPACITY_CLOCK_WRITE")?;
    drop(file);
    fs::rename(&advanced, clock).map_err(|_| "CAPACITY_CLOCK_ADVANCE")?;
    fs::File::open(clock.parent().ok_or("CAPACITY_CLOCK_PARENT")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "CAPACITY_CLOCK_DURABILITY")?;
    let mut expired = source(141)?;
    need(
        matches!(expired.refresh(), Err(protect::Error::Authority)),
        "CAPACITY_ACTUAL_EXPIRED_ASSURANCE",
    )?;
    coordinator
        .lock()
        .map_err(|_| "CAPACITY_COORDINATOR_LOCK")?
        .protection_source = Some(observations.source(Box::new(source(141)?)));
    // Each helper requires a NEW completed actual backend refusal and the
    // same-attempt completed source Error::Authority. Resume acceptance alone
    // is insufficient: the automatic helper also awaits its exact real turn.
    actor.guarded_manual_and_export(Some(protect::Error::Authority))?;
    actor.guarded_automatic_retry(protect::Error::Authority)?;
    need(
        read_private(clock, 8)?.as_slice() == 140u64.to_be_bytes(),
        "CAPACITY_CLOCK_NEVER_REWOUND",
    )?;
    write_private_new(
        &f.cases.join("capacity-expiry-complete"),
        b"CAPACITY_AND_REAL_EXPIRY_COMPLETE\n",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_association_keeps_generation_before_request() {
        let object = [0x11u8; 32];
        let digest = [0x33u8; 32];
        let grant = [0x44u8; 32];
        let request: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let length = 1875u32.to_be_bytes();
        let generation = 0x0123456789abcdefu64.to_be_bytes();
        let mut receipt = [0u8; 318];
        // Independent S09 field positions, deliberately nontrivial request
        // and generation so their old transposition cannot pass.
        receipt[106..138].copy_from_slice(&grant);
        receipt[138..170].copy_from_slice(&request);
        receipt[170..202].copy_from_slice(&object);
        receipt[202..206].copy_from_slice(&length);
        receipt[206..238].copy_from_slice(&digest);
        receipt[246..254].copy_from_slice(&generation);
        // Independently specified canonical Association positions.
        let mut expected = [0u8; 140];
        expected[0..32].copy_from_slice(&object);
        expected[32..36].copy_from_slice(&length);
        expected[36..68].copy_from_slice(&digest);
        expected[68..100].copy_from_slice(&grant);
        expected[100..108].copy_from_slice(&generation);
        expected[108..140].copy_from_slice(&request);
        let actual = receipt_association(&receipt).expect("CAPACITY_SYNTHETIC_RECEIPT");
        assert!(actual == expected, "CAPACITY_CANONICAL_ASSOCIATION_LAYOUT");
        assert!(actual[100..108] == generation, "CAPACITY_GENERATION_FIELD");
        assert!(actual[108..140] == request, "CAPACITY_REQUEST_FIELD");
        assert!(
            receipt_association(&receipt[..317]).is_err(),
            "CAPACITY_RECEIPT_BOUND"
        );
    }
}
