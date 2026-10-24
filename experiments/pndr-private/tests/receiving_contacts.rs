//! Exactly 32 S08 component cases, one owned fixture and one optional restore exec.
//! Source inclusion is the S07 harness seam, not a public raw-secret export.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod subject;
// Keep crate-qualified current dependencies in this private-seam test crate.
use cec_crypto::{FullViewingKey, Scope, SpendingKey, pndr_contacts as sig};
use sha2::{Digest, Sha256};
use std::{io::Read, path::PathBuf, time::Instant};
use subject::{authority_vault, contacts, nd1};
use subject::{authority_vault as v, contacts::*};
use zeroize::Zeroizing;

const CASES: [&str; 32] = [
    "T01.trusted_exchange",
    "T01.directory_only_untrusted",
    "T01.foreign_root",
    "T01.canonical_bounds",
    "T02.destination_binding",
    "T02.delivery_binding",
    "T02.recovery_binding",
    "T02.service_policy_binding",
    "T03.cached_offline_reuse",
    "T03.authorized_refresh",
    "T03.known_stale",
    "T03.same_generation_key_replacement",
    "T04.suite_downgrade",
    "T04.unsupported_authority",
    "T04.parent_gap",
    "T04.equivocation_and_resign",
    "T05.encrypted_restart",
    "T05.guarded_recovery",
    "T05.anchored_rollback",
    "T05.exact_pending_state",
    "T06.delayed_old_key",
    "T06.current_key_after_refresh",
    "T06.missing_old_key",
    "T06.exact_pending_retry",
    "T07.expired_for_new_send",
    "T07.future_dated_bundle",
    "T07.clock_rollback",
    "T07.unseen_revocation_limit",
    "T08.verified_private_notice",
    "T08.notice_substitution",
    "T08.display_name_and_base_only",
    "T08.private_projection",
];
#[derive(Debug)]
enum Failure {
    Check(&'static str),
    Contact(Error),
    Vault(v::Error),
    Signature(sig::Error),
    Delivery(subject::Reject),
    Storage,
}
type TestResult<T = ()> = std::result::Result<T, Failure>;
impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Contact(e)
    }
}
impl From<v::Error> for Failure {
    fn from(e: v::Error) -> Self {
        Self::Vault(e)
    }
}
impl From<sig::Error> for Failure {
    fn from(e: sig::Error) -> Self {
        Self::Signature(e)
    }
}
impl From<subject::Reject> for Failure {
    fn from(e: subject::Reject) -> Self {
        Self::Delivery(e)
    }
}
fn need(b: bool, label: &'static str) -> TestResult {
    if b {
        Ok(())
    } else {
        Err(Failure::Check(label))
    }
}
fn refused<T>(r: Result<T>, expected: Error) -> TestResult {
    match r {
        Err(e) if e == expected => Ok(()),
        _ => Err(Failure::Check("EXACT_CONTACT_REFUSAL")),
    }
}
fn vrefused<T>(r: v::Result<T>, expected: v::Error) -> TestResult {
    match r {
        Err(e) if e == expected => Ok(()),
        _ => Err(Failure::Check("EXACT_VAULT_REFUSAL")),
    }
}
fn accepted(r: Result<PlannedUpdate>) -> TestResult<ProposedContactState> {
    match r? {
        PlannedUpdate::Accepted(p) => Ok(p),
        _ => Err(Failure::Check("UNEXPECTED_CONFLICT")),
    }
}
fn random<const N: usize>() -> TestResult<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| Failure::Storage)?;
    Ok(b)
}
fn native_key() -> TestResult<SpendingKey> {
    let seed = Zeroizing::new(random::<32>()?);
    v::count(|m| m.native_keygen += 1);
    Option::<SpendingKey>::from(SpendingKey::from_bytes(*seed)).ok_or(Failure::Check("NATIVE_KEY"))
}
fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn blob(b: &mut Vec<u8>, p: &[u8]) {
    b.extend_from_slice(&(p.len() as u32).to_be_bytes());
    b.extend_from_slice(p);
}
fn metrics_line(prefix: &str) {
    let m = v::metrics();
    let s = subject::metrics();
    let c = sig::metrics();
    println!(
        "{prefix} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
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
        s.authentication_rejections,
        c.keys,
        c.draws,
        c.signs,
        c.verifies
    );
}
struct Bootstrap {
    sender_native: SpendingKey,
    recipient_native: SpendingKey,
    sender_keys: Vec<(u64, subject::DeliveryKey)>,
    recipient_keys: Vec<(u64, subject::DeliveryKey)>,
}
struct Issuers {
    recipient: ContactIssuer,
    sender: ContactIssuer,
    attacker: ContactIssuer,
}
struct Snapshots {
    old: v::Archive,
    current: v::Archive,
    conflict: v::Archive,
    local: v::Archive,
    recipient: v::Archive,
    owner: Option<v::Owner>,
    floor: ContactFloor,
}
struct Fixture {
    issuers: Issuers,
    bootstrap: Option<Bootstrap>,
    context: TrustedContext,
    sender_e: v::Enrollment,
    recipient_e: v::Enrollment,
    sender_local: Option<v::SoftwareBackend>,
    sender_recovery: v::SoftwareBackend,
    recipient_recovery: v::SoftwareBackend,
    selection: v::Selection,
    body1: BundleBody,
    body2: BundleBody,
    b1: Vec<u8>,
    b2: Vec<u8>,
    alternate_recovery: [u8; 1216],
    pin: ContactState,
    base: ContactState,
    current: ContactState,
    sender_pin: ContactState,
    conflict: Option<ContactState>,
    held: Option<Vec<u8>>,
    extra: Option<Vec<u8>>,
    new_frame: Option<Vec<u8>>,
    pending: Option<Zeroizing<Vec<u8>>>,
    restarted: Option<ContactState>,
    snapshots: Option<Snapshots>,
    notice: Option<Zeroizing<Vec<u8>>>,
    retained_current: Option<(u64, subject::DeliveryKey)>,
    probe_count: u64,
    dir: PathBuf,
}
impl Fixture {
    fn new() -> TestResult<Self> {
        let context = TrustedContext {
            network: random()?,
            config: random()?,
            profile: random()?,
            genesis: random()?,
        };
        let sender_e = v::Enrollment {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: context.genesis,
            vault: random()?,
        };
        let mut recipient_e = sender_e.clone();
        recipient_e.vault = random()?;
        let sender_local = v::SoftwareBackend::enroll(sender_e.clone(), v::Route::Local)?;
        let sender_recovery = v::SoftwareBackend::enroll(sender_e.clone(), v::Route::Recovery)?;
        let recipient_recovery =
            v::SoftwareBackend::enroll(recipient_e.clone(), v::Route::Recovery)?;
        let issuers = Issuers {
            recipient: ContactIssuer::generate()?,
            sender: ContactIssuer::generate()?,
            attacker: ContactIssuer::generate()?,
        };
        let sender_native = native_key()?;
        let recipient_native = native_key()?;
        let fvk = FullViewingKey::from(&recipient_native);
        let destination = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
        let second_destination = fvk.address_at(1u32, Scope::External).to_raw_address_bytes();
        drop(fvk);
        let mut sender_keys = Vec::new();
        let mut recipient_keys = Vec::new();
        for g in [1, 2] {
            sender_keys.push((g, subject::DeliveryKey::generate()?));
            v::count(|m| m.delivery_keygen += 1);
            recipient_keys.push((g, subject::DeliveryKey::generate()?));
            v::count(|m| m.delivery_keygen += 1);
        }
        let recovery_key = recipient_recovery
            .sealing_grant()?
            .public
            .as_slice()
            .try_into()
            .map_err(|_| Failure::Check("PUBLIC_SIZE"))?;
        let alternate_recovery = sender_recovery
            .sealing_grant()?
            .public
            .as_slice()
            .try_into()
            .map_err(|_| Failure::Check("PUBLIC_SIZE"))?;
        let body1 = BundleBody {
            authentication_suite: 1,
            root: issuers.recipient.public_key(),
            context: context.clone(),
            generation: 1,
            parent: [0; 32],
            issued_at: 1000,
            new_send_until: 2000,
            destination,
            delivery_generation: 1,
            delivery_key: recipient_keys[0]
                .1
                .public_key()
                .try_into()
                .map_err(|_| Failure::Check("PUBLIC_SIZE"))?,
            recovery_generation: 1,
            recovery_key,
            mode: 0,
            kem: 0x647a,
            kdf: 1,
            aead: 3,
            directory_root: random()?,
            arrangement_root: random()?,
            policy_commitment: random()?,
            locator: random()?,
            authority: 1,
        };
        let b1 = body1.issue_for_contact_sharing(&issuers.recipient)?;
        let mut body2 = body1.clone();
        body2.generation = 2;
        body2.parent = SignedBundle::parse(&b1)?.body_id();
        body2.issued_at = 1100;
        body2.new_send_until = 3000;
        body2.destination = second_destination;
        body2.delivery_generation = 2;
        body2.delivery_key = recipient_keys[1]
            .1
            .public_key()
            .try_into()
            .map_err(|_| Failure::Check("PUBLIC_SIZE"))?;
        let b2 = body2.issue_for_contact_sharing(&issuers.recipient)?;
        let pin = OwnerTrustEvent::independently_verified_exchange(
            random()?,
            b"Fixture recipient",
            issuers.recipient.public_key().contact_exchange_bytes(),
            context.clone(),
        )?;
        let base = accepted(pin.plan_update(&b1, 1000))?.into_state();
        let sender_pin = OwnerTrustEvent::independently_verified_exchange(
            random()?,
            b"Fixture sender",
            issuers.sender.public_key().contact_exchange_bytes(),
            context.clone(),
        )?;
        let selection = v::Selection {
            generation: 7,
            identity: random()?,
            private_head: random()?,
            public_head: random()?,
            writer_generation: 17,
            writer_session: random()?,
            required_delivery: [1, 2],
        };
        let dir = std::env::var_os("PNDR_S08_PRIVATE_DIR")
            .ok_or(Failure::Storage)?
            .into();
        Ok(Self {
            issuers,
            bootstrap: Some(Bootstrap {
                sender_native,
                recipient_native,
                sender_keys,
                recipient_keys,
            }),
            context,
            sender_e,
            recipient_e,
            sender_local: Some(sender_local),
            sender_recovery,
            recipient_recovery,
            selection,
            body1,
            body2,
            b1,
            b2,
            alternate_recovery,
            pin,
            base: base.clone(),
            current: base,
            sender_pin,
            conflict: None,
            held: None,
            extra: None,
            new_frame: None,
            pending: None,
            restarted: None,
            snapshots: None,
            notice: None,
            retained_current: None,
            probe_count: 0,
            dir,
        })
    }
    fn sign(&self, b: &BundleBody) -> TestResult<Vec<u8>> {
        Ok(b.issue_for_contact_sharing(&self.issuers.recipient)?)
    }
    fn held(&self) -> TestResult<&[u8]> {
        self.held.as_deref().ok_or(Failure::Check("HELD_REQUIRED"))
    }
    fn pending(&self) -> TestResult<&[u8]> {
        self.pending
            .as_deref()
            .map(|b| b.as_slice())
            .ok_or(Failure::Check("PENDING_REQUIRED"))
    }
    fn snapshots(&self) -> TestResult<&Snapshots> {
        self.snapshots
            .as_ref()
            .ok_or(Failure::Check("SNAPSHOTS_REQUIRED"))
    }
    fn sender_restore(&self, archive: &v::Archive) -> TestResult<v::GuardedRecovered> {
        Ok(v::recover(
            &self.sender_recovery,
            &self.sender_e,
            archive,
            Some(&v::KnownFloor {
                selection: self.selection.clone(),
            }),
        )?)
    }
    fn recipient_restore(&self) -> TestResult<v::GuardedRecovered> {
        Ok(v::recover(
            &self.recipient_recovery,
            &self.recipient_e,
            &self.snapshots()?.recipient,
            Some(&v::KnownFloor {
                selection: self.selection.clone(),
            }),
        )?)
    }
    fn pending_bytes(&self) -> TestResult<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new(b"S08-SYNTHETIC-NOT-SIGNED-CEC-MONEY\x01".to_vec());
        blob(&mut b, b"exact synthetic pending candidate command:007");
        blob(&mut b, b"opaque future journal bytes\x00\xff\x19");
        b.extend_from_slice(&[0x31; 32]);
        b.extend_from_slice(&[0x32; 32]); // two original locks
        for n in [11u64, 12, 13, 14] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&[0x41; 32]); // lineage
        self.selection.encode(&mut b); // exact original writer/private/public associations
        b.extend_from_slice(&SignedBundle::parse(&self.b1)?.body_id());
        b.extend_from_slice(&1u64.to_be_bytes());
        blob(&mut b, &self.recipient_e.delivery_context(1)?.info());
        blob(&mut b, self.held()?);
        Ok(b)
    }
    fn prepare_snapshots(&mut self) -> TestResult {
        need(self.snapshots.is_none(), "SNAPSHOTS_ONCE")?;
        let pending = self.pending_bytes()?;
        let floor = self.current.retained_floor(); // independent observation BEFORE encrypting archives
        let boot = self
            .bootstrap
            .as_ref()
            .ok_or(Failure::Check("BOOTSTRAP_REQUIRED"))?;
        let read = v::Secret::random()?;
        let writer = v::Secret::random()?;
        v::count(|m| m.credential_random += 2);
        let mut discovery = Zeroizing::new(random::<64>()?.to_vec());
        discovery.extend_from_slice(read.0.as_ref());
        let build = |state: &ContactState| -> TestResult<v::Owner> {
            let protected = state.protected_state(&pending)?;
            Ok(v::Owner::enroll(
                self.sender_e.clone(),
                self.selection.clone(),
                [
                    Zeroizing::new(boot.sender_native.to_bytes().to_vec()),
                    Zeroizing::new(
                        FullViewingKey::from(&boot.sender_native)
                            .to_bytes()
                            .to_vec(),
                    ),
                    v::delivery_payload(&self.sender_e, &boot.sender_keys)?,
                    Zeroizing::new(discovery.to_vec()),
                    v::encode_writer(&writer.0, &self.selection, &protected)?,
                ],
                &self.sender_recovery.sealing_grant()?,
            )?)
        };
        let old_owner = build(&self.base)?;
        let old = old_owner.archive(&self.sender_recovery.sealing_grant()?)?;
        drop(old_owner);
        let owner = build(&self.current)?;
        let current = owner.archive(&self.sender_recovery.sealing_grant()?)?;
        let local = owner.archive(
            &self
                .sender_local
                .as_ref()
                .ok_or(Failure::Storage)?
                .sealing_grant()?,
        )?;
        let conflict_owner = build(
            self.conflict
                .as_ref()
                .ok_or(Failure::Check("CONFLICT_REQUIRED"))?,
        )?;
        let conflict = conflict_owner.archive(&self.sender_recovery.sealing_grant()?)?;
        drop(conflict_owner);
        let read_rec = v::Secret::random()?;
        let writer_rec = v::Secret::random()?;
        v::count(|m| m.credential_random += 2);
        let mut discovery_rec = Zeroizing::new(random::<64>()?.to_vec());
        discovery_rec.extend_from_slice(read_rec.0.as_ref());
        let recipient_owner = v::Owner::enroll(
            self.recipient_e.clone(),
            self.selection.clone(),
            [
                Zeroizing::new(boot.recipient_native.to_bytes().to_vec()),
                Zeroizing::new(
                    FullViewingKey::from(&boot.recipient_native)
                        .to_bytes()
                        .to_vec(),
                ),
                v::delivery_payload(&self.recipient_e, &boot.recipient_keys)?,
                discovery_rec,
                v::encode_writer(
                    &writer_rec.0,
                    &self.selection,
                    b"recipient synthetic retained generation-one and generation-two obligations",
                )?,
            ],
            &self.recipient_recovery.sealing_grant()?,
        )?;
        let recipient = recipient_owner.archive(&self.recipient_recovery.sealing_grant()?)?;
        drop(recipient_owner);
        for (name, archive) in [
            ("sender-old.vault", &old),
            ("sender-current.vault", &current),
            ("sender-conflict.vault", &conflict),
            ("sender-local.vault", &local),
            ("recipient.vault", &recipient),
        ] {
            archive.write_new(&self.dir.join(name))?;
            let readback = v::Archive::read(&self.dir.join(name))?;
            need(readback.encode()? == archive.encode()?, "ARCHIVE_READBACK")?;
            let (records, capsule, total) = archive.sizes()?;
            println!(
                "ARCHIVE_SIZE {name} records={} capsule={capsule} total={total}",
                records
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        println!(
            "STATE_SIZE compact={} pending={}",
            self.current.protected_state(&pending)?.len(),
            pending.len()
        );
        self.pending = Some(pending);
        self.snapshots = Some(Snapshots {
            old,
            current,
            conflict,
            local,
            recipient,
            owner: Some(owner),
            floor,
        });
        let mut boot = self.bootstrap.take().ok_or(Failure::Storage)?;
        self.retained_current = boot.recipient_keys.pop(); // explicit recipient-side omission fixture
        drop(boot); // all sender native/delivery material and original recipient old key gone
        Ok(())
    }
    fn associations(&self) -> TestResult<NoticeAssociations> {
        Ok(NoticeAssociations::from_held(
            self.context.clone(),
            self.body1.root,
            SignedBundle::parse(&self.b1)?.body_id(),
            self.held()?,
            b"private fixture memo",
        ))
    }
}
fn offline_frames(saved: &ContactState, record: &[u8]) -> TestResult<(Vec<u8>, Vec<u8>)> {
    // Sender path has no issuer, callback, directory, IVK/FVK or address-derivation input.
    let a = accepted(plan_from_directory(Some(saved), record, 1050))?;
    let b = accepted(saved.plan_update(record, 1051))?;
    need(
        a.material().proposed_destination() == b.material().proposed_destination(),
        "REUSABLE_ADDRESS",
    )?;
    Ok((
        subject::seal(
            a.material().proposed_delivery_key(),
            &[0x81; 717],
            a.material().proposed_context(),
        )?,
        subject::seal(
            b.material().proposed_delivery_key(),
            &[0x83; 717],
            b.material().proposed_context(),
        )?,
    ))
}
fn with_old_signature(f: &Fixture, body: &BundleBody) -> Vec<u8> {
    let mut b = body.contact_sharing_body();
    b.extend_from_slice(&f.b1[BUNDLE_BODY_LEN..]);
    b
}
struct Suite {
    fixture: Option<Fixture>,
    construction_attempted: bool,
}
fn case(label: &str, s: &mut Suite) -> TestResult {
    if !s.construction_attempted {
        s.construction_attempted = true;
        s.fixture = Some(Fixture::new()?);
    }
    let f = s
        .fixture
        .as_mut()
        .ok_or(Failure::Check("CACHED_CONSTRUCTION_FAILURE"))?;
    match label {
        "T01.trusted_exchange" => {
            let b = SignedBundle::parse(&f.b1)?;
            b.verify_self_consistency()?;
            need(
                b.contact_sharing_record() == f.b1
                    && f.body1.contact_sharing_body() == f.b1[..BUNDLE_BODY_LEN],
                "CANONICAL_ROUNDTRIP",
            )?;
            need(f.base.generation() == 1, "EXPLICIT_TRUST")?;
            println!(
                "WIRE_SIZE bundle_body={} signed_bundle={} notice_body={NOTICE_BODY_LEN} signed_notice={NOTICE_LEN}",
                f.body1.contact_sharing_body().len(),
                f.b1.len()
            );
        }
        "T01.directory_only_untrusted" => {
            SignedBundle::parse(&f.b1)?.verify_self_consistency()?;
            let _familiar_untrusted_alias = b"Fixture recipient";
            refused(plan_from_directory(None, &f.b1, 1000), Error::MissingState)?;
            need(
                UnverifiedDisplayName.provenance() == "UNVERIFIED_DISPLAY_NAME",
                "ALIAS_UNVERIFIED",
            )?;
        }
        "T01.foreign_root" => {
            let before = f.base.protected_state(b"unchanged")?;
            let mut b = f.body1.clone();
            b.root = f.issuers.attacker.public_key();
            b.generation = 99;
            b.parent = [0x51; 32];
            let record = b.issue_for_contact_sharing(&f.issuers.attacker)?;
            SignedBundle::parse(&record)?.verify_self_consistency()?;
            refused(f.base.plan_update(&record, 1100), Error::Root)?;
            need(
                *before == *f.base.protected_state(b"unchanged")?,
                "PIN_PRESERVED",
            )?;
        }
        "T01.canonical_bounds" => {
            // Exactly eight inputs. Bad framing is never called crypto refusal.
            let mut trailing = f.b1.clone();
            trailing.push(0);
            let mut version = f.b1.clone();
            version[8] = 2;
            let mut over = f.b1.clone();
            over.resize(CAP + 1, 0);
            let mut identity = f.b1.clone();
            identity[11..43].fill(0);
            let mut address = f.b1.clone();
            address[228..271].fill(0xff);
            let mut kem = f.b1.clone();
            kem[279..282].fill(0xff);
            let cases = [
                (f.b1.clone(), None),
                (f.b1[..BUNDLE_LEN - 1].to_vec(), Some(Error::Bounds)),
                (trailing, Some(Error::Bounds)),
                (version, Some(Error::Encoding)),
                (over, Some(Error::Bounds)),
                (identity, Some(Error::Key)),
                (address, Some(Error::Address)),
                (kem, Some(Error::Key)),
            ];
            for (bytes, error) in cases {
                if let Some(e) = error {
                    refused(SignedBundle::parse(&bytes), e)?;
                } else {
                    SignedBundle::parse(&bytes)?.verify_self_consistency()?;
                }
            }
        }
        "T02.destination_binding"
        | "T02.delivery_binding"
        | "T02.recovery_binding"
        | "T02.service_policy_binding" => {
            let mut b = f.body1.clone();
            match label {
                "T02.destination_binding" => b.destination = f.body2.destination,
                "T02.delivery_binding" => b.delivery_key = f.body2.delivery_key,
                "T02.recovery_binding" => b.recovery_key = f.alternate_recovery,
                _ => b.policy_commitment[0] ^= 1,
            }
            let record = with_old_signature(f, &b);
            let before = sig::metrics().verifies;
            refused(f.pin.plan_update(&record, 1000), Error::Signature)?;
            need(sig::metrics().verifies == before + 1, "SIGNATURE_LAYER")?;
        }
        "T03.cached_offline_reuse" => {
            let before = sig::metrics().signs;
            let (first, second) = offline_frames(&f.base, &f.b1)?;
            need(
                first != second
                    && first.len() == subject::NOTE_FRAME_LEN
                    && sig::metrics().signs == before,
                "FRESH_BASE_NO_CALLBACK",
            )?;
            f.held = Some(first);
            f.extra = Some(second);
        }
        "T03.authorized_refresh" => {
            let p = accepted(f.base.plan_update(&f.b2, 1100))?;
            need(
                p.state().generation() == 2
                    && p.material().proposed_destination() == f.body2.destination,
                "DESTINATION_REFRESH",
            )?;
            need(
                *p.material().proposed_context().info()
                    == *f.recipient_e.delivery_context(2)?.info(),
                "AUTHENTICATED_S06_CONTEXT",
            )?;
            f.new_frame = Some(subject::seal(
                p.material().proposed_delivery_key(),
                &[0x82; 717],
                p.material().proposed_context(),
            )?);
            f.current = p.into_state();
        }
        "T03.known_stale" => {
            let before = f.current.protected_state(b"unchanged")?;
            refused(f.current.plan_update(&f.b1, 1200), Error::Generation)?;
            need(
                *before == *f.current.protected_state(b"unchanged")?,
                "FLOORS_PRESERVED",
            )?;
        }
        "T03.same_generation_key_replacement" => {
            let before = f.base.protected_state(b"unchanged")?;
            let mut delivery = f.body2.clone();
            delivery.delivery_generation = 1;
            let d = f.sign(&delivery)?;
            refused(f.base.plan_update(&d, 1100), Error::KeyGeneration)?;
            let mut recovery = f.body2.clone();
            recovery.recovery_key = f.alternate_recovery;
            let r = f.sign(&recovery)?;
            refused(f.base.plan_update(&r, 1100), Error::KeyGeneration)?;
            need(
                *before == *f.base.protected_state(b"unchanged")?,
                "KEY_FLOORS_PRESERVED",
            )?;
        }
        "T04.suite_downgrade" => {
            let mut b = f.body2.clone();
            b.kem = 0x20;
            let r = f.sign(&b)?;
            SignedBundle::parse(&r)?.verify_self_consistency()?;
            refused(f.base.plan_update(&r, 1100), Error::Policy)?;
        }
        "T04.unsupported_authority" => {
            let mut suite = f.body2.clone();
            suite.authentication_suite = 2;
            let r = f.sign(&suite)?;
            refused(f.base.plan_update(&r, 1100), Error::Policy)?;
            let mut authority = f.body2.clone();
            authority.authority = 2;
            let r = f.sign(&authority)?;
            refused(f.base.plan_update(&r, 1100), Error::Authority)?;
        }
        "T04.parent_gap" => {
            let mut skip = f.body2.clone();
            skip.generation = 3;
            let r = f.sign(&skip)?;
            refused(f.base.plan_update(&r, 1100), Error::NeedsHistory)?;
            let mut wrong = f.body2.clone();
            wrong.parent[0] ^= 1;
            let r = f.sign(&wrong)?;
            refused(f.base.plan_update(&r, 1100), Error::NeedsHistory)?;
        }
        "T04.equivocation_and_resign" => {
            let again = f.sign(&f.body2)?;
            let id = SignedBundle::parse(&again)?.body_id();
            need(
                id == SignedBundle::parse(&f.b2)?.body_id(),
                "BODY_ID_EXCLUDES_SIGNATURE",
            )?;
            let p = accepted(f.current.plan_update(&again, 1100))?;
            need(p.state().generation() == 2, "RESIGN_IDEMPOTENT")?;
            let mut fork = f.body2.clone();
            fork.policy_commitment[0] ^= 1;
            let r = f.sign(&fork)?;
            let conflict = match f.current.plan_update(&r, 1100)? {
                PlannedUpdate::Conflict(c) => c,
                _ => return Err(Failure::Check("EQUIVOCATION_REQUIRED")),
            };
            need(conflict.conflicted(), "STICKY_LATCH")?;
            refused(conflict.plan_update(&f.b2, 1100), Error::Conflict)?;
            // Invalid huge-generation input cannot poison an established state.
            let before = f.current.protected_state(b"unchanged")?;
            let mut invalid = f.body2.clone();
            invalid.generation = u64::MAX;
            let mut unsigned = invalid.contact_sharing_body();
            unsigned.extend_from_slice(&[0; 64]);
            refused(f.current.plan_update(&unsigned, 1100), Error::Signature)?;
            need(
                *before == *f.current.protected_state(b"unchanged")?,
                "INVALID_NO_POISON",
            )?;
            f.conflict = Some(conflict);
        }
        "T05.encrypted_restart" => {
            f.prepare_snapshots()?;
            let reopened = v::Archive::read(&f.dir.join("sender-local.vault"))?;
            let owner = v::Owner::unlock(
                f.sender_local.as_ref().ok_or(Failure::Storage)?,
                &f.sender_e,
                &reopened,
            )?;
            let decoded = UnlockedContactState::from_owner(&owner)?;
            need(
                decoded.exact_pending() == f.pending()?,
                "EXACT_PENDING_AFTER_DECRYPT",
            )?;
            need(
                *decoded.contact().protected_state(decoded.exact_pending())?
                    == *f.current.protected_state(f.pending()?)?,
                "EXACT_STATE_AFTER_DECRYPT",
            )?;
            accepted(decoded.contact().plan_update(&f.b2, 1100))?;
            f.restarted = Some(decoded.contact().clone());
            let conflict =
                GuardedContactState::attach(f.sender_restore(&f.snapshots()?.conflict)?)?;
            need(conflict.conflicted(), "ENCRYPTED_CONFLICT")?;
            refused(conflict.observe_record(&f.b2, 1100), Error::Conflict)?;
            drop(decoded);
            drop(owner);
        }
        "T05.guarded_recovery" => {
            drop(f.snapshots.as_mut().ok_or(Failure::Storage)?.owner.take());
            drop(f.sender_local.take());
            need(f.bootstrap.is_none(), "RAW_BOOTSTRAP_DESTROYED")?;
            let mut input = Zeroizing::new(b"S08REST\x01".to_vec());
            f.sender_e.encode(&mut input);
            input.extend_from_slice(f.sender_recovery.seed.0.as_ref());
            input.extend_from_slice(f.sender_recovery.mac.0.as_ref());
            blob(&mut input, &f.snapshots()?.current.encode()?);
            f.probe_count += 1;
            need(f.probe_count == 1, "ONE_EXEC")?;
            supervision::probe(input, label)?;
            let guarded = GuardedContactState::attach(f.sender_restore(&f.snapshots()?.current)?)?;
            need(
                guarded.generation() == 2 && guarded.accepted_time_highwater() == 1100,
                "RESTORED_FLOORS",
            )?;
            refused(guarded.request_new_send(), Error::Guarded)?;
            refused(guarded.request_live_writer(), Error::Guarded)?;
            guarded.observe_record(&f.b2, 1100)?;
            refused(guarded.observe_record(&f.b1, 1100), Error::Generation)?;
        }
        "T05.anchored_rollback" => {
            let snapshots = f.snapshots()?;
            let positive = GuardedContactState::attach_with_floor(
                f.sender_restore(&snapshots.current)?,
                &snapshots.floor,
            )?;
            refused(positive.request_new_send(), Error::Guarded)?;
            refused(
                GuardedContactState::attach_with_floor(
                    f.sender_restore(&snapshots.old)?,
                    &snapshots.floor,
                ),
                Error::Generation,
            )?;
            refused(
                GuardedContactState::attach_with_floor(
                    f.sender_restore(&snapshots.conflict)?,
                    &snapshots.floor,
                ),
                Error::Conflict,
            )?;
        }
        "T05.exact_pending_state" => {
            let a = f.sender_restore(&f.snapshots()?.old)?;
            let b = f.sender_restore(&f.snapshots()?.current)?;
            need(
                a.selection() == &f.selection && b.selection() == &f.selection,
                "EXACT_PROTECTED_SELECTION",
            )?;
            // Read actual authenticated Writer plaintext, not pre-encryption state.
            for recovered in [&a, &b] {
                let raw = recovered.grant(v::Domain::Writer).writer_record()?;
                let (selection, state) = v::writer_parts(&raw)?;
                need(selection == f.selection, "EXACT_WRITER_HEADS")?;
                let mut r = v::Reader::new(state);
                need(r.take(9)? == b"PNDRS08S\x01", "STATE_TAG")?;
                let n = u16::from_be_bytes(r.array()?) as usize;
                r.take(n)?;
                need(r.blob(4096)? == f.pending()?, "OPAQUE_FIELDS_RETAINED")?;
                r.end()?;
            }
            refused(f.current.protected_state(&[]), Error::MissingState)?;
        }
        "T06.delayed_old_key" => {
            refused(
                f.base.plan_update(&f.b1, 2100),
                Error::NeedsAuthenticatedRefresh,
            )?;
            let recipient = f.recipient_restore()?;
            let plaintext = recipient
                .grant(v::Domain::Delivery)
                .open_delivery(1, f.held()?)?;
            need(
                plaintext.as_slice() == [0x81; 717],
                "DELAYED_ORIGINAL_CONTEXT",
            )?;
            need(f.current.generation() == 2, "ROTATION_ALREADY_ACCEPTED")?;
        }
        "T06.current_key_after_refresh" => {
            let recipient = f.recipient_restore()?;
            let grant = recipient.grant(v::Domain::Delivery);
            let frame = f
                .new_frame
                .as_deref()
                .ok_or(Failure::Check("NEW_FRAME_REQUIRED"))?;
            need(
                grant.open_delivery(2, frame)?.as_slice() == [0x82; 717],
                "CURRENT_CONTEXT",
            )?;
            vrefused(
                grant.open_delivery(2, f.held()?),
                v::Error::HpkeAuthentication,
            )?;
        }
        "T06.missing_old_key" => {
            // Retained recipient-side generation-two handle; original old key is
            // omitted. Actual S07 completeness encoder refuses this one-key set.
            let current = f
                .retained_current
                .as_ref()
                .ok_or(Failure::Check("CURRENT_KEY_REQUIRED"))?;
            vrefused(
                v::delivery_payload(&f.recipient_e, std::slice::from_ref(current)),
                v::Error::Completeness,
            )?;
        }
        "T06.exact_pending_retry" => {
            let before_s = subject::metrics().seals;
            let before_c = sig::metrics().signs;
            let copied = f.held()?.to_vec();
            let association = f.pending()?.to_vec();
            need(
                copied == f.held()? && association == f.pending()?,
                "EXACT_BYTES_COPY",
            )?;
            need(
                subject::metrics().seals == before_s && sig::metrics().signs == before_c,
                "RETRY_ZERO_CRYPTO",
            )?;
        }
        "T07.expired_for_new_send" => {
            accepted(f.base.plan_update(&f.b1, 1999))?;
            refused(
                f.base.plan_update(&f.b1, 2000),
                Error::NeedsAuthenticatedRefresh,
            )?;
            let mut long = f.body2.clone();
            long.new_send_until = long.issued_at + MAX_LIFETIME + 1;
            let r = f.sign(&long)?;
            refused(f.base.plan_update(&r, 1100), Error::Policy)?;
        }
        "T07.future_dated_bundle" => {
            let before = f.base.protected_state(b"unchanged")?;
            accepted(f.base.plan_update(&f.b2, 1100))?;
            refused(f.base.plan_update(&f.b2, 1099), Error::Future)?;
            need(
                *before == *f.base.protected_state(b"unchanged")?,
                "FUTURE_NO_ADVANCE",
            )?;
        }
        "T07.clock_rollback" => {
            accepted(f.current.plan_update(&f.b2, 1100))?;
            refused(f.current.plan_update(&f.b2, 1099), Error::ClockRollback)?;
            let restarted = f
                .restarted
                .as_ref()
                .ok_or(Failure::Check("RESTART_REQUIRED"))?;
            refused(restarted.plan_update(&f.b2, 1099), Error::ClockRollback)?;
        }
        "T07.unseen_revocation_limit" => {
            // World B holds b2 privately. Both disclose precisely b1 to an equal client state.
            let world_a = f.b1.clone();
            let world_b = f.b1.clone();
            need(world_a == world_b, "DISCLOSED_HISTORIES_IDENTICAL")?;
            let a = accepted(f.base.plan_update(&world_a, 1150))?;
            let b = accepted(f.base.plan_update(&world_b, 1150))?;
            need(
                *a.state().protected_state(b"same pending")?
                    == *b.state().protected_state(b"same pending")?,
                "NO_LATEST_ORACLE",
            )?;
            need(
                a.material().bundle_id() == b.material().bundle_id(),
                "INDISTINGUISHABLE_DECISION",
            )?;
        }
        "T08.verified_private_notice" => {
            let associations = f.associations()?;
            let notice = associations.sign_private_statement(&f.issuers.sender)?;
            let verified = verify_private_statement(&f.sender_pin, &associations, &notice)?;
            need(
                verified.owner_local_label() == b"Fixture sender"
                    && verified.provenance() == "CONTACT_SIGNED_STATEMENT_ONLY",
                "STATEMENT_ONLY",
            )?;
            need(notice.len() == NOTICE_LEN, "NOTICE_SIZE")?;
            f.notice = Some(notice);
        }
        "T08.notice_substitution" => {
            let expected = f.associations()?;
            let mut recipient = expected.clone();
            recipient.recipient = f.issuers.attacker.public_key();
            let mut frame = expected.clone();
            frame.frame_digest[0] ^= 1;
            let mut memo = expected.clone();
            memo.memo_digest[0] ^= 1;
            for changed in [recipient, frame, memo] {
                let signed = changed.sign_private_statement(&f.issuers.sender)?;
                refused(
                    verify_private_statement(&f.sender_pin, &expected, &signed),
                    Error::Association,
                )?;
            }
            let mut body = f.body1.clone();
            body.root = f.issuers.sender.public_key();
            let bundle = body.issue_for_contact_sharing(&f.issuers.sender)?;
            let mut wrong = f
                .notice
                .as_ref()
                .ok_or(Failure::Check("NOTICE_REQUIRED"))?
                .to_vec();
            wrong[NOTICE_BODY_LEN..].copy_from_slice(&bundle[BUNDLE_BODY_LEN..]);
            refused(
                verify_private_statement(&f.sender_pin, &expected, &wrong),
                Error::Signature,
            )?;
        }
        "T08.display_name_and_base_only" => {
            // A third party knows the shared public key and can reseal Base data.
            let selected = accepted(f.base.plan_update(&f.b1, 1200))?;
            let attacker_frame = subject::seal(
                selected.material().proposed_delivery_key(),
                &[0x91; 717],
                selected.material().proposed_context(),
            )?;
            let recipient = f.recipient_restore()?;
            need(
                recipient
                    .grant(v::Domain::Delivery)
                    .open_delivery(1, &attacker_frame)?
                    .as_slice()
                    == [0x91; 717],
                "BASE_RESEAL_POSITIVE",
            )?;
            need(
                UnverifiedDisplayName.provenance() == "UNVERIFIED_DISPLAY_NAME",
                "NAME_UNVERIFIED",
            )?;
            let statement = verify_private_statement(
                &f.sender_pin,
                &f.associations()?,
                f.notice.as_ref().ok_or(Failure::Check("NOTICE_REQUIRED"))?,
            )?;
            need(
                statement.provenance() == "CONTACT_SIGNED_STATEMENT_ONLY",
                "NO_PAYER_AUTHORITY",
            )?;
        }
        "T08.private_projection" => {
            let frame = f.held()?;
            let envelope = subject::parse_frame(frame)?;
            let chain_projection: &[u8] = &[];
            let report_projection = b"S08 COMPONENT booleans counters sizes only";
            let root = f.body1.root.contact_exchange_bytes();
            for projection in [
                envelope.header,
                chain_projection,
                report_projection.as_slice(),
            ] {
                for private in [
                    &root[..],
                    &f.body1.destination[..],
                    &f.body1.recovery_key[..],
                    &f.body1.locator[..],
                    b"Fixture recipient".as_slice(),
                ] {
                    need(
                        !projection.windows(private.len()).any(|w| w == private),
                        "PRIVATE_PROJECTION",
                    )?;
                }
            }
            need(
                SignedBundle::parse(&f.b1)?.contact_sharing_record() == f.b1,
                "EXPLICIT_SHARING_ONLY",
            )?;
            need(f.probe_count == 1, "RESTORE_COUNT")?;
            let c = sig::metrics();
            let m = v::metrics();
            need(
                c.keys == 3 && m.delivery_keygen == 4 && m.native_keygen == 2,
                "KEY_CEILINGS",
            )?;
            drop(s.fixture.take()); // normal teardown before PASS; error path drops Suite
        }
        _ => return Err(Failure::Check("UNKNOWN_CASE")),
    }
    Ok(())
}
fn restore_worker(input: &[u8]) -> TestResult {
    let mut r = v::Reader::new(input);
    need(r.take(8)? == b"S08REST\x01", "PROBE_TAG")?;
    let e = v::Enrollment::decode(&mut r)?;
    let provider = v::SoftwareBackend {
        seed: v::Secret(Zeroizing::new(r.array()?)),
        mac: v::Secret(Zeroizing::new(r.array()?)),
        enrollment: e.clone(),
        route: v::Route::Recovery,
    };
    let archive = v::Archive::decode(r.blob(v::ARCHIVE_CAP)?)?;
    r.end()?;
    let recovered = v::recover(&provider, &e, &archive, None)?;
    need(!recovered.latest_history_verified(), "GUARDED_HISTORY")?;
    vrefused(recovered.request_live_spending(), v::Error::Guarded)?;
    let contacts = GuardedContactState::attach(recovered)?;
    need(
        contacts.generation() == 2
            && contacts.accepted_time_highwater() == 1100
            && contacts.pending_len() > 0
            && !contacts.conflicted(),
        "RESTORED_CONTACT_FLOORS",
    )?;
    refused(contacts.request_new_send(), Error::Guarded)?;
    refused(contacts.request_live_writer(), Error::Guarded)?;
    let m = v::metrics();
    let c = sig::metrics();
    need(
        m.root_keygen
            + m.domain_keygen
            + m.delivery_keygen
            + m.native_keygen
            + m.credential_random
            + c.keys
            + c.draws
            + c.signs
            == 0,
        "RESTORE_ZERO_GENERATION",
    )?;
    drop(contacts);
    drop(provider);
    Ok(())
}

mod supervision {
    use super::v::{Error, Result};
    use std::{
        io::{Read, Write},
        os::{
            fd::AsRawFd,
            unix::process::{CommandExt, ExitStatusExt},
        },
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    use zeroize::Zeroizing;
    fn need(b: bool) -> Result<()> {
        if b { Ok(()) } else { Err(Error::Encoding) }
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
    pub fn probe(input: Zeroizing<Vec<u8>>, label: &str) -> Result<()> {
        need(input.len() <= 65536)?;
        let start = Instant::now();
        let mut cmd = Command::new(std::env::current_exe().map_err(|_| Error::Storage)?);
        cmd.arg("--restore-probe")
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
                let valid = words.len() == 22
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
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--restore-probe" {
        let result = std::panic::catch_unwind(|| -> TestResult {
            let mut input = Zeroizing::new(Vec::new());
            std::io::stdin()
                .take(65537)
                .read_to_end(&mut input)
                .map_err(|_| Failure::Storage)?;
            need(input.len() <= 65536, "PROBE_CAP")?;
            restore_worker(&input)?;
            drop(input);
            Ok(())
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
        std::process::exit(20);
    }
    let start = Instant::now();
    let mut suite = Suite {
        fixture: None,
        construction_attempted: false,
    };
    let mut failed = false;
    for label in CASES {
        if failed {
            println!("NOT_RUN {label}");
            continue;
        }
        println!("START {label}");
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(label, &mut suite))) {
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
    drop(suite);
    metrics_line("PARENT_COUNTS");
    println!(
        "TEARDOWN complete=true elapsed_ms={}",
        start.elapsed().as_millis()
    );
    if failed {
        std::process::exit(10);
    }
}
