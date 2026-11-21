//! Narrow local, original funded object maintenance. The checked I/R records
//! and protected set survive an absent payload. Only the original O row may
//! be put back, with its original bytes and without admission or renewal.
use super::{admission, *};
use ed25519_dalek::{Signature, VerifyingKey};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    time::{Duration, Instant},
};

pub const PROBE: u8 = 7;
pub const RESTORE: u8 = 8;
pub const SELECTOR_LEN: usize = 96;
pub const CURRENT_LEN: usize = 72;
pub const AUTH_LEN: usize = 64;
pub const REQUEST_LEN: usize = SELECTOR_LEN + CURRENT_LEN + AUTH_LEN + 64;
pub const EVIDENCE_BODY: usize = 558;
pub const EVIDENCE_LEN: usize = EVIDENCE_BODY + 64;
pub const EVIDENCE_KIND: u8 = 5;
pub const SELECTION_LEN: usize = 193;
const TAG: &[u8; 9] = b"PNDRS04A\x01";

// One ordinary 10s transport allowance for each of two renewed sender checks
// and for the recipient write. Logical service time cannot extend this lease.
const NONCE_LIFETIME: Duration = Duration::from_secs(30);
const SENDER_CUT_LOCK: &str = "s04-sender-cut.lock";

pub(super) struct WriteNonce {
    current: Current,
    request: Id,
    nonce: Id,
    pub(super) expires_at: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutRole {
    Sender,
    Recipient,
}

fn cut_root() -> &'static Path {
    Path::new(crate::pndr_s28_grant::WALLET_W21_W27_S04_ROOT)
}

pub(crate) fn cut_role(path: &Path) -> Option<CutRole> {
    match path.strip_prefix(cut_root()).ok()?.to_str()? {
        "p/sa" | "p/sb" => Some(CutRole::Sender),
        "q/ra" | "q/rb" => Some(CutRole::Recipient),
        _ => None,
    }
}

pub fn prepare_sender_cut(root: &Path) -> Result<()> {
    if root != cut_root() {
        return Err(Error::Denied);
    }
    let path = root.join(SENDER_CUT_LOCK);
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        private_write(root, SENDER_CUT_LOCK, &[], &Metrics::default())?;
    }
    sender_cut_guard(false).map(drop)
}

/// The exact isolated sender publication and a recipient write share this
/// local cut guard. Nonblocking refusal keeps sender observation reachable.
pub fn sender_cut_guard(exclusive: bool) -> Result<File> {
    let root = cut_root();
    private_root(root)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(SENDER_CUT_LOCK))
        .map_err(|_| Error::StorageUnavailable)?;
    let metadata = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() != 0
    {
        return Err(Error::Denied);
    }
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err(
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                Error::Busy
            } else {
                Error::StorageUnavailable
            },
        );
    }
    Ok(file)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Selector {
    pub reference: [u8; 64],
    pub object: Id,
}

impl Selector {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SELECTOR_LEN || bytes.chunks_exact(32).any(|id| id == [0; 32]) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            reference: bytes[..64].try_into().map_err(|_| Error::Invalid)?,
            object: bytes[64..].try_into().map_err(|_| Error::Invalid)?,
        })
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.reference);
        out.extend(self.object);
    }
}

/// Operator selection of one previously retained object under this exact
/// locally sponsored service configuration. The normal provider has no
/// maintenance selection. No client request may create or change one.
#[derive(Clone, Copy)]
pub struct LocalSelection {
    pub config_digest: Id,
    pub selector: Selector,
}

impl LocalSelection {
    pub(super) fn check_config(&self, capacity: Capacity, raw: &[u8], m: &Metrics) -> Result<()> {
        if capacity != Capacity::S28LocalV1 || hash(raw, m) != self.config_digest {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

/// The local launch plan separately pins the original coordinator's
/// repair-only key. An ordinary funded stage grant carries no such authority.
pub struct Authority {
    pub selection: LocalSelection,
    maintainer: VerifyingKey,
}

impl Authority {
    pub fn new(selection: LocalSelection, public_key: Id) -> Result<Self> {
        let key = VerifyingKey::from_bytes(&public_key).map_err(|_| Error::Denied)?;
        if key.is_weak()
            || !key.to_edwards().is_torsion_free()
            || key.to_edwards().compress().to_bytes() != public_key
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            selection,
            maintainer: key,
        })
    }
}

/// Bind the repair-only authorization to the exact signed configuration,
/// existing selected association, fresh request and retained ciphertext digest.
pub fn authorization_message(
    selection: LocalSelection,
    operation: u8,
    challenge: Id,
    current: Current,
    digest: Id,
    request: Id,
    nonce: Id,
) -> Vec<u8> {
    let mut out = b"CEC-PNDR-S04-REPAIR-AUTH\x01".to_vec();
    out.push(operation);
    out.extend(selection.config_digest);
    selection.selector.encode(&mut out);
    out.extend(challenge);
    current.encode(&mut out);
    out.extend(digest);
    out.extend(request);
    out.extend(nonce);
    out
}

/// Original private coordinator enrollment selecting a single repair.
pub struct RepairSelection {
    pub scope: u8,
    pub route: Id,
    pub command: Id,
    pub local: LocalSelection,
}

impl RepairSelection {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SELECTION_LEN || !matches!(bytes[0], 0 | 2) {
            return Err(Error::Invalid);
        }
        let route = bytes[1..33].try_into().map_err(|_| Error::Invalid)?;
        let command = bytes[33..65].try_into().map_err(|_| Error::Invalid)?;
        if route == [0; 32] || command == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            scope: bytes[0],
            route,
            command,
            local: LocalSelection {
                config_digest: bytes[65..97].try_into().map_err(|_| Error::Invalid)?,
                selector: Selector::parse(&bytes[97..])?,
            },
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SELECTION_LEN);
        out.push(self.scope);
        out.extend(self.route);
        out.extend(self.command);
        out.extend(self.local.config_digest);
        self.local.selector.encode(&mut out);
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Current {
    pub head: Id,
    pub generation: u64,
    pub session: Id,
}

impl Current {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CURRENT_LEN {
            return Err(Error::Invalid);
        }
        let current = Self {
            head: bytes[..32].try_into().map_err(|_| Error::Invalid)?,
            generation: u64::from_be_bytes(bytes[32..40].try_into().map_err(|_| Error::Invalid)?),
            session: bytes[40..].try_into().map_err(|_| Error::Invalid)?,
        };
        if current.head == [0; 32] || current.generation == 0 || current.session == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(current)
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.head);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.session);
    }
}

pub struct Evidence {
    pub namespace: Id,
    pub account: Id,
    pub policy: Id,
    pub challenge: Id,
    pub reference: [u8; 64],
    pub current: Current,
    pub association: admission::Association,
    pub protection_digest: Id,
    pub checked_at: u64,
    pub funded_until: u64,
    pub available: bool,
    pub config_digest: Id,
}

impl Evidence {
    pub(crate) fn body(&self, pin: &Pin) -> Vec<u8> {
        let mut out = TAG.to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &self.namespace,
            &self.account,
            &self.policy,
            &self.challenge,
        ] {
            out.extend(id);
        }
        out.extend(self.reference);
        self.current.encode(&mut out);
        self.association.encode(&mut out);
        out.extend(self.protection_digest);
        out.extend(self.checked_at.to_be_bytes());
        out.extend(self.funded_until.to_be_bytes());
        out.push(u8::from(self.available));
        out.extend(self.config_digest);
        out
    }

    pub fn verify(raw: &[u8], pin: &Pin, challenge: Id, m: &Metrics) -> Result<Self> {
        if raw.len() != EVIDENCE_LEN || raw.get(..9) != Some(TAG) {
            return Err(Error::Invalid);
        }
        let (body, sig) = raw.split_at(EVIDENCE_BODY);
        if challenge == [0; 32]
            || &body[9..41] != pin.network()
            || &body[41..73] != pin.service()
            || body[169..201] != challenge
        {
            return Err(Error::Denied);
        }
        pin.verify_s10(EVIDENCE_KIND, body, sig, m)?;
        let evidence = Self {
            namespace: body[73..105].try_into().map_err(|_| Error::Invalid)?,
            account: body[105..137].try_into().map_err(|_| Error::Invalid)?,
            policy: body[137..169].try_into().map_err(|_| Error::Invalid)?,
            challenge,
            reference: body[201..265].try_into().map_err(|_| Error::Invalid)?,
            current: Current::parse(&body[265..337])?,
            association: admission::Association::from_wire(&body[337..477])?,
            protection_digest: body[477..509].try_into().map_err(|_| Error::Invalid)?,
            checked_at: u64::from_be_bytes(body[509..517].try_into().map_err(|_| Error::Invalid)?),
            funded_until: u64::from_be_bytes(
                body[517..525].try_into().map_err(|_| Error::Invalid)?,
            ),
            available: match body[525] {
                0 => false,
                1 => true,
                _ => return Err(Error::Invalid),
            },
            config_digest: body[526..558].try_into().map_err(|_| Error::Invalid)?,
        };
        if evidence.checked_at == 0 || evidence.checked_at >= evidence.funded_until {
            return Err(Error::Denied);
        }
        Ok(evidence)
    }
}

impl Store {
    pub(crate) fn authorize_copy_repair_header(&self, header: &admission::Header10) -> Result<()> {
        self.authorize10(&header.permission)?;
        if self.copy_repair.get().is_none()
            || header.permission.fields().right != 1
            || header.request == [0; 32]
            || !matches!(header.op, PROBE | RESTORE)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(super) fn check_copy_repair_startup(&self, selection: &LocalSelection) -> Result<()> {
        let (_, _, available) = self.audit_copy(&selection.selector, None, None)?;
        // The absent row is known and entirely isolated before this provider
        // admits its maintenance request. Ordinary reads remain strict.
        if !available {
            self.barrier()?;
            self.copy_missing.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn audit_copy(
        &self,
        selector: &Selector,
        permission: Option<&admission::Permission>,
        replacement: Option<&[u8]>,
    ) -> Result<(admission::Association, admission::Protected, bool)> {
        if self.migration_enabled()? {
            return Err(Error::Denied);
        }
        let object_key = key(b'O', &[&self.config.namespace, &selector.object]);
        let available = self
            .db
            .get_pinned(&object_key)
            .map_err(|_| Error::StorageUnavailable)?
            .is_some();
        self.audit_inner_stream(
            &BTreeSet::new(),
            0,
            None,
            AuditPayloads::Repair {
                missing: (!available).then_some(selector.object),
            },
            |_, associations, ledger, _| {
                let (receipt, _) = associations.get(&selector.object).ok_or(Error::Denied)?;
                if let Some(bytes) = replacement {
                    receipt
                        .verify_bytes(bytes, &self.metrics)
                        .map_err(|_| Error::ImmutableConflict)?;
                }
                let association = admission::Association::from_receipt(receipt);
                let protected = self.audited_copy_protection(
                    ledger.ok_or(Error::Denied)?,
                    selector.reference,
                    &association,
                    permission,
                )?;
                Ok((association, protected, available))
            },
        )
    }

    fn check_copy_current(&self, expected: Current) -> Result<()> {
        // A separately enrolled delivery namespace carries no sender writer
        // state. The coordinator checks both original sender providers before
        // dispatch and the wallet checks its selected FENCE independently.
        if !self.publication_enrolled()? {
            return Ok(());
        }
        let (head, generation, session, pending) = self.publication_migration_binding()?;
        if pending != [0; 32]
            || expected
                != (Current {
                    head,
                    generation,
                    session,
                })
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub(super) fn handle_copy_repair(
        &self,
        header: &admission::Header10,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        self.authorize_copy_repair_header(header)?;
        let authority = self.copy_repair.get().ok_or(Error::Denied)?;
        let selected = authority.selection;
        let selector = Selector::parse(body.get(..SELECTOR_LEN).ok_or(Error::Invalid)?)?;
        let current = Current::parse(
            body.get(SELECTOR_LEN..SELECTOR_LEN + CURRENT_LEN)
                .ok_or(Error::Invalid)?,
        )?;
        let signature = body
            .get(SELECTOR_LEN + CURRENT_LEN..REQUEST_LEN - 64)
            .ok_or(Error::Invalid)?;
        let request: Id = body
            .get(REQUEST_LEN - 64..REQUEST_LEN - 32)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let nonce: Id = body
            .get(REQUEST_LEN - 32..REQUEST_LEN)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let bytes = body.get(REQUEST_LEN..).ok_or(Error::Invalid)?;
        if selector != selected.selector
            || (header.op == PROBE && (!bytes.is_empty() || nonce != [0; 32]))
            || (header.op == RESTORE
                && (bytes.is_empty()
                    || bytes.len() > MAX_OBJECT
                    || request == [0; 32]
                    || nonce == [0; 32]))
        {
            return Err(Error::Denied);
        }

        let digest = if bytes.is_empty() {
            [0; 32]
        } else {
            hash(bytes, &self.metrics)
        };
        let message = authorization_message(
            selected,
            header.op,
            header.request,
            current,
            digest,
            request,
            nonce,
        );
        let signature = Signature::from_bytes(&signature.try_into().map_err(|_| Error::Invalid)?);
        authority
            .maintainer
            .verify_strict(&message, &signature)
            .map_err(|_| Error::Denied)?;

        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.authorize_copy_repair_header(header)?;
        self.guarded((|| {
            self.check_copy_current(current)?;
            let replacement = (header.op == RESTORE).then_some(bytes);
            let (association, protection, available) =
                self.audit_copy(&selector, Some(&header.permission), replacement)?;
            let mut issued = self
                .copy_nonce
                .lock()
                .map_err(|_| Error::StorageUnavailable)?;
            if !available && replacement.is_some() {
                // No new admission, lease, grant, fee or receipt. This object
                // already occupies the original funded capacity and sequence.
                self.check_host_admission_disk()?;
                protection.current_at(self.clock.seconds()?)?;
                if issued.as_ref().is_none_or(|ticket| {
                    ticket.current != current
                        || ticket.request != request
                        || ticket.nonce != nonce
                        || Instant::now() >= ticket.expires_at
                }) {
                    return Err(Error::Denied);
                }
                *issued = None;
                let mut batch = WriteBatch::default();
                batch.put(
                    key(b'O', &[&self.config.namespace, &selector.object]),
                    bytes,
                );
                self.db
                    .write_opt(batch, &durability())
                    .map_err(|_| Error::PersistenceUncertain)?;
                self.metrics.add(metric::SYNC_BATCH, 1);
                // A dedicated repair audit with an empty missing-row
                // set authenticates every physically present payload.
                let (_, _, present) = self.audit_copy(&selector, Some(&header.permission), None)?;
                if !present {
                    return Err(Error::PersistenceUncertain);
                }
                self.barrier()?;
                self.copy_missing.store(false, Ordering::SeqCst);
            } else {
                self.barrier()?;
                self.copy_missing.store(!available, Ordering::SeqCst);
            }
            self.check_copy_current(current)?;
            let checked_at = self.clock.seconds()?;
            protection.current_at(checked_at)?;
            let fields = protection.fields();
            let mut response = self.signer.copy_repair_evidence(Evidence {
                namespace: fields.namespace,
                account: fields.account,
                policy: fields.policy,
                challenge: header.request,
                reference: selector.reference,
                current,
                association,
                protection_digest: hash(protection.bytes(), &self.metrics),
                checked_at,
                funded_until: fields.until,
                available: available || replacement.is_some(),
                config_digest: selected.config_digest,
            })?;
            if header.op == PROBE && !available && request != [0; 32] {
                // The coordinator needs this fresh, ephemeral write challenge
                // as a separate S10 suffix. The independently signed read
                // evidence exposed to the wallet has no write authority.
                let mut nonce = [0; 32];
                getrandom::fill(&mut nonce).map_err(|_| Error::StorageUnavailable)?;
                if nonce == [0; 32] {
                    return Err(Error::StorageUnavailable);
                }
                *issued = Some(WriteNonce {
                    current,
                    request,
                    nonce,
                    expires_at: Instant::now() + NONCE_LIFETIME,
                });
                response.extend(nonce);
            }
            Ok(response)
        })())
    }
}

#[cfg(feature = "s04-disposable-fixture")]
impl Store {
    pub(crate) fn omit_disposable_copy(
        &self,
        selection: &RepairSelection,
        maintainer: Id,
    ) -> Result<()> {
        let root = Path::new(crate::pndr_s28_grant::WALLET_W21_W27_S04_ROOT);
        if self.root != root.join("q/ra") || selection.scope != 0 {
            return Err(Error::Denied);
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) || self.copy_repair.get().is_some() {
            return Err(Error::Denied);
        }
        let local = selection.local;
        let authority = Authority::new(local, maintainer)?;
        local.check_config(self.config.capacity, &self.config.raw, &self.metrics)?;
        let (_, _, available) = self.audit_copy(&local.selector, None, None)?;
        if !available {
            return Err(Error::Denied);
        }
        let mut batch = WriteBatch::default();
        batch.delete(key(b'O', &[&self.config.namespace, &local.selector.object]));
        self.db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.check_copy_repair_startup(&local)?;
        self.copy_repair.set(authority).map_err(|_| Error::Denied)
    }
}
