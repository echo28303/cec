//! Only the exact ignored IPC driver may generate the two component proofs.
use super::*;
use cec_crypto::{
    CommitmentTree, FullViewingKey, NativeCrypto, Note, PaymentContext, PaymentOutput, Scope,
    SpendInput, SpendingKey,
};
use orchard::note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho};
use orchard::value::NoteValue;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::net::UnixStream,
    os::{
        fd::FromRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
const IPC: usize = 65532;
fn io<T>(x: std::io::Result<T>) -> Result<T> {
    x.map_err(|_| WalletError::Io)
}
fn need(x: bool) -> Result<()> {
    if x {
        Ok(())
    } else {
        Err(WalletError::Artifact)
    }
}
fn frame(s: &mut UnixStream, b: &[u8]) -> Result<()> {
    if b.len() > IPC {
        return Err(WalletError::Limit);
    }
    io(s.write_all(&(b.len() as u32).to_be_bytes()))?;
    io(s.write_all(b))
}
fn recv(s: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>> {
    let mut n = [0; 4];
    io(s.read_exact(&mut n))?;
    let n = u32::from_be_bytes(n) as usize;
    if n > IPC {
        return Err(WalletError::Limit);
    }
    let mut b = Zeroizing::new(vec![0; n]);
    io(s.read_exact(&mut b))?;
    Ok(b)
}
fn send_file(s: &mut UnixStream, p: &Path) -> Result<()> {
    let mut f = io(File::open(p))?;
    let mut b = Zeroizing::new([0; IPC]);
    let mut total = 0u64;
    loop {
        let n = io(f.read(&mut *b))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        need(total <= pndr_native::CAP)?;
        frame(s, &b[..n])?;
    }
    frame(s, &[])
}
fn recv_file(s: &mut UnixStream, p: &Path) -> Result<()> {
    let mut f = io(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p))?;
    let mut total = 0u64;
    loop {
        let b = recv(s)?;
        if b.is_empty() {
            break;
        }
        total = total
            .checked_add(b.len() as u64)
            .ok_or(WalletError::Limit)?;
        need(total <= pndr_native::CAP)?;
        io(f.write_all(&b))?;
    }
    io(f.sync_all())
}
fn dir(p: &Path) -> Result<()> {
    io(fs::DirBuilder::new().mode(0o700).create(p))
}
fn random() -> Result<Id> {
    let mut b = [0; 32];
    OsRng
        .try_fill_bytes(&mut b)
        .map_err(|_| WalletError::Entropy)?;
    Ok(b)
}
fn fixture_note(fvk: &FullViewingKey, index: u32) -> Result<Note> {
    for _ in 0..128 {
        let raw = random()?;
        let seed = Zeroizing::new(random()?);
        if let Some(rho) = Option::<Rho>::from(Rho::from_bytes(&raw)) {
            if let Some(rseed) = Option::<RandomSeed>::from(RandomSeed::from_bytes(*seed, &rho)) {
                if let Some(n) = Option::<Note>::from(Note::from_parts(
                    fvk.address_at(index, Scope::External),
                    NoteValue::from_raw(1000),
                    rho,
                    rseed,
                    NoteVersion::V3,
                )) {
                    return Ok(n);
                }
            }
        }
    }
    Err(WalletError::Entropy)
}
fn note_data(
    n: Note,
    fvk: &FullViewingKey,
    origin: Id,
    action: u8,
    internal: bool,
    position: Option<u64>,
) -> NoteData {
    NoteData {
        origin,
        action,
        nullifier: n.nullifier(fvk).to_bytes(),
        commitment: ExtractedNoteCommitment::from(n.commitment()).to_bytes(),
        recipient: n.recipient().to_raw_address_bytes().to_vec(),
        value: n.value().inner(),
        rho: n.rho().to_bytes(),
        rseed: *n.rseed().as_bytes(),
        note_version: 3,
        internal,
        position,
    }
}
fn projection(i: &Inspection) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(i.metadata);
    b.extend(i.rows);
    b.extend(i.archive);
    b.extend(i.generation.to_be_bytes());
    b.extend(i.row_count.to_be_bytes());
    b
}
#[derive(Default)]
struct Counts {
    proofs: u64,
    verifications: u64,
    kats: u64,
    notes: u64,
    imports: u64,
    audits: u64,
}
fn crypto(c: &mut Counts) -> Result<NativeCrypto> {
    let v = NativeCrypto::checked_new().map_err(|_| WalletError::Artifact)?;
    c.kats += 4;
    Ok(v)
}
fn cryptographic_inspection(
    store: &mut WalletStore,
    v: &NativeCrypto,
    c: &mut Counts,
) -> Result<()> {
    let seed = store.seed_copy()?;
    let sk = SpendingKey::from_zip32_seed(&*seed, 1, zip32::AccountId::ZERO)
        .map_err(|_| WalletError::Note)?;
    let fvk = FullViewingKey::from(&sk);
    let mut original = Vec::new();
    let mut cursor = None;
    loop {
        let page = store.engine.prefix(
            b"p/note/",
            cursor.as_ref(),
            32,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        for (_, raw) in page.rows {
            let n: NoteData = decode(&raw)?;
            crate::wallet_v2::reconstruct(&n, &fvk)?;
            c.notes += 1;
            if let Some(p) = n.position {
                original.push((p, n.commitment));
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    original.sort_by_key(|x| x.0);
    need(original.len() == 2 && original[0].0 == 0 && original[1].0 == 1)?;
    let tree = CommitmentTree::from_commitments(&original.iter().map(|x| x.1).collect::<Vec<_>>())
        .map_err(|_| WalletError::Note)?;
    let m = store.metadata()?.clone();
    let b = m.binding.as_ref().ok_or(WalletError::Network)?;
    let ctx = PaymentContext {
        network_id: m.network,
        config_hash: b.config,
        profile_id: m.profile,
        fee: b.fee,
    };
    let mut cursor = None;
    loop {
        let page = store.history(HistoryKind::Operations, cursor.as_ref(), 32)?;
        for item in page.items {
            let HistoryItem::Operation(op) = item else {
                return Err(WalletError::Artifact);
            };
            let mut raw = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
            store.stream_blob(&op.bytes, &mut *raw)?;
            let p = v
                .verify_payment(&raw, &ctx, &[tree.root().to_bytes()])
                .map_err(|_| WalletError::Artifact)?;
            c.verifications += 1;
            need(p.tx_id() == &op.tx && p.nullifiers() == &op.candidate_scope)?;
            for nf in &op.owned_real_inputs {
                need(store.note_data(nf)?.is_some() && p.nullifiers().contains(nf))?;
            }
            if let Some(parent) = op.original {
                let old = store.operation(&parent)?.ok_or(WalletError::Artifact)?;
                need(
                    old.original.is_none()
                        && op
                            .owned_real_inputs
                            .iter()
                            .all(|nf| old.owned_real_inputs.contains(nf)),
                )?;
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    for sequence in 1..=m.intent_count {
        let id: Id = store.required(&sequence_key(b"p/intent-seq/", sequence))?;
        let i = store.intent_data(&id)?;
        need(i.anchor == tree.root().to_bytes())?;
    }
    if let Some(raw) = store.runtime_record(b"pndr-aux")? {
        let blob: BlobRef = decode(&raw)?;
        need(blob.length == 131073 && blob.chunks == 2)?;
        let mut sink = PatternSink { at: 0 };
        store.stream_blob(&blob, &mut sink)?;
        need(sink.at == 131073)?;
    }
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    c.audits += 1;
    Ok(())
}
struct PatternSink {
    at: u64,
}
impl Write for PatternSink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        for x in b {
            if *x != (self.at % 251) as u8 {
                return Err(std::io::Error::other("AUX_PATTERN"));
            }
            self.at += 1;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
struct PatternSource {
    left: u64,
    at: u64,
}
impl Read for PatternSource {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.left as usize);
        for x in &mut b[..n] {
            *x = (self.at % 251) as u8;
            self.at += 1;
        }
        self.left -= n as u64;
        Ok(n)
    }
}
fn producer(s: &mut UnixStream, root: &Path, request: &[u8], c: &mut Counts) -> Result<()> {
    need(request.len() == 129 && request[0] == 1)?;
    dir(root)?;
    let source = root.join("source");
    dir(&source)?;
    let seed = Zeroizing::new(random()?);
    let sk = SpendingKey::from_zip32_seed(&*seed, 1, zip32::AccountId::ZERO)
        .map_err(|_| WalletError::Note)?;
    let fvk = FullViewingKey::from(&sk);
    let ctx = PaymentContext {
        network_id: request[1..33]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        config_hash: request[33..65]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        profile_id: request[65..97]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        fee: 7,
    };
    need(ctx.profile_id == cec_crypto::reference_profile_id())?;
    let binding = BindingData {
        config: ctx.config_hash,
        genesis: request[97..129]
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
        fee: 7,
    };
    let mut store = WalletStore::create(
        &source.join("data"),
        &source.join("keyring"),
        *seed,
        ctx.network_id,
        ctx.profile_id,
        Some(binding),
        true,
        Admission {
            ordinary_active: 3,
            recovery_reserve: 2,
        },
    )?;
    let enrolled = enrollment(&mut store)?;
    frame(s, &enrolled.0)?;
    let notes = [fixture_note(&fvk, 0)?, fixture_note(&fvk, 1)?];
    let tree = CommitmentTree::from_commitments(
        &notes
            .iter()
            .map(|n| ExtractedNoteCommitment::from(n.commitment()).to_bytes())
            .collect::<Vec<_>>(),
    )
    .map_err(|_| WalletError::Note)?;
    for (position, n) in notes.iter().enumerate() {
        store.retain_note_data(note_data(
            *n,
            &fvk,
            random()?,
            0,
            false,
            Some(position as u64),
        ))?;
    }
    let v = crypto(c)?;
    let input = || -> Result<SpendInput> {
        Ok(SpendInput {
            spending_key: sk.clone(),
            note: notes[0],
            path: tree.witness(0).map_err(|_| WalletError::Note)?,
        })
    };
    let mut original = None;
    let mut early = None;
    for recovery in [false, true] {
        let used = store.consume_counter(true)?;
        let address = fvk.address_at(zip32::DiversifierIndex::from(used), Scope::Internal);
        let outputs = [
            PaymentOutput::new(fvk.address_at(4u32, Scope::External), 200),
            PaymentOutput::new(address, 793),
        ];
        let bytes = Zeroizing::new(
            if recovery {
                v.build_recovery_payment(&ctx, &[input()?], &outputs, tree.root())
            } else {
                v.build_payment(&ctx, &[input()?], &outputs, tree.root())
            }
            .map_err(|_| WalletError::Artifact)?,
        );
        c.proofs += 1;
        let p = v
            .verify_payment(&bytes, &ctx, &[tree.root().to_bytes()])
            .map_err(|_| WalletError::Artifact)?;
        c.verifications += 1;
        let tx = *p.tx_id();
        let nf = notes[0].nullifier(&fvk).to_bytes();
        need(store.retain_operation_data(tx, &bytes, &[nf], *p.nullifiers(), original)?)?;
        let before = store.generation();
        let metadata = encode(store.metadata()?)?;
        need(!store.retain_operation_data(tx, &bytes, &[nf], *p.nullifiers(), original)?)?;
        need(store.generation() == before && encode(store.metadata()?)? == metadata)?;
        for n in p.trial_decrypt(&fvk.to_ivk(Scope::Internal)) {
            store.retain_note_data(note_data(
                n.note,
                &fvk,
                tx,
                n.action_index as u8,
                true,
                None,
            ))?;
        }
        if !recovery {
            original = Some(tx);
            let path = root.join("early.native");
            let d = export(&mut store, &enrolled, &path)?;
            cryptographic_inspection(&mut store, &v, c)?;
            let i = inspection(&mut store, &path)?;
            early = Some((d, i, path));
        }
    }
    store.receiver_for_command(random()?)?;
    let command = random()?;
    let path = tree.witness(1).map_err(|_| WalletError::Note)?;
    let floor = CursorData {
        height: 7,
        state_hash: random()?,
    };
    // Explicit fixture DATA floor, not verified history or accepted payment.
    let mut batch = store.batch();
    batch.metadata.observed_floor = Some(floor.clone());
    batch.metadata.private_floor = Some(floor.clone());
    batch.metadata.resolution_cursor = 1;
    store.commit(batch)?;
    let intent = store.reserve_intent(IntentData {
        id: command,
        original: None,
        snapshot: floor,
        anchor: tree.root().to_bytes(),
        inputs: vec![notes[1].nullifier(&fvk).to_bytes()],
        receiver: fvk
            .address_at(5u32, Scope::External)
            .to_raw_address_bytes()
            .to_vec(),
        amount: 100,
        change: 893,
        change_index: None,
        sequence: 0,
        witnesses: vec![WitnessData {
            position: 1,
            siblings: path.auth_path().iter().map(|n| n.to_bytes()).collect(),
        }],
        selection_hash: random()?,
    })?;
    let aux = store.stage_blob(
        &mut PatternSource {
            left: 131073,
            at: 0,
        },
        131073,
    )?;
    store.runtime_commit(&[
        (b"pndr-aux".to_vec(), Some(encode(&aux)?)),
        (
            b"command-association".to_vec(),
            Some(encode(&(command, intent.id, original))?),
        ),
    ])?;
    let mut batch = store.batch();
    batch.metadata.seed_only_guard = true;
    store.commit(batch)?;
    let m = store.metadata()?;
    need(
        m.next_receiver != [0; 11]
            && m.next_change != [0; 11]
            && m.operation_count == 2
            && m.intent_count == 1
            && m.active_ordinary == 2
            && m.active_recovery == 1
            && m.completion.future_object_drawn_highwater > 0
            && m.completion.object_remaining > 0
            && m.completion.object_consumed_highwater > 0
            && m.seed_only_guard,
    )?;
    need(
        store
            .lock_data(&notes[0].nullifier(&fvk).to_bytes())?
            .is_some()
            && store
                .lock_data(&notes[1].nullifier(&fvk).to_bytes())?
                .is_some(),
    )?;
    let late_path = root.join("late.native");
    let late = export(&mut store, &enrolled, &late_path)?;
    cryptographic_inspection(&mut store, &v, c)?;
    let li = inspection(&mut store, &late_path)?;
    let (ed, ei, ep) = early.ok_or(WalletError::Artifact)?;
    need(li.generation > ei.generation)?;
    for (d, i, p) in [(ed, ei, ep), (late, li, late_path)] {
        let mut reply = Zeroizing::new(Vec::new());
        put(&mut reply, &d.encode()?)?;
        put(&mut reply, &projection(&i))?;
        frame(s, &reply)?;
        send_file(s, &p)?;
    }
    drop(store);
    drop(v);
    Ok(())
}
fn batch(s: &mut UnixStream, root: &Path, c: &mut Counts) -> Result<()> {
    dir(root)?;
    let v = crypto(c)?;
    let mut index = 0u64;
    loop {
        let request = recv(s)?;
        if request.as_slice() == [0] {
            break;
        }
        index += 1;
        need(index <= 16)?;
        let mut r = Decoder::new(&request);
        let cmd = r.take(1)?[0];
        need(cmd == 2 || cmd == 3)?;
        let original = Original(r.array()?);
        let descriptor = Zeroizing::new(r.blob(DESCRIPTOR_CAP)?.to_vec());
        let known = match r.take(1)?[0] {
            0 => None,
            1 => Some((r.u64()?, Zeroizing::new(r.blob(2048)?.to_vec()))),
            _ => return Err(WalletError::Artifact),
        };
        r.end()?;
        let archive = root.join(format!("input-{index}.native"));
        recv_file(s, &archive)?;
        let q = root.join(format!("quarantine-{index}"));
        let result = import(
            &original,
            &descriptor,
            &archive,
            &q,
            known.as_ref().map(|(g, h)| (*g, h.as_slice())),
        );
        match result {
            Err(e) => {
                let kind = match e {
                    WalletError::JournalRollback => 2,
                    WalletError::Encryption => 3,
                    WalletError::Network => 4,
                    _ => 1,
                };
                frame(s, &[kind])?;
            }
            Ok(g) => {
                c.imports += 1;
                let mut store = WalletStore::open(
                    &q.join("data"),
                    &q.join("keyring"),
                    original.0[..32]
                        .try_into()
                        .map_err(|_| WalletError::Artifact)?,
                    original.0[64..96]
                        .try_into()
                        .map_err(|_| WalletError::Artifact)?,
                )?;
                cryptographic_inspection(&mut store, &v, c)?;
                drop(store);
                if cmd == 3 {
                    let d = Descriptor::decode(&descriptor, &original)?;
                    let incomplete = root.join(format!("incomplete-{index}"));
                    dir(&incomplete)?;
                    io(fs::write(
                        incomplete.join("current-head"),
                        &*d.selection.head,
                    ))?;
                    need(
                        WalletStore::open(
                            &q.join("data"),
                            &incomplete,
                            original.0[..32]
                                .try_into()
                                .map_err(|_| WalletError::Artifact)?,
                            original.0[64..96]
                                .try_into()
                                .map_err(|_| WalletError::Artifact)?,
                        )
                        .is_err(),
                    )?;
                    let mut store = WalletStore::open(
                        &q.join("data"),
                        &q.join("keyring"),
                        original.0[..32]
                            .try_into()
                            .map_err(|_| WalletError::Artifact)?,
                        original.0[64..96]
                            .try_into()
                            .map_err(|_| WalletError::Artifact)?,
                    )?;
                    let head = q.join("keyring/current-head");
                    io(fs::rename(&head, q.join("keyring/retained-head")))?;
                    let mut changed = d.selection.head.to_vec();
                    changed[0] ^= 1;
                    io(fs::write(&head, &changed))?;
                    need(matches!(
                        store.metadata(),
                        Err(WalletError::JournalRollback)
                    ))?;
                    drop(store);
                }
                let mut reply = vec![0];
                reply.extend(projection(&g.inspection));
                frame(s, &reply)?;
            }
        }
    }
    Ok(())
}
fn driver() -> Result<()> {
    let root =
        PathBuf::from(std::env::var_os("PNDR_S12B_NATIVE_ROOT").ok_or(WalletError::Permissions)?);
    need(root.is_absolute() && !root.exists())?;
    let mut s = unsafe { UnixStream::from_raw_fd(3) };
    io(s.set_read_timeout(Some(std::time::Duration::from_secs(150))))?;
    io(s.set_write_timeout(Some(std::time::Duration::from_secs(150))))?;
    let request = recv(&mut s)?;
    let mut c = Counts::default();
    if request.first() == Some(&1) {
        producer(&mut s, &root, &request, &mut c)?;
    } else {
        need(request.as_slice() == [2])?;
        batch(&mut s, &root, &mut c)?;
    }
    let mut reply = Vec::new();
    for n in [
        c.proofs,
        c.verifications,
        c.kats,
        c.notes,
        c.imports,
        c.audits,
    ] {
        reply.extend(n.to_be_bytes());
    }
    frame(&mut s, &reply)?;
    Ok(())
}
#[test]
#[ignore = "S12b explicitly authorized bounded fd3 component IPC; two genuine proofs only in producer"]
fn ipc_driver() {
    if driver().is_err() {
        panic!("S12B_NATIVE_DRIVER_FAILURE");
    }
}
