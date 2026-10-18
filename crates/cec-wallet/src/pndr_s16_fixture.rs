//! S16-only native fixture assertions. All reconstructed inputs originate from
//! the protected wallet eligibility API; no producer note/path substitutes.
use cec_crypto::{FullViewingKey, NativeCrypto, Scope, SpendInput, pndr_public as public};
use cec_ledger::Ledger;
use orchard::{
    builder::{Builder, BundleType},
    circuit::ProvingKey,
    keys::SpendAuthorizingKey,
};
use rand_core_10::UnwrapErr;

pub(crate) type Check<T = ()> = std::result::Result<T, &'static str>;
pub(crate) fn need(value: bool, class: &'static str) -> Check {
    if value { Ok(()) } else { Err(class) }
}

/// Exactly one build-only native successor. The input must have been returned
/// by WalletV2::pndr_eligible in this same test, with the wallet's original key.
/// This function has no outbox, receipt, transport or submission interface.
pub(crate) fn native_build_only_successor(
    input: SpendInput,
    ledger: &Ledger,
    retain: &Path,
) -> Check {
    let crypto = NativeCrypto::checked_new().map_err(|_| "SUCCESSOR_NATIVE_STARTUP")?;
    let fvk = FullViewingKey::from(&input.spending_key);
    let amount = input
        .note
        .value()
        .inner()
        .checked_sub(1)
        .ok_or("SUCCESSOR_VALUE")?;
    need(
        amount > 0 && ledger.descriptor().is_pndr_public_candidate(),
        "SUCCESSOR_PROFILE",
    )?;
    let real_nf = input.note.nullifier(&fvk).to_bytes();
    let path_root = input
        .path
        .root(orchard::note::ExtractedNoteCommitment::from(
            input.note.commitment(),
        ));
    need(
        path_root == ledger.tree().root(),
        "SUCCESSOR_AUTHENTIC_PATH",
    )?;
    let binding = serde_json::json!({"schema":"cec-pndr-s16-build-only-binding-v1","state":ledger.state_hash(),"root":ledger.root(),"nullifier":real_nf,"commitment":orchard::note::ExtractedNoteCommitment::from(input.note.commitment()).to_bytes(),"position":input.path.position(),"path":input.path.auth_path().iter().map(|n|n.to_bytes()).collect::<Vec<_>>(),"source_sha256":<[u8;32]>::from(sha2::Sha256::digest(include_bytes!("pndr_s16_fixture.rs")))});
    let verify_retained = |bytes: &[u8]| -> Check {
        let checked = crypto
            .verify_checked_payment(
                bytes,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
                ledger.descriptor().payment_profile(),
            )
            .map_err(|_| "RETAINED_SUCCESSOR_VERIFY")?;
        need(
            checked.nullifiers().contains(&real_nf) && checked.fee() == 1,
            "RETAINED_SUCCESSOR_INPUT_BINDING",
        )
    };
    if retain.exists() {
        let old: serde_json::Value =
            serde_json::from_slice(&read_private(&retain.join("binding.json"), 32768)?)
                .map_err(|_| "RETAINED_SUCCESSOR_BINDING")?;
        // Financial source/path identity must match; a source edit requires
        // explicit parent applicability review but never another proof here.
        let mut old_financial = old;
        old_financial
            .as_object_mut()
            .ok_or("RETAINED_SUCCESSOR_BINDING")?
            .remove("source_sha256");
        let mut current = binding.clone();
        current
            .as_object_mut()
            .ok_or("RETAINED_SUCCESSOR_BINDING")?
            .remove("source_sha256");
        need(old_financial == current, "RETAINED_SUCCESSOR_BINDING")?;
        return verify_retained(&read_private(&retain.join("candidate.bin"), public::T_LEN)?);
    }
    new_dir(retain)?;
    write_private_new(
        &retain.join("binding.json"),
        &serde_json::to_vec(&binding).map_err(|_| "SUCCESSOR_BINDING")?,
    )?;
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(2),
        },
        cec_crypto::VERSION,
        cec_crypto::PAYMENT_FLAGS,
        ledger.tree().root(),
    )
    .map_err(|_| "SUCCESSOR_BUILDER")?;
    builder
        .add_spend(fvk.clone(), input.note, input.path)
        .map_err(|_| "SUCCESSOR_INPUT")?;
    builder
        .add_output(
            None,
            fvk.address_at(1u32, Scope::External),
            orchard::value::NoteValue::from_raw(amount),
            [0x36; 512],
        )
        .map_err(|_| "SUCCESSOR_OUTPUT")?;
    let mut rng = UnwrapErr(rand_10::rngs::SysRng);
    let (unsigned, _) = builder
        .build::<i64>(&mut rng)
        .map_err(|_| "SUCCESSOR_BUILD")?
        .ok_or("SUCCESSOR_EMPTY")?;
    let context = ledger.payment_context();
    let effects = public::Effects {
        native_version: 3,
        header: context.header_bytes().map_err(|_| "SUCCESSOR_HEADER")?,
        genesis: ledger.genesis_hash(),
        flags: unsigned.flag_byte(),
        count: 2,
        balance: *unsigned.value_balance(),
        anchor: unsigned.anchor().to_bytes(),
        actions: std::array::from_fn(|index| {
            let action = &unsigned.actions()[index];
            public::Action {
                cv: action.cv_net().to_bytes(),
                nf: action.nullifier().to_bytes(),
                rk: action.rk().into(),
                cmx: action.cmx().to_bytes(),
            }
        }),
    };
    need(
        effects.balance == 1 && effects.actions.iter().any(|a| a.nf == real_nf),
        "SUCCESSOR_MONETARY_STATEMENT",
    )?;
    emit("S16_OPERATION BUILD_ONLY_PROOF START")?;
    let pk = ProvingKey::build(cec_crypto::VERSION.circuit_version());
    let proven = unsigned
        .create_proof(&pk, &mut rng)
        .map_err(|_| "SUCCESSOR_PROOF")?;
    emit("S16_OPERATION BUILD_ONLY_PROOF PASS")?;
    let keys = [SpendAuthorizingKey::from(&input.spending_key)];
    let preview = proven
        .clone()
        .apply_signatures(rng, [0; 32], &keys)
        .map_err(|_| "SUCCESSOR_PREVIEW")?;
    let digest = public::authorization_digest(&effects, preview.authorization().proof().as_ref());
    let signed = proven
        .apply_signatures(rng, digest, &keys)
        .map_err(|_| "SUCCESSOR_SIGNATURE")?;
    let bytes = public::Candidate {
        effects,
        proof: signed
            .authorization()
            .proof()
            .as_ref()
            .try_into()
            .map_err(|_| "SUCCESSOR_PROOF_SIZE")?,
        signatures: std::array::from_fn(|i| signed.actions()[i].authorization().into()),
        binding: signed.authorization().binding_signature().into(),
    }
    .encode();
    write_private_new(&retain.join("candidate.bin"), &bytes)?;
    let checked = crypto
        .verify_checked_payment(
            &bytes,
            &context,
            &ledger.genesis_hash(),
            ledger.accepted_roots(),
            ledger.descriptor().payment_profile(),
        )
        .map_err(|_| "SUCCESSOR_NATIVE_VERIFY")?;
    need(
        checked.nullifiers().contains(&real_nf) && checked.fee() == 1,
        "SUCCESSOR_VERIFIED_EFFECTS",
    )
}

use crate::{
    pndr_envelope::{DeliveryGrant, PinnedWorker},
    pndr_import_history::{self, HistoryPaths},
    wallet_v2::WalletV2,
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::pndr_nd1::{Context, Package, Purpose};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) struct Fixture {
    pub(crate) source: PathBuf,
    pub(crate) cases: PathBuf,
    pub(crate) helper: PathBuf,
    pub(crate) genesis: ApplicationGenesis,
    pub(crate) worker: PinnedWorker,
}
pub(crate) struct Receiver {
    pub(crate) wallet: WalletV2,
    pub(crate) view: VerifiedIncremental,
    pub(crate) root: PathBuf,
}
pub(crate) fn read_private(path: &Path, cap: usize) -> Check<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "PRIVATE_READ")?;
    let m = file.metadata().map_err(|_| "PRIVATE_METADATA")?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.len() <= cap as u64,
        "PRIVATE_METADATA",
    )?;
    let mut out = Zeroizing::new(Vec::new());
    file.take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "PRIVATE_READ")?;
    need(out.len() <= cap, "PRIVATE_BOUND")?;
    Ok(out)
}
pub(crate) fn private_dir(path: &Path) -> Check {
    let m = fs::symlink_metadata(path).map_err(|_| "PRIVATE_DIRECTORY")?;
    need(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o700,
        "PRIVATE_DIRECTORY",
    )
}
pub(crate) fn new_dir(path: &Path) -> Check {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "FRESH_DIRECTORY_REQUIRED")
}
impl Fixture {
    pub(crate) fn load() -> Check<Self> {
        Self::load_mode("native-main", false)
    }
    pub(crate) fn load_named(name: &str) -> Check<Self> {
        Self::load_mode(name, false)
    }
    pub(crate) fn load_existing_named(name: &str) -> Check<Self> {
        Self::load_mode(name, true)
    }
    fn load_mode(name: &str, existing: bool) -> Check<Self> {
        let env_path = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or("FIXTURE_ENVIRONMENT")
        };
        let source = env_path("CEC_PNDR_S16_FIXTURE_DIRECTORY")?;
        let cases_parent = env_path("CEC_PNDR_S16_CASE_DIRECTORY")?;
        private_dir(&cases_parent)?;
        let cases = cases_parent.join(name);
        let helper = env_path("CEC_PNDR_S16_HISTORY_HELPER")?;
        let worker_path = env_path("CEC_PNDR_S16_ENVELOPE_WORKER")?;
        need(
            source.is_absolute()
                && cases.is_absolute()
                && source.starts_with(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S16/attempt-01",
                )
                && cases.starts_with(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S16/attempt-01",
                ),
            "FIXTURE_SCOPE",
        )?;
        private_dir(&source)?;
        private_dir(cases.parent().ok_or("FIXTURE_SCOPE")?)?;
        if existing {
            private_dir(&cases)?;
        } else {
            new_dir(&cases)?;
        }
        let worker_sha = hex::decode(
            std::env::var("CEC_PNDR_S16_ENVELOPE_WORKER_SHA256")
                .map_err(|_| "FIXTURE_ENVIRONMENT")?,
        )
        .map_err(|_| "WORKER_BINDING")?
        .try_into()
        .map_err(|_| "WORKER_BINDING")?;
        let worker = PinnedWorker::pin(&worker_path, worker_sha).map_err(|_| "WORKER_PIN")?;
        let metadata: serde_json::Value =
            serde_json::from_slice(&read_private(&source.join("cec-fixture.json"), 16384)?)
                .map_err(|_| "FIXTURE_METADATA")?;
        let config = hex::decode(
            metadata["config_hash_hex"]
                .as_str()
                .ok_or("FIXTURE_METADATA")?,
        )
        .map_err(|_| "FIXTURE_METADATA")?
        .try_into()
        .map_err(|_| "FIXTURE_METADATA")?;
        let engine_path = source.join("engine-genesis.json");
        let engine = read_private(&engine_path, 32 * 1024 * 1024)?;
        let genesis = ApplicationGenesis::load_pndr_evaluation(
            &helper,
            &engine_path,
            Sha256::digest(&*engine).into(),
            config,
            cec_crypto::ProfileArtifacts::embedded(),
        )
        .map_err(|_| "FIXTURE_AUTHENTIC_GENESIS")?;
        if !existing {
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(cases.join("case-events.txt"))
                .map_err(|_| "CASE_EVENT_CAPTURE")?;
            EVENTS.with(|v| *v.borrow_mut() = Some(file));
        }
        Ok(Self {
            source,
            cases,
            helper,
            genesis,
            worker,
        })
    }
    fn paths<'a>(&'a self, root: &'a Path) -> OwnedPaths<'a> {
        OwnedPaths {
            fixture: self,
            engine: self.source.join("engine-genesis.json"),
            blocks: self.source.join("blocks"),
            pages: root.join("public-pages"),
        }
    }
    pub(crate) fn fresh(&self, name: &str, owner: usize, height: u64) -> Check<Receiver> {
        let root = self.cases.join(name);
        new_dir(&root)?;
        let raw = read_private(&self.source.join(format!("owner-{owner}-seed.bin")), 32)?;
        let seed = Zeroizing::new(raw.as_slice().try_into().map_err(|_| "OWNER_SEED")?);
        let owned = self.paths(&root);
        let paths = owned.borrow();
        let (wallet, view) = pndr_import_history::create_fresh(
            &root.join("wallet"),
            &root.join("keyring"),
            seed,
            &self.genesis,
            &paths,
            height,
        )
        .map_err(|_| "NATIVE_FRESH_RECEIVER")?;
        Ok(Receiver { wallet, view, root })
    }
    pub(crate) fn reopen(&self, receiver: Receiver) -> Check<Receiver> {
        let Receiver { wallet, view, root } = receiver;
        drop((view, wallet));
        let (wallet, view) = pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &self.genesis,
            &root.join("public-pages"),
        )
        .map_err(|_| "NATIVE_RECEIVER_REOPEN")?;
        Ok(Receiver { wallet, view, root })
    }
    pub(crate) fn advance(&self, receiver: &mut Receiver, height: u64) -> Check {
        let owned = self.paths(&receiver.root);
        let paths = owned.borrow();
        receiver.view =
            pndr_import_history::advance(&mut receiver.wallet, &self.genesis, &paths, height)
                .map_err(|_| "NATIVE_HISTORY_ADVANCE")?;
        Ok(())
    }
    pub(crate) fn raw(&self, name: &str) -> Check<Zeroizing<Vec<u8>>> {
        read_private(&self.source.join(name), 32768)
    }
    pub(crate) fn grant(
        &self,
        role: u8,
        generation: u64,
        purpose: Purpose,
    ) -> Check<DeliveryGrant> {
        let raw = self.raw(&format!("delivery-generation-{generation}-seed.bin"))?;
        let seed = raw.as_slice().try_into().map_err(|_| "DELIVERY_SEED")?;
        let context = self.genesis.ledger().context();
        Ok(DeliveryGrant::new(
            seed,
            Context::new(
                context.network,
                context.config,
                context.profile,
                self.genesis.ledger().genesis_hash(),
                purpose,
                role,
                generation,
            )
            .map_err(|_| "DELIVERY_CONTEXT")?,
        ))
    }
    pub(crate) fn expected_nf(
        &self,
        payment: usize,
        role_index: usize,
        owner: usize,
    ) -> Check<[u8; 32]> {
        use orchard::note::{NoteVersion, RandomSeed, Rho};
        let package = Package::decode(&self.raw(&format!("package-{payment}-{role_index}.bin"))?)
            .map_err(|_| "FIXTURE_PACKAGE")?;
        let seed = self.raw(&format!("owner-{owner}-seed.bin"))?;
        let sk = cec_crypto::SpendingKey::from_zip32_seed(&seed, 1, zip32::AccountId::ZERO)
            .map_err(|_| "OWNER_KEY")?;
        let o = &package.opening;
        let rho = Option::from(Rho::from_bytes(&o.rho)).ok_or("FIXTURE_RHO")?;
        let rseed = Option::from(RandomSeed::from_bytes(o.rseed, &rho)).ok_or("FIXTURE_RSEED")?;
        let address = Option::from(cec_crypto::Address::from_raw_address_bytes(&o.address))
            .ok_or("FIXTURE_ADDRESS")?;
        let note = Option::<cec_crypto::Note>::from(cec_crypto::Note::from_parts(
            address,
            orchard::value::NoteValue::from_raw(o.value),
            rho,
            rseed,
            NoteVersion::V3,
        ))
        .ok_or("FIXTURE_NOTE")?;
        Ok(note.nullifier(&FullViewingKey::from(&sk)).to_bytes())
    }
}
struct OwnedPaths<'a> {
    fixture: &'a Fixture,
    engine: PathBuf,
    blocks: PathBuf,
    pages: PathBuf,
}
impl OwnedPaths<'_> {
    fn borrow(&self) -> HistoryPaths<'_> {
        HistoryPaths {
            helper: &self.fixture.helper,
            engine_genesis: &self.engine,
            blocks: &self.blocks,
            pages: &self.pages,
        }
    }
}
thread_local! { static EVENTS:std::cell::RefCell<Option<fs::File>>=const{std::cell::RefCell::new(None)}; }
pub(crate) fn emit(line: &str) -> Check {
    use std::io::Write;
    EVENTS.with(|v| {
        let mut borrow = v.borrow_mut();
        let file = borrow.as_mut().ok_or("CASE_EVENT_CAPTURE")?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_data())
            .map_err(|_| "CASE_EVENT_CAPTURE")
    })?;
    println!("{line}");
    Ok(())
}
pub(crate) fn case<T>(name: &'static str, f: impl FnOnce() -> Check<T>) -> Check<T> {
    emit(&format!("S16_CASE {name} START"))?;
    match f() {
        Ok(v) => {
            emit(&format!("S16_CASE {name} PASS"))?;
            Ok(v)
        }
        Err(class) => {
            emit(&format!("S16_CASE {name} FAIL {class}"))?;
            Err(class)
        }
    }
}

use crate::wallet_store::pndr_import::ImportDisposition;
fn enroll(f: &Fixture, r: &mut Receiver, role: u8, generation: u64) -> Check {
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        r.wallet
            .pndr_enroll_delivery(&mut r.view, &f.grant(role, generation, purpose)?)
            .map_err(|_| "NATIVE_DELIVERY_ENROLLMENT")?;
    }
    Ok(())
}
fn intake(f: &Fixture, r: &mut Receiver, stem: &str, reference: &str, cursor: &[u8]) -> Check<u64> {
    let frame = f.raw(&format!("{stem}-frame.bin"))?;
    let reference = if reference.is_empty() {
        None
    } else {
        Some(f.raw(&format!("{reference}-frame.bin"))?)
    };
    r.wallet
        .pndr_intake(
            &mut r.view,
            cursor,
            &frame,
            reference.as_deref().map(|x| x.as_slice()),
            &f.worker,
        )
        .map_err(|_| "NATIVE_DELIVERY_INTAKE")
}
fn publish(f: &Fixture, r: &mut Receiver, id: u64) -> Check<ImportDisposition> {
    let plan = r
        .wallet
        .pndr_prepare(&mut r.view, id, &f.worker, &f.genesis.crypto())
        .map_err(|_| "NATIVE_IMPORT_PREPARE")?;
    let disposition = r
        .wallet
        .pndr_commit(plan)
        .map_err(|_| "NATIVE_IMPORT_COMMIT")?;
    r.wallet
        .refresh_view(&mut r.view)
        .map_err(|_| "NATIVE_VIEW_REFRESH")?;
    Ok(disposition)
}
fn imported(f: &Fixture, r: &mut Receiver, stem: &str, reference: &str) -> Check<u64> {
    let id = intake(f, r, stem, reference, b"local-delivery-data")?;
    need(
        publish(f, r, id)? == ImportDisposition::Imported,
        "NATIVE_IMPORT_EXPECTED",
    )?;
    Ok(id)
}
fn note_count(r: &mut Receiver) -> Check<usize> {
    Ok(r.wallet
        .store
        .inspection_notes_and_locks()
        .map_err(|_| "NATIVE_NOTE_INSPECTION")?
        .0
        .len())
}
fn eligible(r: &mut Receiver, nf: [u8; 32]) -> bool {
    r.wallet.pndr_eligible(&mut r.view, nf).is_ok()
}

fn native_cases() -> Check {
    use crate::pndr_envelope::{self, ErrorKind};
    use std::time::Duration;
    let f = Fixture::load()?;
    let parent_nf = f.expected_nf(0, 0, 1)?;
    let change_nf = f.expected_nf(1, 1, 1)?;
    let open = |frame: &[u8], grant: &DeliveryGrant| {
        pndr_envelope::open(&f.worker, grant, frame, Duration::from_secs(10))
    };
    case("T01.authenticated_delivery", || {
        let frame = f.raw("package-0-0-frame.bin")?;
        let result =
            open(&frame, &f.grant(1, 1, Purpose::Note)?).map_err(|_| "AUTHENTICATED_NOTE_OPEN")?;
        need(
            result.request_bound() && result.child_exit_code() == 0 && result.package().is_ok(),
            "AUTHENTICATED_CHILD_AND_BINDING",
        )?;
        let reference = f.raw("package-0-0-reference-frame.bin")?;
        let result = open(&reference, &f.grant(1, 1, Purpose::LaterReference)?)
            .map_err(|_| "AUTHENTICATED_REFERENCE_OPEN")?;
        need(
            result.request_bound() && result.child_exit_code() == 0 && result.reference().is_ok(),
            "AUTHENTICATED_REFERENCE_BINDING",
        )?;
        let context = f.grant(1, 1, Purpose::Note)?.context().clone();
        need(
            matches!(
                open(&frame, &DeliveryGrant::new([0; 32], context)),
                Err(error) if error.kind() == ErrorKind::Authentication
            ),
            "WRONG_KEY_NO_TOKEN",
        )?;
        let mut corrupt = frame.to_vec();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        need(
            matches!(
                open(&corrupt, &f.grant(1, 1, Purpose::Note)?),
                Err(error) if error.kind() == ErrorKind::Authentication
            ),
            "WRONG_TAG_NO_TOKEN",
        )
    })?;
    case("T01.trusted_context_and_generation", || {
        for label in [
            "foreign-network",
            "foreign-config",
            "foreign-profile",
            "foreign-genesis",
        ] {
            need(
                matches!(
                    open(
                        &f.raw(&format!("package-0-0-{label}-frame.bin"))?,
                        &f.grant(1, 1, Purpose::Note)?,
                    ),
                    Err(error) if error.kind() == ErrorKind::Authentication
                ),
                "FOREIGN_TRUSTED_DOMAIN_REFUSED",
            )?;
        }
        let frame = f.raw("package-0-0-frame.bin")?;
        for (grant, expected) in [
            (f.grant(2, 1, Purpose::Note)?, ErrorKind::Authentication),
            (f.grant(1, 2, Purpose::Note)?, ErrorKind::Authentication),
            (f.grant(1, 1, Purpose::LaterReference)?, ErrorKind::Input),
        ] {
            need(
                matches!(open(&frame, &grant), Err(error) if error.kind() == expected),
                "TRUSTED_SCOPE_REFUSED",
            )?;
        }
        need(
            open(&frame, &f.grant(1, 1, Purpose::Note)?).is_ok(),
            "TRUSTED_CONTEXT_POSITIVE",
        )
    })?;
    case("T01.canonical_private_codec", || {
        use cec_crypto::pndr_nd1::{self as nd1, Reference};
        let package = f.raw("package-0-0.bin")?;
        let reference = f.raw("package-0-0-reference.bin")?;
        need(
            package.len() == 717
                && reference.len() == 80
                && Package::decode(&package)
                    .map_err(|_| "PACKAGE_DECODE")?
                    .encode()
                    .map_err(|_| "PACKAGE_ENCODE")?
                    .as_slice()
                    == package.as_slice()
                && Reference::decode(&reference)
                    .map_err(|_| "REFERENCE_DECODE")?
                    .encode()
                    .map_err(|_| "REFERENCE_ENCODE")?
                    .as_slice()
                    == reference.as_slice(),
            "EXACT_PRIVATE_ROUNDTRIP",
        )?;
        for n in [0, 1, 716] {
            need(
                Package::decode(&package[..n]).is_err(),
                "PACKAGE_TRUNCATION",
            )?;
        }
        let mut trailing = package.to_vec();
        trailing.push(0);
        need(Package::decode(&trailing).is_err(), "PACKAGE_TRAILING")?;
        for (offset, value) in [(0, 0), (15, 3), (48, 2), (49, 2)] {
            let mut bad = package.to_vec();
            bad[offset] = value;
            need(Package::decode(&bad).is_err(), "PACKAGE_CANONICAL_FIELD")?;
        }
        let mut zero = package.to_vec();
        zero[50..58].fill(0);
        need(Package::decode(&zero).is_err(), "PACKAGE_ZERO_GENERATION")?;
        for (name, purpose, len) in [
            ("package-0-0-frame.bin", Purpose::Note, 1875),
            (
                "package-0-0-reference-frame.bin",
                Purpose::LaterReference,
                1238,
            ),
        ] {
            let frame = f.raw(name)?;
            need(
                frame.len() == len && nd1::parse_frame(&frame, purpose).is_ok(),
                "EXACT_FRAME_ROUNDTRIP",
            )?;
            for offset in [8, 9, 10, 12, 14] {
                let mut bad = frame.to_vec();
                bad[offset] ^= 0x80;
                need(
                    nd1::parse_frame(&bad, purpose).is_err(),
                    "FRAME_VERSION_SUITE",
                )?;
            }
            let mut huge = frame.to_vec();
            huge[18..22].fill(0xff);
            need(
                nd1::parse_frame(&huge, purpose).is_err(),
                "FRAME_DECLARATION_BOUND",
            )?;
            need(
                nd1::parse_frame(&frame[..frame.len() - 1], purpose).is_err(),
                "FRAME_TRUNCATION",
            )?;
        }
        Ok(())
    })?;
    let mut primary = f.fresh("complete-owner", 1, 4)?;
    enroll(&f, &mut primary, 1, 1)?;
    enroll(&f, &mut primary, 2, 1)?;
    case("T01.complete_note_and_owner", || {
        for stem in [
            "package-0-0-wrong-opening",
            "package-0-1",
            "package-0-0-wrong-role",
        ] {
            let frame = f.raw(&format!("{stem}-frame.bin"))?;
            need(
                matches!(
                    primary.wallet.pndr_intake(
                        &mut primary.view,
                        b"bad-material",
                        &frame,
                        None,
                        &f.worker,
                    ),
                    Err(crate::WalletError::Note)
                ),
                "AUTHENTICATED_SEMANTIC_REFUSAL",
            )?;
            need(note_count(&mut primary)? == 0, "SEMANTIC_NO_CREDIT")?;
        }
        imported(&f, &mut primary, "package-1-1", "package-1-1-reference")?;
        need(
            eligible(&mut primary, change_nf) && note_count(&mut primary)? == 1,
            "COMPLETE_NATIVE_NOTE",
        )
    })?;
    case("T02.accepted_output_binding", || {
        let id = intake(
            &f,
            &mut primary,
            "package-1-1-swapped-slot",
            "",
            b"swapped-slot",
        )?;
        need(
            publish(&f, &mut primary, id)? == ImportDisposition::Refused,
            "ACCEPTED_SLOT_REFUSED",
        )?;
        let frame = f.raw("package-1-1-wrong-eid-frame.bin")?;
        let reference = f.raw("package-1-1-reference-frame.bin")?;
        need(
            matches!(
                primary.wallet.pndr_intake(
                    &mut primary.view,
                    b"wrong-eid",
                    &frame,
                    Some(&reference),
                    &f.worker,
                ),
                Err(crate::WalletError::Note)
            ),
            "ACCEPTED_EID_REFUSED",
        )?;
        let original_events = primary
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .event_count;
        let original_candidates = primary
            .wallet
            .store
            .candidate_ids(None, 128)
            .map_err(|_| "NATIVE_VALUE_INDEX")?;
        let original_association = primary
            .wallet
            .store
            .pndr_association(&change_nf)
            .map_err(|_| "NATIVE_ASSOCIATION")?
            .ok_or("NATIVE_ASSOCIATION")?;
        let id = intake(
            &f,
            &mut primary,
            "package-1-1-wrong-eid",
            "",
            b"wrong-eid-without-reference",
        )?;
        need(
            publish(&f, &mut primary, id)? == ImportDisposition::Pending
                && note_count(&mut primary)? == 1
                && primary
                    .wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .event_count
                    == original_events,
            "CHANGED_EID_HAS_NO_ACCEPTED_OUTPUT",
        )?;
        let candidates = primary
            .wallet
            .store
            .candidate_ids(None, 128)
            .map_err(|_| "NATIVE_VALUE_INDEX")?;
        need(
            candidates.0 == original_candidates.0
                && candidates.1.is_none() == original_candidates.1.is_none()
                && primary
                    .wallet
                    .store
                    .pndr_association(&change_nf)
                    .map_err(|_| "NATIVE_ASSOCIATION")?
                    .is_some_and(|a| a == original_association),
            "CHANGED_EID_NO_NOTE_EVENT_OR_VALUE",
        )?;

        let data = primary
            .wallet
            .store
            .note_data(&change_nf)
            .map_err(|_| "NATIVE_NOTE")?
            .ok_or("NATIVE_NOTE")?;
        let package = Package::decode(&f.raw("package-1-1.bin")?).map_err(|_| "FIXTURE_PACKAGE")?;
        need(
            data.position == Some(f.genesis.ledger().tree_size() + 2 + u64::from(package.slot))
                && data.action == package.slot,
            "AUTHENTIC_ORDER_POSITION",
        )?;
        let mut packet_position = f.raw("package-1-1.bin")?.to_vec();
        packet_position.extend(0u64.to_le_bytes());
        need(
            Package::decode(&packet_position).is_err(),
            "PACKET_POSITION_HAS_NO_AUTHORITY",
        )
    })?;
    case("T02.delivery_is_not_sender_identity", || {
        let original = f.raw("package-1-1-frame.bin")?;
        let rewrap = f.raw("third-party-public-rewrap/rewrapped-frame.bin")?;
        need(
            original.as_slice() != rewrap.as_slice(),
            "FRESH_THIRD_PARTY_WRAP",
        )?;
        let a = open(&original, &f.grant(2, 1, Purpose::Note)?).map_err(|_| "ORIGINAL_OPEN")?;
        let b =
            open(&rewrap, &f.grant(2, 1, Purpose::Note)?).map_err(|_| "THIRD_PARTY_REWRAP_OPEN")?;
        need(
            a.plaintext() == b.plaintext() && b.request_bound(),
            "REWRAP_INTEGRITY_ONLY",
        )
    })?;
    let mut before = f.fresh("package-before-chain", 1, 0)?;
    enroll(&f, &mut before, 1, 1)?;
    before = case("T02.package_before_chain", || {
        let mut before = before;
        let id = intake(
            &f,
            &mut before,
            "package-0-0",
            "package-0-0-reference",
            b"before-chain",
        )?;
        need(
            publish(&f, &mut before, id)? == ImportDisposition::Pending
                && note_count(&mut before)? == 0,
            "PACKAGE_PENDING_NO_CREDIT",
        )?;
        before = f.reopen(before)?;
        need(
            note_count(&mut before)? == 0 && before.view.height() == 0,
            "PENDING_ENCRYPTED_REOPEN",
        )?;
        f.advance(&mut before, 1)?;
        before
            .wallet
            .pndr_reconcile(&mut before.view, &f.worker, &f.genesis.crypto())
            .map_err(|_| "PENDING_RECONCILIATION")?;
        need(
            eligible(&mut before, parent_nf) && note_count(&mut before)? == 1,
            "PACKAGE_JOIN_AFTER_ACCEPTANCE",
        )?;
        Ok(before)
    })?;
    let mut late = f.fresh("chain-before-package", 1, 4)?;
    late = f.reopen(late)?;
    enroll(&f, &mut late, 1, 1)?;
    case("T02.chain_before_package", || {
        let head = (
            late.view.height(),
            late.view.state_hash(),
            late.view.payment_count(),
        );
        let scan = late
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .public_scan_count;
        imported(&f, &mut late, "package-0-0", "package-0-0-reference")?;
        need(
            (
                late.view.height(),
                late.view.state_hash(),
                late.view.payment_count(),
            ) == head
                && late
                    .wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .public_scan_count
                    == scan
                && !eligible(&mut late, parent_nf),
            "LATE_LOCAL_JOIN_NO_SCAN_REWIND",
        )?;
        need(
            late.view
                .state_hash_at(1)
                .map_err(|_| "AUTHENTIC_PREFIX_LOOKAHEAD")?
                == before.view.state_hash(),
            "PREFIX_STATE_AUTHENTICATED_BY_LATER_HEADER",
        )
    })?;
    case("T03.receipt_before_checkpoint", || {
        use cec_core::certificate::Receipt;
        let receipt = f.raw("receipt-0.bin")?;
        let ledger = f.genesis.ledger();
        let decoded = Receipt::decode_selected(
            &receipt,
            &ledger.context(),
            ledger.descriptor().roster(),
            public::T_LEN,
            ledger.descriptor().receipt_profile(),
        )
        .map_err(|_| "GENUINE_RECEIPT")?;
        ledger
            .verify_payment(&f.genesis.crypto(), decoded.payment)
            .map_err(|_| "GENUINE_PENDING_PROOF")?;
        let mut r = f.fresh("receipt-before-checkpoint", 1, 0)?;
        enroll(&f, &mut r, 1, 1)?;
        let id = intake(
            &f,
            &mut r,
            "package-0-0",
            "package-0-0-reference",
            b"receipt-before-checkpoint",
        )?;
        need(
            publish(&f, &mut r, id)? == ImportDisposition::Pending
                && note_count(&mut r)? == 0
                && !eligible(&mut r, parent_nf),
            "RECEIPT_NOT_CREDIT_OR_WITNESS",
        )?;
        f.advance(&mut r, 1)?;
        need(
            publish(&f, &mut r, id)? == ImportDisposition::Imported && eligible(&mut r, parent_nf),
            "CHECKPOINT_ENABLES_NOTE",
        )
    })?;
    case("T03.independent_durable_progress", || {
        let mut r = f.fresh("independent-progress", 1, 0)?;
        enroll(&f, &mut r, 1, 1)?;
        enroll(&f, &mut r, 2, 1)?;
        let later = intake(
            &f,
            &mut r,
            "package-1-1",
            "package-1-1-reference",
            b"opaque-later",
        )?;
        r = f.reopen(r)?;
        let earlier = intake(
            &f,
            &mut r,
            "package-0-0",
            "package-0-0-reference",
            b"opaque-earlier",
        )?;
        need(
            later < earlier
                && r.wallet
                    .store
                    .pndr_progress()
                    .map_err(|_| "DELIVERY_PROGRESS")?
                    .delivered
                    == 2
                && r.wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .public_scan_count
                    == 0,
            "INDEPENDENT_PROGRESS_BEFORE_CHAIN",
        )?;
        r = f.reopen(r)?;
        f.advance(&mut r, 4)?;
        r.wallet
            .pndr_reconcile(&mut r.view, &f.worker, &f.genesis.crypto())
            .map_err(|_| "OUT_OF_ORDER_RECONCILE")?;
        need(
            note_count(&mut r)? == 2
                && eligible(&mut r, change_nf)
                && !eligible(&mut r, parent_nf)
                && r.wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .public_scan_count
                    == 2,
            "OUT_OF_ORDER_RETAINED_ONCE",
        )
    })?;
    case("T03.retained_key_then_reconcile", || {
        let mut r = f.fresh("retained-generation", 1, 4)?;
        enroll(&f, &mut r, 1, 1)?;
        enroll(&f, &mut r, 2, 1)?;
        r.wallet
            .pndr_test_remove_delivery_key(&mut r.view, 2, 1)
            .map_err(|_| "SCOPED_KEY_UNAVAILABLE")?;
        let head = (
            r.view.height(),
            r.view.state_hash(),
            r.wallet
                .store
                .metadata()
                .map_err(|_| "NATIVE_METADATA")?
                .public_scan_count,
        );
        let id = intake(
            &f,
            &mut r,
            "package-1-1",
            "package-1-1-reference",
            b"old-generation",
        )?;
        need(
            publish(&f, &mut r, id)? == ImportDisposition::WaitingKey && note_count(&mut r)? == 0,
            "OLD_KEY_RETRYABLE_NOT_CREDITED",
        )?;
        imported(&f, &mut r, "package-0-0", "package-0-0-reference")?;
        r = f.reopen(r)?;
        enroll(&f, &mut r, 2, 1)?;
        need(
            publish(&f, &mut r, id)? == ImportDisposition::Imported && eligible(&mut r, change_nf),
            "RETAINED_ORIGINAL_KEY_RECONCILES",
        )?;
        need(
            (
                r.view.height(),
                r.view.state_hash(),
                r.wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .public_scan_count,
            ) == head,
            "RETAINED_KEY_NO_SCAN_REWIND",
        )
    })?;
    case("T03.stale_import_publication_refused", || {
        let id = intake(
            &f,
            &mut before,
            "package-0-0",
            "package-0-0-reference",
            b"stale-private",
        )?;
        let plan = before
            .wallet
            .pndr_prepare(&mut before.view, id, &f.worker, &f.genesis.crypto())
            .map_err(|_| "STALE_IMPORT_PREPARE")?;
        enroll(&f, &mut before, 1, 2)?;
        need(
            matches!(
                before.wallet.pndr_commit(plan),
                Err(crate::WalletError::JournalRollback)
            ),
            "STALE_PRIVATE_SELECTION_REFUSED",
        )?;
        let plan = before
            .wallet
            .pndr_prepare(&mut before.view, id, &f.worker, &f.genesis.crypto())
            .map_err(|_| "STALE_IMPORT_PREPARE")?;
        f.advance(&mut before, 4)?;
        need(
            matches!(
                before.wallet.pndr_commit(plan),
                Err(crate::WalletError::JournalRollback)
            ),
            "STALE_PUBLIC_SELECTION_REFUSED",
        )?;
        need(
            publish(&f, &mut before, id)? == ImportDisposition::Imported
                && !eligible(&mut before, parent_nf),
            "NEW_SELECTION_REVALIDATED",
        )
    })?;
    primary = case("T04.identical_delivery_idempotent", || {
        let mut primary = primary;
        let events = primary
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .event_count;
        for _ in 0..3 {
            imported(&f, &mut primary, "package-1-1", "package-1-1-reference")?;
        }
        primary = f.reopen(primary)?;
        imported(&f, &mut primary, "package-1-1", "package-1-1-reference")?;
        need(
            note_count(&mut primary)? == 1
                && primary
                    .wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .event_count
                    == events
                && eligible(&mut primary, change_nf),
            "EXACT_DUPLICATE_ONE_NOTE_EVENT_VALUE",
        )?;
        Ok(primary)
    })?;
    case("T04.rewrap_and_generation_idempotent", || {
        let original = primary
            .wallet
            .store
            .pndr_association(&change_nf)
            .map_err(|_| "NATIVE_ASSOCIATION")?
            .ok_or("NATIVE_ASSOCIATION")?;
        let events = primary
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .event_count;
        imported(&f, &mut primary, "package-1-1-rewrap", "")?;
        enroll(&f, &mut primary, 2, 2)?;
        imported(&f, &mut primary, "package-1-1-generation-2", "")?;
        imported(&f, &mut primary, "package-1-1-memo-rewrap", "")?;
        need(
            note_count(&mut primary)? == 1
                && primary
                    .wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .event_count
                    == events
                && primary
                    .wallet
                    .store
                    .pndr_association(&change_nf)
                    .map_err(|_| "NATIVE_ASSOCIATION")?
                    .is_some_and(|a| a == original),
            "REWRAP_GENERATION_MEMO_ONE_FINANCIAL_IDENTITY",
        )
    })?;
    case("T04.resigned_unaccepted_reference", || {
        let accepted =
            public::parse(&f.raw("payment-0.bin")?).map_err(|_| "ACCEPTED_PUBLIC_PARSE")?;
        let alternate = public::parse(&f.raw("payment-0-resigned.bin")?)
            .map_err(|_| "RESIGNED_PUBLIC_PARSE")?;
        need(
            accepted.effects.id() == alternate.effects.id()
                && public::transaction_id(&accepted.encode())
                    != public::transaction_id(&alternate.encode()),
            "GENUINE_ALTERNATE_SIGNATURES",
        )?;
        f.genesis
            .ledger()
            .verify_payment(&f.genesis.crypto(), &alternate.encode())
            .map_err(|_| "RESIGNED_NATIVE_VERIFY")?;
        let events = late
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .event_count;
        let id = intake(
            &f,
            &mut late,
            "package-0-0",
            "package-0-0-resigned-reference",
            b"resigned-unaccepted",
        )?;
        need(
            publish(&f, &mut late, id)? == ImportDisposition::Pending
                && note_count(&mut late)? == 1
                && late
                    .wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .event_count
                    == events,
            "UNACCEPTED_TID_NO_CREDIT",
        )
    })?;
    case("T04.conflicting_association", || {
        let mut r = f.fresh("conflicting-association", 1, 4)?;
        enroll(&f, &mut r, 2, 1)?;
        let note = f.raw("package-1-1-frame.bin")?;
        let wrong = f.raw("package-1-1-wrong-reference-frame.bin")?;
        need(
            matches!(
                r.wallet.pndr_intake(
                    &mut r.view,
                    b"wrong-before-valid",
                    &note,
                    Some(&wrong),
                    &f.worker,
                ),
                Err(crate::WalletError::Note)
            ) && note_count(&mut r)? == 0,
            "WRONG_REFERENCE_CANNOT_POISON",
        )?;
        imported(&f, &mut r, "package-1-1", "package-1-1-reference")?;
        let original = r
            .wallet
            .store
            .pndr_association(&change_nf)
            .map_err(|_| "NATIVE_ASSOCIATION")?
            .ok_or("NATIVE_ASSOCIATION")?;
        let id = intake(
            &f,
            &mut r,
            "package-1-1-swapped-slot",
            "",
            b"conflicting-output",
        )?;
        need(
            publish(&f, &mut r, id)? == ImportDisposition::Refused,
            "INCONSISTENT_ACCEPTED_OUTPUT_REFUSED",
        )?;
        imported(&f, &mut r, "package-1-1", "package-1-1-reference")?;
        need(
            note_count(&mut r)? == 1
                && r.wallet
                    .store
                    .pndr_association(&change_nf)
                    .map_err(|_| "NATIVE_ASSOCIATION")?
                    .is_some_and(|a| a == original),
            "ORIGINAL_ASSOCIATION_PRESERVED",
        )
    })?;
    late = case("T05.already_spent_late_import", || {
        let mut late = late;
        late = f.reopen(late)?;
        let spender = late
            .view
            .spend(&parent_nf)
            .map_err(|_| "AUTHENTIC_SPENT_LOOKUP")?
            .ok_or("AUTHENTIC_SPENT_LOOKUP")?;
        need(
            spender == public::transaction_id(&f.raw("payment-1.bin")?)
                && late
                    .wallet
                    .store
                    .note_data(&parent_nf)
                    .map_err(|_| "HISTORICAL_NOTE")?
                    .is_some()
                && !eligible(&mut late, parent_nf),
            "LATE_SPENT_HISTORY_NEVER_AVAILABLE",
        )?;
        let candidates = late
            .wallet
            .store
            .note_candidates(None, 128)
            .map_err(|_| "SPENT_VALUE_INDEX")?;
        need(
            candidates.rows.is_empty() && candidates.next.is_none(),
            "SPENT_NOTE_ABSENT_FROM_VALUE_INDEX",
        )?;
        let spent = late
            .wallet
            .store
            .pndr_spent_association(&parent_nf)
            .map_err(|_| "RETAINED_SPEND_ASSOCIATION")?
            .ok_or("RETAINED_SPEND_ASSOCIATION")?;
        need(
            spent.nullifier == parent_nf
                && spent.spending_tx == spender
                && spent.height == 2
                && spent.state_hash
                    == late
                        .view
                        .state_hash_at(2)
                        .map_err(|_| "AUTHENTIC_SPENDER_STATE")?,
            "RETAINED_AUTHENTIC_SPENDER_HEIGHT_STATE",
        )?;

        Ok(late)
    })?;
    case("T05.redelivery_preserves_locks_and_spends", || {
        let mut r = f.fresh("locked-redelivery", 1, 4)?;
        enroll(&f, &mut r, 2, 1)?;
        imported(&f, &mut r, "package-1-1", "package-1-1-reference")?;
        let command = [0x16; 32];
        r.wallet
            .pndr_reserve_for_test(&mut r.view, change_nf, command)
            .map_err(|_| "GENUINE_NATIVE_RESERVATION")?;
        r = f.reopen(r)?;
        let events = r
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .event_count;
        imported(&f, &mut r, "package-1-1-rewrap", "")?;
        need(
            r.wallet
                .store
                .lock_data(&change_nf)
                .map_err(|_| "NATIVE_LOCK")?
                .is_some_and(|l| l.original == command)
                && !eligible(&mut r, change_nf)
                && r.wallet
                    .store
                    .metadata()
                    .map_err(|_| "NATIVE_METADATA")?
                    .event_count
                    == events,
            "REDELIVERY_PRESERVES_ORIGINAL_LOCK",
        )?;
        imported(&f, &mut late, "package-0-0", "package-0-0-reference")?;
        need(
            !eligible(&mut late, parent_nf) && note_count(&mut late)? == 1,
            "REDELIVERY_PRESERVES_SPENT_STATE",
        )
    })?;
    primary = case("T05.authentic_witness_reconstruction", || {
        let mut primary = primary;
        primary = f.reopen(primary)?;
        let input = primary
            .wallet
            .pndr_eligible(&mut primary.view, change_nf)
            .map_err(|_| "NATIVE_ELIGIBILITY")?;
        let cmx = orchard::note::ExtractedNoteCommitment::from(input.note.commitment());
        let position = u64::from(input.path.position());
        need(
            input.path.root(cmx).to_bytes() == primary.view.root()
                && primary
                    .view
                    .commitment(position)
                    .map_err(|_| "AUTHENTIC_LEAF")?
                    == cmx.to_bytes()
                && input
                    .note
                    .nullifier(&FullViewingKey::from(&input.spending_key))
                    .to_bytes()
                    == change_nf,
            "AUTHENTIC_NATIVE_PATH_ROOT_NULLIFIER",
        )?;
        Ok(primary)
    })?;
    case("T05.build_only_successor", || {
        let input = primary
            .wallet
            .pndr_eligible(&mut primary.view, change_nf)
            .map_err(|_| "IMPORTED_NATIVE_SUCCESSOR_INPUT")?;
        let replay = cec_abci::observer::VerifiedReplay::replay_until(
            &f.genesis,
            &f.helper,
            &f.source.join("engine-genesis.json"),
            &f.source.join("blocks"),
            4,
            std::time::Instant::now() + Duration::from_secs(120),
        )
        .map_err(|_| "SUCCESSOR_AUTHENTIC_REPLAY")?;
        need(
            replay.ledger().state_hash() == primary.view.state_hash()
                && replay.ledger().root() == primary.view.root(),
            "SUCCESSOR_SOURCE_STATE",
        )?;
        native_build_only_successor(
            input,
            replay.ledger(),
            &f.source.join("build-only-successor"),
        )?;
        need(
            primary
                .wallet
                .store
                .metadata()
                .map_err(|_| "NATIVE_METADATA")?
                .operation_count
                == 0,
            "BUILD_ONLY_NO_OUTBOX",
        )
    })?;

    remaining_cases(&f, &mut primary, change_nf)?;
    Ok(())
}

fn history_and_private_guards(f: &Fixture, primary: &mut Receiver, change_nf: [u8; 32]) -> Check {
    // Every negative has an actually imported positive note first. Guard
    // metadata fixtures do not claim a fresh seed-recovery qualification.
    let mut guarded = f.fresh("seed-only-negative-guard", 1, 4)?;
    enroll(&f, &mut guarded, 2, 1)?;
    imported(&f, &mut guarded, "package-1-1", "package-1-1-reference")?;
    need(
        eligible(&mut guarded, change_nf),
        "GUARD_POSITIVE_ELIGIBILITY",
    )?;
    guarded
        .wallet
        .store
        .pndr_test_guard(true, None)
        .map_err(|_| "NATIVE_SEED_GUARD_FIXTURE")?;
    guarded
        .wallet
        .refresh_view(&mut guarded.view)
        .map_err(|_| "NATIVE_VIEW_REFRESH")?;
    need(
        !eligible(&mut guarded, change_nf),
        "SEED_ONLY_GUARD_REFUSED",
    )?;
    let mut floor = f.fresh("known-floor-negative-guard", 1, 4)?;
    enroll(&f, &mut floor, 2, 1)?;
    imported(&f, &mut floor, "package-1-1", "package-1-1-reference")?;
    let mut wrong = floor.view.state_hash();
    wrong[0] ^= 1;
    floor
        .wallet
        .store
        .pndr_test_guard(
            false,
            Some(crate::wallet_store::CursorData {
                height: floor.view.height(),
                state_hash: wrong,
            }),
        )
        .map_err(|_| "NATIVE_FLOOR_GUARD_FIXTURE")?;
    floor
        .wallet
        .refresh_view(&mut floor.view)
        .map_err(|_| "NATIVE_VIEW_REFRESH")?;
    need(
        !eligible(&mut floor, change_nf),
        "KNOWN_FLOOR_GUARD_REFUSED",
    )?;
    let mut stale = VerifiedIncremental::restore(
        &f.genesis,
        primary
            .wallet
            .store
            .joint_head()
            .map_err(|_| "PROTECTED_HEAD")?,
        &primary.root.join("public-pages"),
    )
    .map_err(|_| "PROTECTED_STALE_VIEW")?;
    enroll(f, primary, 1, 2)?;
    need(
        primary.wallet.pndr_eligible(&mut stale, change_nf).is_err(),
        "STALE_PROTECTED_LEASE_REFUSED",
    )?;
    let missing = f.cases.join("missing-public-pages");
    new_dir(&missing)?;
    need(
        VerifiedIncremental::restore(
            &f.genesis,
            primary
                .wallet
                .store
                .joint_head()
                .map_err(|_| "PROTECTED_HEAD")?,
            &missing,
        )
        .is_err(),
        "MISSING_PUBLIC_PAGE_REFUSED",
    )?;
    let corrupt = f.cases.join("corrupt-public-pages");
    fn corrupt_copy(source: &Path, dest: &Path, budget: &mut u64) -> Check {
        new_dir(dest)?;
        for item in fs::read_dir(source).map_err(|_| "NEGATIVE_PAGE_COPY")? {
            let item = item.map_err(|_| "NEGATIVE_PAGE_COPY")?;
            let m = fs::symlink_metadata(item.path()).map_err(|_| "NEGATIVE_PAGE_COPY")?;
            need(!m.file_type().is_symlink(), "NEGATIVE_PAGE_SYMLINK")?;
            if m.is_dir() {
                corrupt_copy(&item.path(), &dest.join(item.file_name()), budget)?;
            } else {
                need(
                    m.is_file() && m.len() <= 32 * 1024 * 1024,
                    "NEGATIVE_PAGE_COPY_BOUND",
                )?;
                *budget = budget
                    .checked_add(m.len())
                    .ok_or("NEGATIVE_PAGE_COPY_BOUND")?;
                need(*budget <= 256 * 1024 * 1024, "NEGATIVE_PAGE_COPY_BOUND")?;
                let mut bytes = fs::read(item.path()).map_err(|_| "NEGATIVE_PAGE_COPY")?;
                if let Some(first) = bytes.first_mut() {
                    *first ^= 1;
                }
                let target = dest.join(item.file_name());
                write_private_new(&target, &bytes)?;
                // Independent synthetic copy: preserve readonly metadata so
                // this case exercises corrupt bytes rather than permissions.
                fs::set_permissions(&target, fs::Permissions::from_mode(m.mode() & 0o777))
                    .map_err(|_| "NEGATIVE_PAGE_METADATA")?;
            }
        }
        Ok(())
    }
    corrupt_copy(&primary.root.join("public-pages"), &corrupt, &mut 0)?;
    need(
        VerifiedIncremental::restore(
            &f.genesis,
            primary
                .wallet
                .store
                .joint_head()
                .map_err(|_| "PROTECTED_HEAD")?,
            &corrupt,
        )
        .is_err(),
        "CORRUPT_PUBLIC_PAGE_REFUSED",
    )?;
    need(
        eligible(primary, change_nf),
        "ORIGINAL_PUBLIC_PAGES_REMAIN_VALID",
    )?;
    let bad_blocks = f.cases.join("altered-signed-checkpoint");
    new_dir(&bad_blocks)?;
    for height in 1..=4 {
        for kind in ["block", "commit"] {
            let name = format!("{kind}-{height}.json");
            let mut bytes = f.raw(&format!("blocks/{name}"))?;
            if height == 2 && kind == "commit" {
                let mut value: serde_json::Value =
                    serde_json::from_slice(&bytes).map_err(|_| "NEGATIVE_SIGNATURE_JSON")?;
                let signature = value
                    .pointer_mut("/signed_header/commit/signatures/0/signature")
                    .ok_or("NEGATIVE_SIGNATURE_FIELD")?;
                let mut text = signature
                    .as_str()
                    .ok_or("NEGATIVE_SIGNATURE_FIELD")?
                    .as_bytes()
                    .to_vec();
                need(!text.is_empty(), "NEGATIVE_SIGNATURE_FIELD")?;
                text[0] = if text[0] == b'A' { b'B' } else { b'A' };
                *signature = serde_json::Value::String(
                    String::from_utf8(text).map_err(|_| "NEGATIVE_SIGNATURE_FIELD")?,
                );
                bytes = Zeroizing::new(
                    serde_json::to_vec(&value).map_err(|_| "NEGATIVE_SIGNATURE_JSON")?,
                );
            }
            write_private_new(&bad_blocks.join(name), &bytes)?;
        }
    }
    let bad = cec_abci::observer::VerifiedReplay::replay_until(
        &f.genesis,
        &f.helper,
        &f.source.join("engine-genesis.json"),
        &bad_blocks,
        4,
        std::time::Instant::now() + std::time::Duration::from_secs(120),
    );
    fn actual_native_refusal(error: &cec_abci::observer::ReplayError) -> bool {
        match error {
            cec_abci::observer::ReplayError::Observed { source, .. } => {
                actual_native_refusal(source)
            }
            cec_abci::observer::ReplayError::Native(error) => {
                matches!(
                    error.to_string().as_str(),
                    "NATIVE_VERIFIER_REJECTED" | "NATIVE_VERIFIER_INCOMPLETE_OUTPUT"
                )
            }
            _ => false,
        }
    }
    need(
        bad.as_ref().err().is_some_and(actual_native_refusal),
        "ALTERED_CHECKPOINT_REPLAY_FAIL_CLOSED",
    )?;
    crate::pndr_s16_kill_tests::audit_native_signature_refusal(
        f,
        &bad_blocks,
        &f.cases.join("native-signature-audit"),
    )
}
fn legacy_default_privacy_guards(
    f: &Fixture,
    primary: &mut Receiver,
    change_nf: [u8; 32],
) -> Check {
    let engine: cec_abci::genesis::EngineAppState = cec_abci::genesis::EngineAppState::decode(
        &f.raw("app-state.json")?,
        cec_crypto::ProfileArtifacts::embedded()
            .profile
            .ok_or("DEFAULT_BASE_PROFILE")?,
        cec_abci::genesis::GenesisLimits {
            app_state_bytes: 32 * 1024 * 1024,
            descriptor_bytes: 1024 * 1024,
            metadata_bytes: 16 * 1024 * 1024,
            bundle_bytes: 32 * 1024 * 1024,
        },
    )
    .map_err(|_| "DEFAULT_APP_STATE")?;
    need(
        cec_ledger::NetworkDescriptor::parse(&engine.network_descriptor).is_err()
            && !f.genesis.ledger().descriptor().network_admission_allowed(),
        "CURRENT_ADMISSION_DISABLED",
    )?;
    need(
        cec_ledger::Ledger::initialize(
            &f.genesis.crypto(),
            &engine.network_descriptor,
            &engine.genesis_metadata,
            &engine.genesis_bundles,
        )
        .is_err(),
        "LEGACY_LOADER_REFUSES_CANDIDATE",
    )?;
    for operation in [
        "pndr_import",
        "private_note_import",
        "export_private_note",
        "send_pndr",
    ] {
        let bytes = serde_json::to_vec(&serde_json::json!({"operation":operation}))
            .map_err(|_| "DEFAULT_API_JSON")?;
        need(
            serde_json::from_slice::<cec_api::Request>(&bytes).is_err(),
            "PUBLIC_RELEASE_ROUTE_CLOSED",
        )?;
    }
    let input = primary
        .wallet
        .pndr_eligible(&mut primary.view, change_nf)
        .map_err(|_| "DEFAULT_GUARD_POSITIVE_IMPORTED_NOTE")?;
    let network = primary.view.context().network;
    let receiver = crate::address::encode_address(&network, &input.note.recipient())
        .map_err(|_| "DEFAULT_GUARD_VALID_ADDRESS")?;
    let request = crate::PaymentRequest::from_address(&receiver, &network, 1)
        .map_err(|_| "DEFAULT_GUARD_VALID_REQUEST")?;
    let counts = {
        let m = primary
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?;
        (m.operation_count, m.intent_count)
    };
    need(
        matches!(
            primary
                .wallet
                .select_payment(&mut primary.view, [0x76; 32], &request),
            Err(crate::WalletError::Network)
        ),
        "ORDINARY_SEND_SELECTION_CANDIDATE_DISABLED",
    )?;
    let after = {
        let m = primary
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?;
        (m.operation_count, m.intent_count)
    };
    need(
        after == counts && eligible(primary, change_nf),
        "ORDINARY_SEND_GUARD_HAS_NO_MUTATION",
    )?;
    need(
        primary
            .wallet
            .store
            .metadata()
            .map_err(|_| "NATIVE_METADATA")?
            .operation_count
            == 0,
        "NO_BUILD_ONLY_OUTBOX",
    )
}
fn remaining_cases(f: &Fixture, primary: &mut Receiver, change_nf: [u8; 32]) -> Check {
    case("T06.history_and_private_guards", || {
        history_and_private_guards(f, primary, change_nf)
    })?;
    crate::pndr_s16_kill_tests::run_cases(f)?;
    case("T06.legacy_default_privacy_handoff", || {
        legacy_default_privacy_guards(f, primary, change_nf)
    })
}

#[test]
#[ignore = "requires fresh owner-private S16 signed fixture and pinned workers"]
fn pndr_s16_native_integration() {
    std::panic::set_hook(Box::new(|_| eprintln!("S16_NATIVE_TEST FAIL PANIC")));
    if let Err(class) = native_cases() {
        eprintln!("S16_NATIVE_TEST FAIL {class}");
        panic!("S16_NATIVE_TEST_FAILED");
    }
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Check {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "PRIVATE_FIXTURE_WRITE")?;
    f.write_all(bytes).map_err(|_| "PRIVATE_FIXTURE_WRITE")?;
    f.sync_all().map_err(|_| "PRIVATE_FIXTURE_SYNC")
}

#[test]
#[ignore = "requires fresh owner-private S16 fixture and pinned workers"]
fn pndr_s16_positive_smoke() {
    std::panic::set_hook(Box::new(|_| eprintln!("S16_NATIVE_TEST FAIL PANIC")));
    let run = || -> Check {
        let f = Fixture::load_named("positive-smoke")?;
        let mut r = f.fresh("receiver", 1, 4)?;
        enroll(&f, &mut r, 2, 1)?;
        imported(&f, &mut r, "package-1-1", "package-1-1-reference")?;
        let nf = f.expected_nf(1, 1, 1)?;
        need(
            note_count(&mut r)? == 1 && eligible(&mut r, nf),
            "POSITIVE_DURABLE_IMPORT",
        )?;
        r = f.reopen(r)?;
        need(
            note_count(&mut r)? == 1 && eligible(&mut r, nf),
            "POSITIVE_DURABLE_REOPEN",
        )
    };
    if let Err(class) = run() {
        eprintln!("S16_NATIVE_TEST FAIL {class}");
        panic!("S16_NATIVE_TEST_FAILED");
    }
}

fn review_regressions() -> Check {
    let f = Fixture::load_named("review-regressions")?;
    let parent_nf = f.expected_nf(0, 0, 1)?;
    let change_nf = f.expected_nf(1, 1, 1)?;
    emit("S16_REGRESSION OPTIONAL_REFERENCE_KEY START")?;
    let mut optional = f.fresh("optional-reference-key", 1, 4)?;
    optional
        .wallet
        .pndr_enroll_delivery(&mut optional.view, &f.grant(2, 1, Purpose::Note)?)
        .map_err(|_| "OPTIONAL_REFERENCE_NOTE_ENROLLMENT")?;
    imported(&f, &mut optional, "package-1-1", "package-1-1-reference")?;
    need(
        note_count(&mut optional)? == 1 && eligible(&mut optional, change_nf),
        "OPTIONAL_REFERENCE_KEY_DOES_NOT_BLOCK_NOTE",
    )?;
    emit("S16_REGRESSION OPTIONAL_REFERENCE_KEY PASS")?;
    emit("S16_REGRESSION REMOVED_IMPORTED_KEY_CONTINUATION START")?;
    let mut removed = f.fresh("removed-imported-key", 1, 1)?;
    enroll(&f, &mut removed, 1, 1)?;
    let old = imported(&f, &mut removed, "package-0-0", "package-0-0-reference")?;
    removed
        .wallet
        .pndr_test_remove_delivery_key(&mut removed.view, 1, 1)
        .map_err(|_| "IMPORTED_KEY_REMOVAL")?;
    enroll(&f, &mut removed, 2, 2)?;
    let later = intake(
        &f,
        &mut removed,
        "package-1-1-generation-2",
        "",
        b"later-generation",
    )?;
    need(
        publish(&f, &mut removed, later)? == ImportDisposition::Pending,
        "LATER_PACKAGE_PENDING_AT_PREFIX",
    )?;
    f.advance(&mut removed, 4)?;
    removed
        .wallet
        .pndr_reconcile(&mut removed.view, &f.worker, &f.genesis.crypto())
        .map_err(|_| "IMPORTED_REMOVED_KEY_RECONCILIATION")?;
    need(
        removed
            .wallet
            .store
            .pndr_delivery_state(old)
            .map_err(|_| "DELIVERY_STATE")?
            .disposition
            == ImportDisposition::Imported
            && removed
                .wallet
                .store
                .pndr_delivery_state(later)
                .map_err(|_| "DELIVERY_STATE")?
                .disposition
                == ImportDisposition::Imported
            && note_count(&mut removed)? == 2
            && !eligible(&mut removed, parent_nf)
            && eligible(&mut removed, change_nf),
        "IMPORTED_REMOVED_KEY_CONTINUES_NEXT_NOTE",
    )?;
    emit("S16_REGRESSION REMOVED_IMPORTED_KEY_CONTINUATION PASS")?;
    emit("S16_REGRESSION REFUSED_ASSOCIATION_CONTINUATION START")?;
    let mut refused = f.fresh("refused-association-next", 1, 4)?;
    enroll(&f, &mut refused, 2, 1)?;
    let bad = intake(
        &f,
        &mut refused,
        "package-1-1-swapped-slot",
        "",
        b"owned-invalid-association",
    )?;
    let good = intake(
        &f,
        &mut refused,
        "package-1-1",
        "package-1-1-reference",
        b"valid-after-invalid",
    )?;
    refused
        .wallet
        .pndr_reconcile(&mut refused.view, &f.worker, &f.genesis.crypto())
        .map_err(|_| "REFUSED_ASSOCIATION_RECONCILIATION")?;
    need(
        refused
            .wallet
            .store
            .pndr_delivery_state(bad)
            .map_err(|_| "DELIVERY_STATE")?
            .disposition
            == ImportDisposition::Refused
            && refused
                .wallet
                .store
                .pndr_delivery_state(good)
                .map_err(|_| "DELIVERY_STATE")?
                .disposition
                == ImportDisposition::Imported
            && note_count(&mut refused)? == 1
            && eligible(&mut refused, change_nf),
        "REFUSED_ASSOCIATION_CONTINUES_NEXT_NOTE",
    )?;
    emit("S16_REGRESSION REFUSED_ASSOCIATION_CONTINUATION PASS")?;
    Ok(())
}
#[test]
#[ignore = "requires fresh owner-private S16 fixture and pinned workers"]
fn pndr_s16_review_regressions() {
    std::panic::set_hook(Box::new(|_| eprintln!("S16_NATIVE_TEST FAIL PANIC")));
    if let Err(class) = review_regressions() {
        eprintln!("S16_NATIVE_TEST FAIL {class}");
        panic!("S16_NATIVE_TEST_FAILED");
    }
}

#[test]
#[ignore = "requires fresh owner-private S16 fixture and pinned workers"]
fn pndr_s16_remaining_controls() {
    std::panic::set_hook(Box::new(|_| eprintln!("S16_NATIVE_TEST FAIL PANIC")));
    let run = || -> Check {
        let f = Fixture::load_named("remaining-controls")?;
        let mut primary = f.fresh("eligible-receiver", 1, 4)?;
        enroll(&f, &mut primary, 2, 1)?;
        imported(&f, &mut primary, "package-1-1", "package-1-1-reference")?;
        let nf = f.expected_nf(1, 1, 1)?;
        need(
            eligible(&mut primary, nf),
            "REMAINING_CONTROLS_POSITIVE_IMPORT",
        )?;
        remaining_cases(&f, &mut primary, nf)
    };
    if let Err(class) = run() {
        eprintln!("S16_NATIVE_TEST FAIL {class}");
        panic!("S16_NATIVE_TEST_FAILED");
    }
}
