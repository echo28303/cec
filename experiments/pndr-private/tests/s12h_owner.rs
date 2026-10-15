//! Production X APIs and private process components only; no native financial
//! fixture, signed provider receipt, history token or joined gate is asserted.
use cec_crypto::{FullViewingKey, PaymentContext, SpendingKey, pndr_private::public::Policy};
use pndr_private::{self as x, authority_vault::*};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;
fn e() -> Enrollment {
    Enrollment {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
        vault: [5; 32],
    }
}
fn selection(generation: u64, required_delivery: [u64; 2]) -> Selection {
    Selection {
        generation,
        identity: [5; 32],
        private_head: [6; 32],
        public_head: [7; 32],
        writer_generation: 1,
        writer_session: [8; 32],
        required_delivery,
    }
}
fn native_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *seed).unwrap();
    seed
}
#[test]
fn original_native_zip32_seed_preserves_spending_and_viewing_keys() {
    let e = e();
    let b = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
    let seed = native_seed();
    let expected =
        SpendingKey::from_zip32_seed(seed.as_ref(), 1, 0u32.try_into().unwrap()).unwrap();
    let owner = Owner::enroll_original_native(
        e.clone(),
        selection(1, [1, 2]),
        &seed,
        [9; 96],
        b"component native key binding",
        &b.sealing_grant().unwrap(),
    )
    .unwrap();
    let recovered = recover(
        &b,
        &e,
        &owner.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        recovered
            .grant(Domain::Spending)
            .spending_material()
            .unwrap()
            .to_bytes(),
        expected.to_bytes()
    );
    assert_eq!(
        recovered
            .grant(Domain::Viewing)
            .viewing_material()
            .unwrap()
            .to_bytes(),
        FullViewingKey::from(&expected).to_bytes()
    );
}
fn original() -> (Enrollment, SoftwareBackend, Owner, RetainedDeliveryLineage) {
    let e = e();
    let b = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
    let owner = Owner::enroll_original_native(
        e.clone(),
        selection(1, [1, 2]),
        &native_seed(),
        [9; 96],
        b"component DATA only",
        &b.sealing_grant().unwrap(),
    )
    .unwrap();
    let line = RetainedDeliveryLineage::original(e.clone());
    (e, b, owner, line)
}
fn two_rotations() -> (Enrollment, SoftwareBackend, Owner, RetainedDeliveryLineage) {
    let (e, b, owner, mut line) = original();
    let owner = owner
        .next_snapshot(
            selection(2, [2, 3]),
            b"component generation2",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let owner = owner
        .next_snapshot(
            selection(3, [3, 4]),
            b"component generation3",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    (e, b, owner, line)
}

#[test]
fn checker_proves_original_and_exact_later_keys_without_generation() {
    let (e, b, original, mut line) = original();
    let first = original
        .next_snapshot(
            selection(2, [2, 3]),
            b"stage2",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let later = first
        .next_snapshot(
            selection(3, [3, 4]),
            b"stage3",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let open = |owner: &Owner| {
        recover(
            &b,
            &e,
            &owner.archive(&b.sealing_grant().unwrap()).unwrap(),
            None,
        )
        .unwrap()
    };
    let original = open(&original);
    let expected = open(&later);
    let actual = open(&later);
    let before = metrics();
    let checked = actual
        .check_original_and_exact_material(&original, &expected, &line, &line)
        .unwrap();
    let after = metrics();
    assert_eq!((checked.rotations, checked.generations), (2, 4));
    assert_eq!(
        (
            before.root_keygen,
            before.domain_keygen,
            before.native_keygen,
            before.delivery_keygen
        ),
        (
            after.root_keygen,
            after.domain_keygen,
            after.native_keygen,
            after.delivery_keygen
        )
    );
    assert_eq!(actual.request_live_spending(), Err(Error::Guarded));
}

#[test]
fn checker_refuses_substituted_original_and_different_later_state() {
    let (e, b, owner, mut line) = original();
    let original = recover(
        &b,
        &e,
        &owner.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    let substituted = Owner::enroll_original_native(
        e.clone(),
        selection(1, [1, 2]),
        &native_seed(),
        [9; 96],
        b"component DATA only",
        &b.sealing_grant().unwrap(),
    )
    .unwrap();
    let substituted = recover(
        &b,
        &e,
        &substituted.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    assert!(matches!(
        original.check_original_and_exact_material(&substituted, &original, &line, &line),
        Err(Error::Key)
    ));
    let later = owner
        .next_snapshot(
            selection(2, [1, 2]),
            b"different protected state",
            false,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let later = recover(
        &b,
        &e,
        &later.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    assert!(matches!(
        later.check_original_and_exact_material(&original, &original, &line, &line),
        Err(Error::Context)
    ));
}

#[test]
fn valid_oldest_record_omission_removes_key_one_and_refuses_semantic_completeness() {
    let (e, b, original, mut line) = original();
    let first_public = original.delivery_public(1).unwrap();
    let second_public = original.delivery_public(2).unwrap();
    let first = original
        .next_snapshot(
            selection(2, [2, 3]),
            b"stage2",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let owner = first
        .next_snapshot(
            selection(3, [3, 4]),
            b"stage3",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let recovered = recover(
        &b,
        &e,
        &owner.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    let complete = line.encode_owner_private().unwrap();
    let header = 9 + 160 + 1;
    let length_at = header + 77 + 32;
    let first_length =
        u32::from_be_bytes(complete[length_at..length_at + 4].try_into().unwrap()) as usize;
    let second_at = length_at + 4 + first_length;
    let mut missing = Zeroizing::new(complete[..header].to_vec());
    missing[header - 1] = 1;
    missing.extend_from_slice(&complete[second_at..]);
    let missing = RetainedDeliveryLineage::decode_owner_private(&missing, &e).unwrap();
    let challenge = x::seal(&first_public, &[0x51; x::PACKAGE_LEN], &context(&e, 1)).unwrap();
    assert_eq!(
        line.open_retained_delivery(1, &challenge)
            .unwrap()
            .as_slice(),
        &[0x51; x::PACKAGE_LEN]
    );
    assert!(matches!(
        missing.open_retained_delivery(1, &challenge),
        Err(Error::Completeness)
    ));
    let still_retained = x::seal(&second_public, &[0x52; x::PACKAGE_LEN], &context(&e, 2)).unwrap();
    assert_eq!(
        missing
            .open_retained_delivery(2, &still_retained)
            .unwrap()
            .as_slice(),
        &[0x52; x::PACKAGE_LEN]
    );
    assert!(matches!(
        recovered.verify_retained_delivery(&missing),
        Err(Error::Completeness)
    ));
    assert_eq!(
        recovered
            .verify_retained_delivery(&line)
            .unwrap()
            .generations,
        4
    );
    assert_eq!(
        line.encode_owner_private().unwrap().as_slice(),
        complete.as_slice()
    );
}
fn context(e: &Enrollment, g: u64) -> x::Context {
    x::Context::new(
        &Policy {
            context: PaymentContext {
                network_id: e.network,
                config_hash: e.config,
                profile_id: e.profile,
                fee: 0,
            },
            genesis: e.genesis,
        },
        x::Purpose::Note,
        1,
        g,
    )
    .unwrap()
}

#[test]
fn successor_actual_owner_allows_same_and_complete_superset_without_generation() {
    let (e, b, original, mut line) = original();
    let current = recover(
        &b,
        &e,
        &original.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    let original_line = RetainedDeliveryLineage::original(e.clone());
    let first = original
        .next_snapshot(
            selection(2, [2, 3]),
            b"stage2",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let later = first
        .next_snapshot(
            selection(3, [3, 4]),
            b"stage3",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let candidate = recover(
        &b,
        &e,
        &later.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    let before = metrics();
    let same = current
        .check_successor_material(&current, &original_line, &original_line)
        .unwrap();
    assert_eq!(
        (same.current_generations, same.candidate_generations),
        (2, 2)
    );
    let next = current
        .check_successor_material(&candidate, &original_line, &line)
        .unwrap();
    assert_eq!(
        (next.current_generations, next.candidate_generations),
        (2, 4)
    );
    assert!(matches!(
        candidate.check_successor_material(&current, &line, &original_line),
        Err(Error::Rollback)
    ));
    let after = metrics();
    assert_eq!(
        (
            before.root_keygen,
            before.domain_keygen,
            before.native_keygen,
            before.delivery_keygen
        ),
        (
            after.root_keygen,
            after.domain_keygen,
            after.native_keygen,
            after.delivery_keygen
        )
    );
    assert_eq!(candidate.request_live_spending(), Err(Error::Guarded));
}

#[test]
fn successor_actual_owner_refuses_missing_retained_key_with_fixed_positive() {
    let (e, b, later, line) = two_rotations();
    let current = recover(
        &b,
        &e,
        &later.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    let complete = line.encode_owner_private().unwrap();
    let header = 9 + 160 + 1;
    let length_at = header + 77 + 32;
    let length =
        u32::from_be_bytes(complete[length_at..length_at + 4].try_into().unwrap()) as usize;
    let mut missing = Zeroizing::new(complete[..header].to_vec());
    missing[header - 1] = 1;
    missing.extend_from_slice(&complete[length_at + 4 + length..]);
    let missing = RetainedDeliveryLineage::decode_owner_private(&missing, &e).unwrap();
    assert!(matches!(
        current.check_successor_material(&current, &line, &missing),
        Err(Error::Completeness)
    ));
    assert_eq!(
        current
            .check_successor_material(&current, &line, &line)
            .unwrap()
            .candidate_generations,
        4
    );
    assert_eq!(
        line.encode_owner_private().unwrap().as_slice(),
        complete.as_slice()
    );
}

#[test]
fn successor_actual_owner_refuses_changed_native_or_delivery_keys_with_fixed_positive() {
    let e = e();
    let b = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
    let seed = native_seed();
    let make = |seed: &[u8; 32]| {
        Owner::enroll_original_native(
            e.clone(),
            selection(1, [1, 2]),
            seed,
            [9; 96],
            b"actual component owner",
            &b.sealing_grant().unwrap(),
        )
        .unwrap()
    };
    let open = |owner: &Owner| {
        recover(
            &b,
            &e,
            &owner.archive(&b.sealing_grant().unwrap()).unwrap(),
            None,
        )
        .unwrap()
    };
    let current = open(&make(&seed));
    let changed_native = open(&make(&native_seed()));
    let changed_delivery = open(&make(&seed));
    let line = RetainedDeliveryLineage::original(e);
    assert!(matches!(
        current.check_successor_material(&changed_native, &line, &line),
        Err(Error::Key)
    ));
    assert!(matches!(
        current.check_successor_material(&changed_delivery, &line, &line),
        Err(Error::Fork)
    ));
    assert_eq!(
        current
            .check_successor_material(&current, &line, &line)
            .unwrap()
            .candidate_generations,
        2
    );
}
fn private_root(supplied: Option<&std::ffi::OsStr>) -> PathBuf {
    const S13_W: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
    let root = supplied.map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S12h/attempt-01")
    });
    assert!(
        root.is_absolute()
            && (supplied.is_none() || (root.starts_with(S13_W) && root != Path::new(S13_W)))
            && root.as_os_str().as_encoded_bytes().first() == Some(&b'/')
            && root.as_os_str().as_encoded_bytes()[1..]
                .split(|byte| *byte == b'/')
                .all(|part| !part.is_empty()
                    && part != b"."
                    && part != b".."
                    && !part.contains(&0)),
        "OWNER_COMPONENT_PRIVATE_ROOT_PATH"
    );
    root
}
fn private_dir(stem: &str) -> PathBuf {
    let supplied = std::env::var_os("PNDR_S12H_PRIVATE_DIR");
    let root = private_root(supplied.as_deref());
    let metadata = fs::symlink_metadata(&root).expect("OWNER_COMPONENT_PRIVATE_ROOT_METADATA");
    assert!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o700,
        "OWNER_COMPONENT_PRIVATE_ROOT_OWNER_MODE"
    );
    for ancestor in root.ancestors() {
        assert!(
            !fs::symlink_metadata(ancestor)
                .expect("OWNER_COMPONENT_PRIVATE_ROOT_ANCESTOR")
                .file_type()
                .is_symlink(),
            "OWNER_COMPONENT_PRIVATE_ROOT_SYMLINK"
        );
    }
    let p = root.join(format!("{stem}-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&p)
        .expect("OWNER_COMPONENT_PRIVATE_DIRECTORY_CREATE");
    p
}
#[test]
fn private_root_override_is_explicit_and_legacy_default_is_preserved() {
    let legacy = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S12h/attempt-01";
    assert_eq!(private_root(None), PathBuf::from(legacy));
    let fresh =
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01/regression-owner";
    assert_eq!(
        private_root(Some(std::ffi::OsStr::new(fresh))),
        PathBuf::from(fresh)
    );
    for invalid in [
        "",
        "relative",
        "/",
        "/tmp/private",
        legacy,
        "/a/../b",
        "/a/./b",
        "/a//b",
        "/a/",
        "/a\0b",
    ] {
        assert!(
            std::panic::catch_unwind(|| private_root(Some(std::ffi::OsStr::new(invalid)))).is_err()
        );
    }
}
fn write(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}
fn path(out: &mut Vec<u8>, p: &Path) {
    blob(out, p.as_os_str().as_encoded_bytes());
}
#[test]
#[ignore = "explicit original-credential-fed owner process component; no services/native qualification"]
fn authentic_middle_fork_process_fixture() {
    use pndr_private::authority_vault::recovery_contents as c;
    use sha2::{Digest, Sha256};
    let dir = private_dir("owner-authentic-fork-component");
    let supplied = std::env::var_os("PNDR_W01_INPUT").expect("ORIGINAL_INPUT_REQUIRED");
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(supplied)
        .expect("ORIGINAL_INPUT_OPEN");
    let meta = input.metadata().unwrap();
    assert!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1
            && meta.len() <= 16384
    );
    let mut carrier = Zeroizing::new(Vec::new());
    Read::by_ref(&mut input)
        .take(16385)
        .read_to_end(&mut carrier)
        .unwrap();
    assert!((160..=16384).contains(&carrier.len()));
    let original = dir.join("original");
    write(&original, &carrier[..160]);
    let e = Enrollment {
        network: carrier[0..32].try_into().unwrap(),
        config: carrier[32..64].try_into().unwrap(),
        profile: carrier[64..96].try_into().unwrap(),
        genesis: carrier[96..128].try_into().unwrap(),
        vault: carrier[128..160].try_into().unwrap(),
    };
    let carried = dir.join("credential-carrier");
    write(&carried, &carrier);
    drop(carrier);
    let native = vec![0x5d; 20000];
    let mut descriptor = b"P4-JOINT-DATA-v1\0".to_vec();
    for field in [e.network, e.config, e.profile, e.genesis, e.vault] {
        descriptor.extend(field);
    }
    descriptor.extend(10u64.to_be_bytes());
    descriptor.extend(7u64.to_be_bytes());
    descriptor.extend([6; 32]);
    blob(&mut descriptor, b"COMPONENT_HEAD");
    blob(&mut descriptor, b"COMPONENT_IDENTITY");
    descriptor.extend([7; 64]);
    descriptor.extend(<[u8; 32]>::from(Sha256::digest(&native)));
    descriptor.extend(12u64.to_be_bytes());
    descriptor.extend((native.len() as u64).to_be_bytes());
    let descriptor_path = dir.join("descriptor");
    write(&descriptor_path, &descriptor);
    let archive = dir.join("archive");
    write(&archive, &native);
    let seed = dir.join("original-component-seed");
    write(&seed, native_seed().as_ref());
    let backend = dir.join("recovery-backend");
    let local = dir.join("local-backend");
    let kit = dir.join("kit");
    let initial = dir.join("initial-state");
    let invoke = |role: u8, fields: Vec<u8>, label: &str| {
        let mut plan = b"PNDRS12X\x01".to_vec();
        plan.push(role);
        path(&mut plan, &original);
        plan.extend(fields);
        let pp = dir.join(format!("{label}.plan"));
        write(&pp, &plan);
        let output = Command::new(env!("CARGO_BIN_EXE_s12h-owner"))
            .arg(pp)
            .output()
            .unwrap();
        assert!(output.stdout.len() <= 4096 && output.stderr.len() <= 4096);
        output
    };
    let fields = |paths: &[&Path]| {
        let mut b = Vec::new();
        for p in paths {
            path(&mut b, p);
        }
        b
    };
    assert!(
        invoke(
            1,
            fields(&[
                &carried,
                &seed,
                &descriptor_path,
                &backend,
                &local,
                &kit,
                &initial
            ]),
            "enroll"
        )
        .status
        .success()
    );
    let first = dir.join("first-A");
    let current = dir.join("current-A");
    for (prior, next, label) in [
        (&initial, &first, "rotate-A1"),
        (&first, &current, "rotate-A2"),
    ] {
        let mut raw = fields(&[&backend, &local, prior, &descriptor_path]);
        raw.push(1);
        path(&mut raw, next);
        assert!(invoke(2, raw, label).status.success());
    }
    let content = dir.join("content");
    fs::DirBuilder::new().mode(0o700).create(&content).unwrap();
    let draft = dir.join("draft");
    let coordinator = dir.join("coordinator");
    write(&coordinator, b"COMPONENT_COORDINATOR_ONLY");
    assert!(
        invoke(
            3,
            fields(&[
                &backend,
                &kit,
                &current,
                &descriptor_path,
                &archive,
                &coordinator,
                &content,
                &draft
            ]),
            "pack-A"
        )
        .status
        .success()
    );
    let recovery = SoftwareBackend::read_owner_private(&backend, &e, Route::Recovery).unwrap();
    let protected = c::ProtectedEnrollment::decode(&fs::read(&kit).unwrap()).unwrap();
    let original_kit = c::open_protected_enrollment(&recovery, &e, &protected).unwrap();
    let (_, grants) = original_kit.packed_service_scopes().unwrap();
    let mut association = b"PNDRS12Y\x01".to_vec();
    association.push(0);
    for ordinal in 0..23 {
        let ciphertext = fs::read(content.join(format!("content-{ordinal:02}"))).unwrap();
        for (provider, provider_grants) in grants.iter().enumerate() {
            association.extend([(provider * 32 + ordinal + 1) as u8; 32]);
            association.extend((ciphertext.len() as u32).to_be_bytes());
            association.extend(<[u8; 32]>::from(Sha256::digest(&ciphertext)));
            association
                .extend(provider_grants[c::packed_transport::grant_slot(0, ordinal).unwrap()]);
            association.extend(1u64.to_be_bytes());
            association.extend([ordinal as u8 + 1; 32]);
        }
    }
    let associations = dir.join("associations");
    write(&associations, &association);
    let positive = dir.join("positive-root");
    assert!(
        invoke(
            4,
            fields(&[&backend, &kit, &draft, &content, &associations, &positive]),
            "seal-positive"
        )
        .status
        .success()
    );
    let positive_bytes = fs::read(&positive).unwrap();
    let restore = |root: &Path, label: &str| {
        let archive = dir.join(format!("{label}-archive"));
        let descriptor = dir.join(format!("{label}-descriptor"));
        let owner = dir.join(format!("{label}-owner"));
        let mut raw = fields(&[&backend, &kit, root, &content, &associations]);
        raw.push(0);
        for p in [&archive, &descriptor, &owner] {
            path(&mut raw, p);
        }
        (invoke(5, raw, label), [archive, descriptor, owner])
    };
    let (before, before_paths) = restore(&positive, "positive-before");
    assert!(before.status.success());
    let measured_once = |output: &std::process::Output| {
        let text = std::str::from_utf8(&output.stdout).unwrap();
        for label in [
            "X_RESTORE_ROOT_KEYGEN",
            "X_RESTORE_DELIVERY_KEYGEN",
            "X_RESTORE_CONTACT_KEYGEN",
        ] {
            assert_eq!(
                text.lines()
                    .filter(|line| line.starts_with(&format!("{label}=")))
                    .count(),
                1
            );
            assert!(text.lines().any(|line| line == format!("{label}=0")));
        }
    };
    measured_once(&before);
    let fork = dir.join("fork-root");
    let produced = invoke(
        15,
        fields(&[
            &backend,
            &kit,
            &draft,
            &content,
            &associations,
            &local,
            &initial,
            &fork,
        ]),
        "sibling-fork",
    );
    assert!(produced.status.success());
    let output = std::str::from_utf8(&produced.stdout).unwrap();
    assert!(
        output
            .lines()
            .any(|l| l == "X_FORK_FIXTURE_PRODUCER_ROTATIONS=1")
    );
    assert!(
        output
            .lines()
            .any(|l| l == "X_FORK_FIXTURE_DOMAIN_REWRAPS=5")
    );
    assert!(
        output
            .lines()
            .any(|l| l == "X_FORK_FIXTURE_EXPECTED_SEMANTIC_REFUSAL_CLASS=5")
    );
    let (refused, absent) = restore(&fork, "fork-refused");
    assert_eq!(refused.status.code(), Some(10));
    assert_eq!(refused.stdout.as_slice(),
        b"X_RESTORE_ROOT_KEYGEN=0\nX_RESTORE_DELIVERY_KEYGEN=0\nX_RESTORE_CONTACT_KEYGEN=0\nX_OWNER_REFUSED_CLASS=5\n");
    measured_once(&refused);
    assert!(absent.iter().all(|p| !p.exists()));
    let missing = dir.join("missing-root");
    assert!(
        invoke(
            13,
            fields(&[&backend, &kit, &draft, &content, &associations, &missing]),
            "missing-retained"
        )
        .status
        .success()
    );
    let (missing_refused, missing_absent) = restore(&missing, "missing-refused");
    assert_eq!(missing_refused.status.code(), Some(10));
    assert_eq!(missing_refused.stdout.as_slice(),
        b"X_RESTORE_ROOT_KEYGEN=0\nX_RESTORE_DELIVERY_KEYGEN=0\nX_RESTORE_CONTACT_KEYGEN=0\nX_OWNER_REFUSED_CLASS=7\n");
    measured_once(&missing_refused);
    assert!(missing_absent.iter().all(|p| !p.exists()));
    assert!(fs::read(&positive).unwrap() == positive_bytes);
    let (after, after_paths) = restore(&positive, "positive-after");
    assert!(after.status.success());
    measured_once(&after);
    for (before, after) in before_paths.iter().zip(&after_paths) {
        assert!(fs::read(before).unwrap() == fs::read(after).unwrap());
    }
    println!("FORK_COMPONENT_PRODUCER_ROTATIONS=1");
    println!("FORK_COMPONENT_DOMAIN_REWRAPS=5");
    println!("FORK_COMPONENT_FRESH_X5_REFUSAL_CLASS=5");
    println!("FORK_COMPONENT_REFUSED_NATIVE_OUTPUTS=0");
    println!("FORK_COMPONENT_UNCHANGED_POSITIVE_PASSES=2");
    println!("FORK_COMPONENT_FAILED_RESTORE_METRIC_RECORDS=2");
    println!("FORK_COMPONENT_FAILED_RESTORE_KEYFACTORY_DELTAS=0");
    println!("FORK_COMPONENT_SYNTHETIC_ASSOCIATIONS=true");
}
#[test]
fn original_backend_persists_without_new_keys_and_refuses_wrong_scope() {
    let dir = private_dir("owner-backend-component");
    let b = SoftwareBackend::enroll(e(), Route::Recovery).unwrap();
    let p = dir.join("backend");
    b.write_owner_private_new(&p).unwrap();
    let before = metrics();
    let restored = SoftwareBackend::read_owner_private(&p, &e(), Route::Recovery).unwrap();
    let after = metrics();
    assert_eq!(before.root_keygen, after.root_keygen);
    let c = b
        .seal_owner_data(OwnerDataPurpose::Coordinator, 0, b"exact retained preimage")
        .unwrap();
    assert_eq!(
        restored
            .open_owner_data(OwnerDataPurpose::Coordinator, 0, &c)
            .unwrap()
            .as_slice(),
        b"exact retained preimage"
    );
    assert!(SoftwareBackend::read_owner_private(&p, &e(), Route::Local).is_err());
    let mut wrong = e();
    wrong.vault = [0; 32];
    assert!(SoftwareBackend::read_owner_private(&p, &wrong, Route::Recovery).is_err());
    let mut raw = Zeroizing::new(fs::read(&p).unwrap());
    raw.pop();
    let malformed = dir.join("truncated");
    write(&malformed, &raw);
    assert!(SoftwareBackend::read_owner_private(&malformed, &e(), Route::Recovery).is_err());
    assert!(b.write_owner_private_new(&p).is_err());
}
#[test]
fn two_actual_rotations_preserve_old_key_and_complete_current_archive() {
    let (e, b, owner, mut line) = original();
    let old_public = owner.delivery_public(1).unwrap();
    let frame = x::seal(&old_public, &[0x5c; 717], &context(&e, 1)).unwrap();
    let owner = owner
        .next_snapshot(
            selection(2, [2, 3]),
            b"component generation2",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let owner = owner
        .next_snapshot(
            selection(3, [3, 4]),
            b"component generation3",
            true,
            &mut line,
            &b.sealing_grant().unwrap(),
        )
        .unwrap();
    let archive = Archive::decode(
        &owner
            .archive(&b.sealing_grant().unwrap())
            .unwrap()
            .encode()
            .unwrap(),
    )
    .unwrap();
    let before = metrics();
    let recovered = recover(&b, &e, &archive, None).unwrap();
    let imported =
        RetainedDeliveryLineage::decode_owner_private(&line.encode_owner_private().unwrap(), &e)
            .unwrap();
    let inspection = recovered.verify_retained_delivery(&imported).unwrap();
    assert_eq!(inspection.rotations, 2);
    assert_eq!(inspection.generations, 4);
    assert_eq!((inspection.first, inspection.last), (1, 4));
    assert_eq!(
        imported
            .open_retained_delivery(1, &frame)
            .unwrap()
            .as_slice(),
        &[0x5c; 717]
    );
    assert!(
        recovered
            .grant(Domain::Delivery)
            .open_delivery(1, &frame)
            .is_err()
    );
    assert_eq!(metrics().delivery_keygen, before.delivery_keygen);
    assert_eq!(metrics().native_keygen, before.native_keygen);
    assert_eq!(metrics().root_keygen, before.root_keygen);
    assert!(recovered.request_live_spending().is_err());
}
#[test]
fn missing_forked_lineage_and_third_rotation_refuse() {
    let (e, b, owner, mut line) = two_rotations();
    let recovered = recover(
        &b,
        &e,
        &owner.archive(&b.sealing_grant().unwrap()).unwrap(),
        None,
    )
    .unwrap();
    assert!(
        recovered
            .verify_retained_delivery(&RetainedDeliveryLineage::original(e.clone()))
            .is_err()
    );
    let (_, _, _, other) = two_rotations();
    assert!(recovered.verify_retained_delivery(&other).is_err());
    assert!(
        owner
            .next_snapshot(
                selection(4, [4, 5]),
                b"component thirdrotation",
                true,
                &mut line,
                &b.sealing_grant().unwrap()
            )
            .is_err()
    );
    assert_eq!(
        recovered
            .verify_retained_delivery(&line)
            .unwrap()
            .generations,
        4
    );
    let encoded = line.encode_owner_private().unwrap();
    assert!(
        RetainedDeliveryLineage::decode_owner_private(&encoded[..encoded.len() - 1], &e).is_err()
    );
}
#[test]
fn bounded_large_coordinator_packet_preserves_all_32768_bytes() {
    let b = SoftwareBackend::enroll(e(), Route::Recovery).unwrap();
    let plain = vec![0x63; 32768];
    let cipher = b.seal_owner_coordinator_packet(5, &plain).unwrap();
    assert_eq!(cipher.len(), 38980);
    assert_eq!(
        b.open_owner_coordinator_packet(5, &cipher)
            .unwrap()
            .as_slice(),
        plain
    );
    assert!(b.seal_owner_coordinator_packet(5, &vec![0; 32769]).is_err());
    assert!(b.seal_owner_coordinator_packet(6, b"bounded").is_err());
    assert!(b.open_owner_coordinator_packet(4, &cipher).is_err());
    assert!(
        b.open_owner_coordinator_packet(5, &cipher[..cipher.len() - 1])
            .is_err()
    );
}
#[test]
fn coordinator_chunks_reorder_substitute_and_metadata_overflow_refuse() {
    let b = SoftwareBackend::enroll(e(), Route::Recovery).unwrap();
    let plain = vec![0x61; 17000];
    let cipher = b.seal_owner_coordinator_packet(0, &plain).unwrap();
    let n = u32::from_be_bytes(cipher[17..21].try_into().unwrap()) as usize + 36;
    let mut moved = cipher.clone();
    moved[17..17 + n].copy_from_slice(&cipher[17 + n..17 + 2 * n]);
    moved[17 + n..17 + 2 * n].copy_from_slice(&cipher[17..17 + n]);
    assert!(b.open_owner_coordinator_packet(0, &moved).is_err());
    let other = b
        .seal_owner_coordinator_packet(0, &vec![0x62; 17000])
        .unwrap();
    let mut substituted = cipher.clone();
    substituted[17 + n..17 + 2 * n].copy_from_slice(&other[17 + n..17 + 2 * n]);
    assert!(b.open_owner_coordinator_packet(0, &substituted).is_err());
    let mut overflowing = cipher.clone();
    overflowing[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(b.open_owner_coordinator_packet(0, &overflowing).is_err());
    assert_eq!(
        b.open_owner_coordinator_packet(0, &cipher)
            .unwrap()
            .as_slice(),
        plain
    );
}
#[test]
fn old_control_format_strictly_refuses_version2_and_oversize() {
    let b = SoftwareBackend::enroll(e(), Route::Recovery).unwrap();
    let old = b
        .seal_owner_data(OwnerDataPurpose::Coordinator, 0, b"same exact DATA")
        .unwrap();
    let new = b
        .seal_owner_coordinator_packet(0, b"same exact DATA")
        .unwrap();
    assert!(
        b.open_owner_data(OwnerDataPurpose::Coordinator, 0, &new)
            .is_err()
    );
    assert!(b.open_owner_coordinator_packet(0, &old).is_err());
    assert!(
        b.seal_owner_data(OwnerDataPurpose::Coordinator, 0, &vec![0; 2891])
            .is_err()
    );
    assert_eq!(
        b.open_owner_data(OwnerDataPurpose::Coordinator, 0, &old)
            .unwrap()
            .as_slice(),
        b"same exact DATA"
    );
}
#[test]
fn owner_data_purpose_route_enrollment_and_old_key_packet_bindings() {
    let b = SoftwareBackend::enroll(e(), Route::Recovery).unwrap();
    let raw = b
        .seal_owner_data(
            OwnerDataPurpose::DeliveryLineage,
            0,
            b"owner scope component",
        )
        .unwrap();
    assert!(
        b.open_owner_data(OwnerDataPurpose::Identity, 0, &raw)
            .is_err()
    );
    let local = SoftwareBackend::enroll(e(), Route::Local).unwrap();
    assert!(
        local
            .open_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &raw)
            .is_err()
    );
    let mut foreign = e();
    foreign.vault = [0; 32];
    let foreign = SoftwareBackend::enroll(foreign, Route::Recovery).unwrap();
    assert!(
        foreign
            .open_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &raw)
            .is_err()
    );
    assert_eq!(
        b.open_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &raw)
            .unwrap()
            .as_slice(),
        b"owner scope component"
    );
}
#[test]
fn private_process_control_retry_keeps_exact_ciphertext_and_preimage() {
    let dir = private_dir("owner-process-component");
    let enrollment = dir.join("original");
    let orig = e();
    write(
        &enrollment,
        &[
            orig.network,
            orig.config,
            orig.profile,
            orig.genesis,
            orig.vault,
        ]
        .concat(),
    );
    let bp = dir.join("backend");
    SoftwareBackend::enroll(orig, Route::Recovery)
        .unwrap()
        .write_owner_private_new(&bp)
        .unwrap();
    let preimage = dir.join("preimage");
    write(&preimage, &vec![0x71; 17000]);
    let make = |name: &str, old: Option<&Path>, cipher: &Path, log: &Path| {
        let mut p = b"PNDRS12X\x01".to_vec();
        p.push(9);
        path(&mut p, &enrollment);
        path(&mut p, &bp);
        p.push(0);
        path(&mut p, &preimage);
        if let Some(old) = old {
            path(&mut p, old);
        } else {
            blob(&mut p, &[]);
        }
        path(&mut p, log);
        path(&mut p, cipher);
        let pp = dir.join(name);
        write(&pp, &p);
        pp
    };
    let cipher = dir.join("cipher");
    let log = dir.join("log");
    let plan = make("first-plan", None, &cipher, &log);
    let invoke = |plan: &Path, name: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_s12h-owner"));
        command.arg(plan);
        if let Some(root) = std::env::var_os("PNDR_S12H_PRIVATE_DIR") {
            command.env("PNDR_S12H_PRIVATE_DIR", root);
        }
        let output = command.output().unwrap();
        write(&dir.join(format!("{name}-stdout")), &output.stdout);
        write(&dir.join(format!("{name}-stderr")), &output.stderr);
        assert!(output.status.success(), "OWNER_COMPONENT_PROCESS_REFUSED");
    };
    invoke(&plan, "first");
    let retry_cipher = dir.join("retry-cipher");
    let retry_log = dir.join("retry-log");
    let plan = make("retry-plan", Some(&log), &retry_cipher, &retry_log);
    invoke(&plan, "retry");
    assert_eq!(fs::read(&cipher).unwrap(), fs::read(&retry_cipher).unwrap());
    let restored = dir.join("restored-preimage");
    let mut p = b"PNDRS12X\x01".to_vec();
    p.push(10);
    path(&mut p, &enrollment);
    path(&mut p, &bp);
    p.push(0);
    path(&mut p, &cipher);
    path(&mut p, &restored);
    let plan = dir.join("open-plan");
    write(&plan, &p);
    invoke(&plan, "open");
    assert_eq!(fs::read(&restored).unwrap(), vec![0x71; 17000]);
}
