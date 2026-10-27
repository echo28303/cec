//! Isolated credential/storage component; no wallet proof, validator or funds.
use super::*;
use std::os::unix::fs::DirBuilderExt;

#[test]
fn preupload_control_visibility_keeps_same_cipher_or_identity_on_strict_path() {
    // Receipt signatures and bytes are verified by StartupSenderInventory;
    // this exercises the selector after that boundary, with public DATA only.
    let expected = a::Association {
        object: [1; 32],
        length: 128,
        digest: [2; 32],
        grant: [3; 32],
        generation: 1,
        request: [1; 32],
    };
    assert!(preupload_control_visible(&expected, &expected));
    let absent = a::Association {
        object: [4; 32],
        length: 64,
        digest: [5; 32],
        grant: [6; 32],
        generation: 2,
        request: [7; 32],
    };
    assert!(!preupload_control_visible(&expected, &absent));
    // The same ciphertext under another object and either retained identity
    // with changed bytes must not look like a never-materialized control.
    for field in 0..3 {
        let mut observed = absent.clone();
        match field {
            0 => observed.digest = expected.digest,
            1 => observed.object = expected.object,
            _ => observed.request = expected.request,
        }
        assert!(preupload_control_visible(&expected, &observed));
    }
}

#[test]
fn discovery_v3_uses_selected_capacity_and_u16_history_count() -> Result<()> {
    let capacity = w::Capacity::S28LocalV1;
    let maximum = capacity.max_transactions();
    assert!(maximum > usize::from(u8::MAX));
    for count in [1, 65, 256, maximum] {
        assert!(discovery_controls_allowed(capacity, count));
        let raw = discovery_response_prefix(capacity, b"signed-current", count)?;
        let mut reader = l::Cursor::new(&raw);
        reader.tag(b"PNDRS19RD\x03")?;
        assert_eq!(reader.array::<32>()?, capacity.identity());
        assert_eq!(reader.blob(64)?, b"signed-current");
        assert_eq!(usize::from(u16::from_be_bytes(reader.array()?)), count);
        reader.end()?;
    }
    for count in [0, maximum + 1, usize::from(u16::MAX) + 1] {
        assert!(!discovery_controls_allowed(capacity, count));
        assert!(discovery_response_prefix(capacity, b"signed-current", count).is_err());
    }
    for capacity in [w::Capacity::Legacy, w::Capacity::S18LabV1] {
        assert!(discovery_controls_allowed(capacity, 64));
        assert!(!discovery_controls_allowed(capacity, 65));
        let raw = discovery_response_prefix(capacity, b"signed-current", 1)?;
        let mut reader = l::Cursor::new(&raw);
        reader.tag(b"PNDRS19RD\x01")?;
        assert_eq!(reader.blob(64)?, b"signed-current");
        assert_eq!(reader.byte()?, 1);
        reader.end()?;
    }
    Ok(())
}

#[test]
#[ignore = "explicit fresh S19 private component directory required"]
fn original_kit_keeps_recovery_scopes_and_excludes_writer() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("CEC_PNDR_S19_PRIVATE_DIR").ok_or(Error::Invalid)?);
    l::need(l::is_s19_path(&parent))?;
    pndr_mailbox::private_root(&parent)?;
    let root = parent.join(format!("kit-{}", hex_id(&l::random()?)));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| Error::StorageUnavailable)?;
    let frozen = root.join("original-mode-control");
    l::write(&frozen, b"S19_ORIGINAL_MODE_COMPONENT")?;
    for mode in [0o400, 0o600] {
        std::fs::set_permissions(&frozen, std::fs::Permissions::from_mode(mode))
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(original_kit(&frozen)?.as_slice() == b"S19_ORIGINAL_MODE_COMPONENT")?;
    }
    std::fs::set_permissions(&frozen, std::fs::Permissions::from_mode(0o644))
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(matches!(original_kit(&frozen), Err(Error::Invalid)))?;
    std::fs::set_permissions(&frozen, std::fs::Permissions::from_mode(0o400))
        .map_err(|_| Error::StorageUnavailable)?;
    let linked = root.join("original-symlink-control");
    std::os::unix::fs::symlink(&frozen, &linked).map_err(|_| Error::StorageUnavailable)?;
    l::need(matches!(original_kit(&linked), Err(Error::Denied)))?;
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    let network = l::random()?;
    let session = l::random()?;
    let a = l::provision_s18_capacity_domain(
        &root.join("a"),
        network,
        session,
        &clock,
        &l::random()?,
        false,
        w::Capacity::S18LabV1,
    )?;
    let b = l::provision_s18_capacity_domain(
        &root.join("b"),
        network,
        session,
        &clock,
        &l::random()?,
        false,
        w::Capacity::S18LabV1,
    )?;
    let mut original = [7; 160];
    original[..32].copy_from_slice(&network);
    let metrics = Metrics::default();
    let pair = pair(original, &a, &b, &metrics);
    for (domain, service) in [service(a), service(b)].iter().enumerate() {
        let mut raw = zeroize::Zeroizing::new(Vec::new());
        save_sender(&mut raw, service)?;
        let writer = service.writer.as_ref().ok_or(Error::Invalid)?.bytes();
        l::need(!raw.windows(writer.len()).any(|window| window == writer))?;
        let mut cursor = l::Cursor::new(&raw);
        let recovered = load_sender(&mut cursor, &pair, domain, &metrics)?;
        cursor.end()?;
        l::need(
            recovered.writer.is_none()
                && recovered.read.bytes() == service.read.bytes()
                && recovered.recovery.bytes() == service.recovery.bytes()
                && recovered.puts.len() == service.puts.len()
                && recovered.funded.len() == service.funded.len(),
        )?;
        for (a, b) in recovered.puts.iter().zip(&service.puts) {
            l::need(a.bytes() == b.bytes())?;
        }
        for (a, b) in recovered.funded.iter().zip(&service.funded) {
            l::need(a.bytes() == b.bytes())?;
        }
        // A valid READ signature is deliberately not RECOVERY authority.
        let offset = 4
            + service.endpoint.as_os_str().len()
            + 7 * 32
            + 16
            + c::CAP_LEN11
            + p::CAP_LEN
            + 444
            + j::CAP_LEN12;
        l::need(raw[offset..offset + j::CAP_LEN12] == *service.recovery.bytes())?;
        let mut wrong = zeroize::Zeroizing::new(raw.to_vec());
        wrong[offset..offset + j::CAP_LEN12].copy_from_slice(service.read.bytes());
        l::need(matches!(
            load_sender(&mut l::Cursor::new(&wrong), &pair, domain, &metrics),
            Err(Error::Invalid)
        ))?;
        wrong[offset + j::CAP_LEN12 - 1] ^= 1;
        l::need(matches!(
            load_sender(&mut l::Cursor::new(&wrong), &pair, domain, &metrics),
            Err(Error::Denied)
        ))?;
        l::need(matches!(
            load_sender(
                &mut l::Cursor::new(&raw[..raw.len() - 1]),
                &pair,
                domain,
                &metrics
            ),
            Err(Error::Invalid)
        ))?;
    }
    Ok(())
}

#[test]
#[ignore = "explicit fresh S19 private component directory required"]
fn same_root_reopen_retains_missing_authenticated_original_context_without_replacement()
-> Result<()> {
    let parent = PathBuf::from(std::env::var_os("CEC_PNDR_S19_PRIVATE_DIR").ok_or(Error::Invalid)?);
    l::need(l::is_s19_path(&parent))?;
    pndr_mailbox::private_root(&parent)?;
    let root = parent.join(format!("context-{}", &hex_id(&l::random()?)[..8]));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| Error::StorageUnavailable)?;
    let path = root.join("original");
    let expected = [17; 160]; // Disposable public context DATA only.
    l::need(!path.try_exists().map_err(|_| Error::StorageUnavailable)?)?;
    retain_original_context(&path, &expected)?;
    l::need(l::read(&path, 160)?.as_slice() == expected)?;
    retain_original_context(&path, &expected)?;
    l::need(retain_original_context(&path, &[29; 160]).is_err())?;
    l::need(l::read(&path, 160)?.as_slice() == expected)?;
    let linked = root.join("linked-original");
    std::os::unix::fs::symlink(&path, &linked).map_err(|_| Error::StorageUnavailable)?;
    l::need(retain_original_context(&linked, &expected).is_err())?;
    l::need(l::read(&path, 160)?.as_slice() == expected)?;
    Ok(())
}
