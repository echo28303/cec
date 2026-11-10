//! Read-only finite selected-profile predicate. The journal/admission checks
//! mirror the production S19 load_sender/load_recipient parsers using the same
//! signature primitives and wire fields. The runtime parsers also install state
//! and resolve paths; none of those effects are appropriate for an import.
use super::*;
use cec_core::pndr_publication::Pair;
use std::collections::BTreeSet;

fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn number(raw: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(
        raw.try_into().map_err(|_| WalletError::Artifact)?,
    ))
}
fn id(raw: &[u8]) -> Result<[u8; 32]> {
    raw.try_into().map_err(|_| WalletError::Artifact)
}

pub(super) fn check(
    checked: &Checked,
    trust: &KitTrust,
    expected: &ExpectedKitAccount,
) -> Result<()> {
    required(&checked.files)?;
    need(
        checked
            .files
            .iter()
            .map(|(r, _)| *r as u8)
            .eq([1, 2, 3, 4, 5, 6, 7, 9]),
    )?;
    let enrollment = file(checked, KitFileRole::Enrollment)?;
    let mut r = Reader {
        raw: enrollment,
        offset: 0,
    };
    need(r.take(10)? == b"PNDRS17EN\x01")?;
    let sender = Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)?;
    let recipient = Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)?;
    need(
        sender.original == trust.original
            && recipient.original == sender.original
            && sender.capacity == recipient.capacity,
    )?;
    check_outgoing_pair(&sender, &recipient)?;
    let mut contexts = Vec::new();
    for _ in 0..4 {
        contexts.push(catalog(&mut r)?);
    }
    need(r.offset == enrollment.len())?;

    // CurrentHistorySourceV2 dispatches through the actual original profile
    // decoder, verifies the exact permit/context/helper pins and rejects unknown
    // fields. We additionally attenuate its owner inventory to exactly one.
    let history_raw = file(checked, KitFileRole::HistoryTrust)?;
    let history =
        crate::pndr_owner_restore::CurrentHistorySourceV2::decode(history_raw, &trust.original)?;
    let authorization = history.authorization()?;
    let permit = cec_core::cj::parse(
        &authorization,
        crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
    )
    .map_err(|_| WalletError::Artifact)?;
    let carrier: serde_json::Value =
        serde_json::from_slice(history_raw).map_err(|_| WalletError::Artifact)?;
    let binding = carrier.get("binding").ok_or(WalletError::RecoveryGuarded)?;
    need(&permit["pndr_binding"] == binding)?;
    let owners = binding["owners"]
        .as_array()
        .ok_or(WalletError::RecoveryGuarded)?;
    need(
        owners.len() == 1
            && owners[0]["owner_key_hex"].as_str() == Some(hex::encode(expected.owner).as_str()),
    )?;
    // Parsing checks spelling and hashes; these strings never leave this
    // predicate as filesystem, executable or network inputs.
    let receive = original_catalog_records(file(checked, KitFileRole::ReceiveDiscovery)?)?;
    let change = original_catalog_records(file(checked, KitFileRole::ChangeDiscovery)?)?;
    let service = file(checked, KitFileRole::ServiceRecovery)?;
    let mut r = Reader {
        raw: service,
        offset: 0,
    };
    need(r.take(10)? == b"PNDRS19SK\x01")?;
    need(Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)? == sender)?;
    need(Pair::parse_any(r.blob(4096)?).map_err(|_| WalletError::Artifact)? == recipient)?;
    let change_limits = discovery_original(
        file(checked, KitFileRole::ChangeDiscovery)?,
        &sender,
        &contexts,
        1,
    )?;
    let receive_limits = discovery_original(
        file(checked, KitFileRole::ReceiveDiscovery)?,
        &recipient,
        &contexts,
        0,
    )?;
    for domain in 0..2 {
        let e = &contexts[domain * 2 + 1];
        need(r.array::<32>()? == e.failure_domain)?;
        need(r.blob(1000)? == change[domain].0 && r.take(709)? == change[domain].1)?;
        let generation = number(&change[domain].1[232..240])?;
        journal(r.take(444)?, r.take(370)?, r.take(370)?, &sender, domain, e)?;
        need(r.take(1)? == [3])?;
        let mut puts = Vec::new();
        let mut grants = BTreeSet::new();
        for _ in 0..3 {
            let put = r.take(226)?;
            need(
                catalog_capability(put, sender.capacity, e, generation, 1)?
                    .contained_by(change_limits[domain]),
            )?;
            need(grants.insert(id(&put[105..137])?))?;
            puts.push(put);
        }
        let count = r.take(1)?[0] as usize;
        need((3..=8).contains(&count))?;
        let mut permissions = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..count {
            let p = r.take(338)?;
            permission(p, e, generation)?;
            need(grants.contains(&id(&p[201..233])?) && seen.insert((p[273], id(&p[105..137])?)))?;
            permissions.push(p);
        }
        for put in &puts {
            for right in [1, 2] {
                need(
                    permissions
                        .iter()
                        .filter(|p| {
                            p[273] == right
                                && p[201..233] == put[105..137]
                                && (right != 1 || p[105..137] == put[105..137])
                        })
                        .count()
                        == 1,
                )?;
            }
        }
        let e = &contexts[domain * 2];
        // Outgoing recipient is THIS selected owner's receive authority, not an
        // arbitrary peer's material with merely matching public native context.
        need(r.blob(1000)? == receive[domain].0 && r.take(709)? == receive[domain].1)?;
        let generation = number(&receive[domain].1[232..240])?;
        let put = r.take(226)?;
        need(
            catalog_capability(put, sender.capacity, e, generation, 1)?
                .contained_by(receive_limits[domain]),
        )?;
        for right in [1, 2] {
            let p = r.take(338)?;
            permission(p, e, generation)?;
            need(
                p[273] == right
                    && p[201..233] == put[105..137]
                    && (right != 1 || p[105..137] == put[105..137]),
            )?;
        }
    }
    need(r.offset == service.len())
}

fn journal(
    enrollment: &[u8],
    read: &[u8],
    recovery: &[u8],
    pair: &Pair,
    domain: usize,
    e: &crate::pndr_send_protection::CatalogEnrollment,
) -> Result<()> {
    need(
        enrollment.len() == 444
            && enrollment.starts_with(b"PNDRJ12I\x01")
            && enrollment[9..41] == e.network
            && enrollment[41..73] == e.service
            && enrollment[73..105] == e.key
            && enrollment[105..137] == e.namespace
            && enrollment[137..169] == e.account
            && enrollment[169..201] == e.policy,
    )?;
    let lane = id(&enrollment[201..233])?;
    need(
        enrollment[233..265]
            == pair
                .capacity
                .config_binding(e.namespace, e.account, e.policy, lane)
            && enrollment[265..297] != [0; 32]
            && number(&enrollment[425..433])? > 0
            && enrollment[433..436] == [8, 8, 4]
            && number(&enrollment[436..444])? == 131072,
    )?;
    let grants = [
        &enrollment[297..329],
        &enrollment[329..361],
        &enrollment[361..393],
    ];
    need(grants[0] != grants[1] && grants[0] != grants[2] && grants[1] != grants[2])?;
    let mut identity = b"CEC-PNDR-S12E-HASH\x01".to_vec();
    identity.push(1);
    identity.extend((enrollment.len() as u32).to_be_bytes());
    identity.extend(enrollment);
    need(<[u8; 32]>::from(Sha256::digest(identity)) == pair.domains[domain].enrollment)?;
    for (raw, right, grant) in [(read, 1, grants[1]), (recovery, 3, grants[2])] {
        need(
            raw.len() == 370
                && raw.starts_with(b"PNDRJ12C\x01")
                && raw[9..41] == e.network
                && raw[41..73] == e.service
                && raw[73..105] == e.namespace
                && raw[105..137] == e.account
                && raw[137..169] == e.policy
                && raw[169..201] == lane
                && raw[201..233] == enrollment[233..265]
                && &raw[233..265] == grant
                && raw[265..297] == [0; 32]
                && number(&raw[297..305])? == 0
                && raw[305] == right,
        )?;
        cec_core::pndr_send_protection::verify_service_signature(
            e.key,
            b"CEC-PNDR-S12E-AUTH\x01",
            1,
            &raw[..306],
            &raw[306..],
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
    }
    Ok(())
}
fn permission(
    raw: &[u8],
    e: &crate::pndr_send_protection::CatalogEnrollment,
    generation: u64,
) -> Result<()> {
    need(
        raw.len() == 338
            && raw.starts_with(b"PNDRS10C\x01")
            && raw[9..41] == e.network
            && raw[41..73] == e.service
            && raw[73..105] == e.namespace
            && raw[137..169] == e.account
            && raw[169..201] == e.policy
            && (1..=3).contains(&raw[273])
            && generation > 0
            && number(&raw[265..273])? == generation
            && (raw[273] == 3 || raw[233..265] == [0; 32]),
    )?;
    cec_core::pndr_send_protection::verify_service_signature(
        e.key,
        b"CEC-PNDR-S10-AUTH\x01",
        1,
        &raw[..274],
        &raw[274..],
    )
    .map_err(|_| WalletError::RecoveryGuarded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn selected_service_permission_authenticates_and_refuses_scope_widening() {
        let signer = SigningKey::from_bytes(&[91; 32]);
        let e = crate::pndr_send_protection::CatalogEnrollment {
            network: [1; 32],
            service: [2; 32],
            key: signer.verifying_key().to_bytes(),
            failure_domain: [3; 32],
            namespace: [4; 32],
            account: [5; 32],
            policy: [6; 32],
            catalog: [7; 32],
            config: [8; 32],
            max_events: 8,
        };
        let mut body = b"PNDRS10C\x01".to_vec();
        for value in [
            e.network,
            e.service,
            e.namespace,
            [9; 32],
            e.account,
            e.policy,
            [9; 32],
            [0; 32],
        ] {
            body.extend(value);
        }
        body.extend(1u64.to_be_bytes());
        body.push(1);
        let sign = |body: &[u8]| {
            let mut msg = b"CEC-PNDR-S10-AUTH\x01".to_vec();
            msg.push(1);
            msg.extend((body.len() as u32).to_be_bytes());
            msg.extend(body);
            let mut raw = body.to_vec();
            raw.extend(signer.sign(&msg).to_bytes());
            raw
        };
        let valid = sign(&body);
        assert!(permission(&valid, &e, 1).is_ok());
        // Even correctly signed authority from the same service must remain in
        // the original selected namespace/account/policy and allowed rights.
        for position in [41, 73, 137, 169, 233, 273] {
            let mut changed = body.clone();
            changed[position] ^= 4;
            assert!(
                permission(&sign(&changed), &e, 1).is_err(),
                "field {position}"
            );
        }
        let mut corrupt = valid;
        corrupt[300] ^= 1;
        assert!(permission(&corrupt, &e, 1).is_err());
        assert!(permission(&sign(&body), &e, 2).is_err());
    }
}
