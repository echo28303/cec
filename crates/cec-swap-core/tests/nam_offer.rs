//! Offline synthetic contexts with independent real Ed25519 actors; no chain,
//! funds, authority or persistence is asserted by these cryptographic checks.
use cec_swap_core::{Error, nam_offer::*, nam_terms::*};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

const NOW: u64 = 1_700_000_000;
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn owner(n: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[0] = n;
    bytes
}
fn context() -> NativeContext {
    NativeContext {
        nam: NamContext {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        },
        network: [5; 32],
        configuration: [6; 32],
        suite: 1,
        profile: [7; 32],
        engine_genesis: [8; 32],
    }
}
fn terms(native: &SigningKey, external: &SigningKey) -> Terms {
    Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: context(),
        native_asset: [0; 32],
        native_atoms: 123_456,
        external: External::Bitcoin {
            genesis: [9; 32],
            script_template: [10; 32],
        },
        external_atoms: 100_000,
        external_minimum: 100_000,
        native_identity: native.verifying_key().to_bytes(),
        external_identity: external.verifying_key().to_bytes(),
        beneficiaries: Beneficiaries {
            native_claim: owner(11),
            native_refund: owner(12),
            external_claim: ExternalDestination::BitcoinScript(vec![0, 20, 13]),
            external_refund: ExternalDestination::BitcoinScript(vec![0, 20, 14]),
        },
        fees: Fees {
            native_funding: NativeFee {
                ceiling: 11,
                payer: Role::NativeContributor,
            },
            native_claim: NativeFee {
                ceiling: 12,
                payer: Role::ExternalContributor,
            },
            native_refund: NativeFee {
                ceiling: 13,
                payer: Role::NativeContributor,
            },
            external_funding: ExternalFee {
                ceiling: 101,
                payer: Role::ExternalContributor,
            },
            external_claim: ExternalFee {
                ceiling: 102,
                payer: Role::NativeContributor,
            },
            external_refund: ExternalFee {
                ceiling: 103,
                payer: Role::ExternalContributor,
            },
            external_withdrawal: ExternalFee {
                ceiling: 0,
                payer: Role::NativeContributor,
            },
        },
        timing: Timing {
            quote_expiry: NOW + 100,
            last_new_exposure: NOW + 200,
            native_refund: NOW + 2000,
            external_refund: NOW + 1000,
            native_clock_lag: 10,
            external_clock_lag: 10,
            clock_uncertainty: 2,
            max_observation_age: 20,
            external_resolution: 30,
            secret_observation: 40,
            native_claim: 50,
            native_recovery: 60,
            external_claim: 70,
            safety_margin: 80,
        },
        hashlock: [15; 32],
        nonce: [16; 32],
        execution_policy: [17; 32],
        finality_policy: [18; 32],
        asset_behavior_policy: [19; 32],
    }
}

fn advertisement(t: &Terms, role: Role, key: &SigningKey) -> SignedAdvertisement {
    SignedAdvertisement::create(
        Advertisement {
            format: AdvertisementFormat::V2,
            offer_id: [30; 32],
            issuer: key.verifying_key().to_bytes(),
            context: t.context.clone(),
            native_asset: t.native_asset,
            external: PublicExternal::Bitcoin {
                genesis: [9; 32],
                protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
            },
            issuer_role: role,
            native_atoms: t.native_atoms,
            external_atoms: t.external_atoms,
            expires_at: NOW + 150,
        },
        key,
        NOW,
    )
    .unwrap()
}
fn expected(t: &Terms, role: Role, key: &SigningKey) -> ExpectedTerms {
    ExpectedTerms::new(t, role, key.verifying_key().to_bytes()).unwrap()
}

#[test]
fn public_allowlist_real_signature_canonical_decimal_and_strict_limits() {
    let n = key(1);
    let e = key(2);
    let t = terms(&n, &e);
    let ad = advertisement(&t, Role::NativeContributor, &n);
    let bytes = ad.to_json().unwrap();
    let parsed = SignedAdvertisement::from_json(&bytes).unwrap();
    assert_eq!(parsed, ad);
    assert_eq!(parsed.verify_current(&t.context, NOW), ad.digest());
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let fields: Vec<_> = value["advertisement"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        vec![
            "context",
            "expires_at",
            "external",
            "external_atoms",
            "format",
            "issuer",
            "issuer_role",
            "native_asset",
            "native_atoms",
            "offer_id"
        ]
    );
    assert_eq!(value["advertisement"]["native_atoms"], "123456");
    assert_eq!(value["advertisement"]["external_atoms"], "100000");
    // Never build public output by redacting private terms.
    for private in [
        "beneficiaries",
        "fees",
        "hashlock",
        "nonce",
        "native_identity",
        "external_identity",
        "execution_policy",
        "terms",
        "peer",
        "request_id",
    ] {
        assert!(value["advertisement"].get(private).is_none());
    }
    for amount in [
        json!(1),
        json!("01"),
        json!("+1"),
        json!("1.0"),
        json!("1e2"),
        json!("18446744073709551616"),
        json!("-1"),
    ] {
        let mut bad = value.clone();
        bad["advertisement"]["native_atoms"] = amount;
        assert!(SignedAdvertisement::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for field in ["partial_fill", "hashlock", "beneficiaries"] {
        let mut bad = value.clone();
        bad["advertisement"][field] = json!(true);
        assert!(SignedAdvertisement::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut bad = value.clone();
    bad["advertisement"]["format"] = json!("CEC-NAM-SWAP-OFFER-v1");
    assert!(SignedAdvertisement::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    let duplicate = String::from_utf8(bytes.clone()).unwrap().replacen(
        "\"expires_at\":",
        "\"expires_at\":1700000150,\"expires_at\":",
        1,
    );
    assert!(SignedAdvertisement::from_json(duplicate.as_bytes()).is_err());
    assert_eq!(
        SignedAdvertisement::from_json(&vec![b' '; MAX_PUBLIC_ENVELOPE + 1]),
        Err(Error::Limit)
    );
    let mut wrong_context = t.context.clone();
    wrong_context.profile[0] ^= 1;
    assert_eq!(ad.verify_current(&wrong_context, NOW), Err(Error::Network));
    assert_eq!(
        ad.verify_current(&t.context, NOW + 150),
        Err(Error::Deadline)
    );
    let mut tampered = ad.clone();
    tampered.advertisement.native_atoms += 1;
    assert_eq!(tampered.verify(), Err(Error::Signature));
    let mut tampered = ad.clone();
    tampered.signature = vec![0; 64];
    assert!(tampered.verify().is_err());
    assert!(SignedAdvertisement::create(ad.advertisement.clone(), &e, NOW).is_err());
}

#[test]
fn independent_actors_sign_whole_private_linkage_in_both_directions() {
    let n = key(1);
    let e = key(2);
    let t = terms(&n, &e);
    for (issuer_role, issuer, peer_role, peer) in [
        (Role::NativeContributor, &n, Role::ExternalContributor, &e),
        (Role::ExternalContributor, &e, Role::NativeContributor, &n),
    ] {
        let ie = expected(&t, issuer_role, issuer);
        let pe = expected(&t, peer_role, peer);
        let ad = advertisement(&t, issuer_role, issuer);
        let proposal = Proposal::create(ad.clone(), [31; 32], t.clone(), issuer, &ie, NOW).unwrap();
        assert_eq!(proposal.verify_expected(&pe, NOW), t.digest());
        assert_eq!(
            Proposal::from_json(&proposal.to_json().unwrap()).unwrap(),
            proposal
        );
        let acceptance = proposal.accept(peer, &pe, NOW).unwrap();
        assert_eq!(acceptance.verify_expected(&ie, NOW), t.digest());
        assert_eq!(acceptance.verify_expected(&pe, NOW), t.digest());
        assert_eq!(
            Acceptance::from_json(&acceptance.to_json().unwrap()).unwrap(),
            acceptance
        );
        // Historical reading survives expiry; new negotiation does not.
        assert_eq!(acceptance.verify_retained(&ie), t.digest());
        assert_eq!(
            acceptance.verify_expected(&ie, NOW + 150),
            Err(Error::Deadline)
        );
        assert_eq!(acceptance.agreement.offer.terms.digest(), t.digest());
    }
}

#[test]
fn wrong_terms_nonwhole_peer_and_crossed_linkage_refuse() {
    let n = key(1);
    let e = key(2);
    let t = terms(&n, &e);
    let ne = expected(&t, Role::NativeContributor, &n);
    let ee = expected(&t, Role::ExternalContributor, &e);
    let ad = advertisement(&t, Role::NativeContributor, &n);
    for changed in 0..4 {
        let mut other = t.clone();
        match changed {
            0 => other.native_atoms -= 1,
            1 => {
                other.external_atoms -= 1;
                other.external_minimum = other.external_atoms;
            }
            2 => other.native_asset[31] ^= 1,
            _ => other.context.profile[0] ^= 1,
        }
        assert_eq!(other.validate(), Ok(()));
        let local = expected(&other, Role::NativeContributor, &n);
        assert!(Proposal::create(ad.clone(), [31; 32], other, &n, &local, NOW).is_err());
    }
    let mut nonwhole = t.clone();
    nonwhole.external_minimum -= 1;
    assert!(Proposal::create(ad.clone(), [31; 32], nonwhole, &n, &ne, NOW).is_err());
    let proposal = Proposal::create(ad.clone(), [31; 32], t.clone(), &n, &ne, NOW).unwrap();
    assert!(proposal.clone().accept(&n, &ne, NOW).is_err());
    let mut differently_approved = t.clone();
    differently_approved.beneficiaries.native_claim = owner(21);
    let wrong = expected(&differently_approved, Role::ExternalContributor, &e);
    assert!(proposal.clone().accept(&e, &wrong, NOW).is_err());
    let accepted = proposal.clone().accept(&e, &ee, NOW).unwrap();
    for changed in 0..8 {
        let mut bad = accepted.clone();
        match changed {
            0 => bad.proposal.binding.ad_digest[0] ^= 1,
            1 => bad.proposal.binding.request_id[0] ^= 1,
            2 => bad.proposal.binding.terms_digest[0] ^= 1,
            3 => bad.proposal.binding.peer = key(3).verifying_key().to_bytes(),
            4 => bad.proposal.binding.issuer_role = Role::ExternalContributor,
            5 => bad.proposal.signature[0] ^= 1,
            6 => bad.signature[0] ^= 1,
            _ => bad.agreement.offer.terms.native_atoms += 1,
        }
        assert!(bad.verify().is_err());
    }
    let other_request = Proposal::create(ad, [32; 32], t, &n, &ne, NOW).unwrap();
    let mut crossed = accepted;
    crossed.proposal = other_request;
    assert!(crossed.verify().is_err());
    assert_eq!(
        Acceptance::from_json(&vec![b' '; MAX_PRIVATE_ENVELOPE + 1]),
        Err(Error::Limit)
    );
}

#[test]
fn authenticated_cancellation_is_exact_historical_discovery_data() {
    let n = key(1);
    let e = key(2);
    let t = terms(&n, &e);
    let ad = advertisement(&t, Role::NativeContributor, &n);
    let cancellation = SignedCancellation::create(&ad, &n).unwrap();
    assert_eq!(cancellation.verify(&ad), Ok(()));
    assert_eq!(
        SignedCancellation::from_json(&cancellation.to_json().unwrap()).unwrap(),
        cancellation
    );
    assert!(SignedCancellation::create(&ad, &e).is_err());
    let mut other = ad.advertisement.clone();
    other.offer_id[0] ^= 1;
    let other = SignedAdvertisement::create(other, &n, NOW).unwrap();
    assert!(cancellation.verify(&other).is_err());
    let mut bad = cancellation;
    bad.ad_digest = other.digest().unwrap();
    assert!(bad.verify(&other).is_err());
}

#[test]
fn bitcoin_ad_precedes_peer_selection_and_private_script_remains_exact() {
    let issuer = key(1);
    // No peer identity, private script, refund deadline or hashlock is needed.
    let ad = SignedAdvertisement::create(
        Advertisement {
            format: AdvertisementFormat::V2,
            offer_id: [30; 32],
            issuer: issuer.verifying_key().to_bytes(),
            context: context(),
            native_asset: [0; 32],
            external: PublicExternal::Bitcoin {
                genesis: [9; 32],
                protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
            },
            issuer_role: Role::NativeContributor,
            native_atoms: 123_456,
            external_atoms: 100_000,
            expires_at: NOW + 150,
        },
        &issuer,
        NOW,
    )
    .unwrap();
    let published = ad.to_json().unwrap();
    let value: Value = serde_json::from_slice(&published).unwrap();
    assert_eq!(
        value["advertisement"]["format"],
        "CEC-NAM-SWAP-ADVERTISEMENT-v2"
    );
    let external = value["advertisement"]["external"].as_object().unwrap();
    assert_eq!(
        external.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["family", "genesis", "protocol"]
    );
    assert_eq!(external["protocol"], "p2wsh-sha256-timestamp-cltv-v1");

    let first_peer = key(2);
    let other_peer = key(3);
    let first = terms(&issuer, &first_peer);
    let mut other = terms(&issuer, &other_peer);
    other.external = External::Bitcoin {
        genesis: [9; 32],
        script_template: [111; 32],
    };
    other.hashlock = [112; 32];
    other.nonce = [113; 32];
    other.beneficiaries.native_claim = owner(22);
    other.beneficiaries.external_refund = ExternalDestination::BitcoinScript(vec![0, 20, 23]);
    other.timing.external_refund += 1;
    for (request, private, peer) in [
        ([31; 32], &first, &first_peer),
        ([32; 32], &other, &other_peer),
    ] {
        let local = expected(private, Role::NativeContributor, &issuer);
        let proposal =
            Proposal::create(ad.clone(), request, private.clone(), &issuer, &local, NOW).unwrap();
        let peer_local = expected(private, Role::ExternalContributor, peer);
        assert_eq!(
            proposal
                .clone()
                .accept(peer, &peer_local, NOW)
                .unwrap()
                .verify(),
            private.digest()
        );
        assert_eq!(ad.to_json().unwrap(), published);
    }
    assert_ne!(first.digest().unwrap(), other.digest().unwrap());
    let first_expected = expected(&first, Role::NativeContributor, &issuer);
    assert!(
        Proposal::create(
            ad.clone(),
            [32; 32],
            other.clone(),
            &issuer,
            &first_expected,
            NOW
        )
        .is_err()
    );

    // Family compatibility cannot weaken the independent peer's private terms.
    let proposal = Proposal::create(
        ad.clone(),
        [31; 32],
        first.clone(),
        &issuer,
        &first_expected,
        NOW,
    )
    .unwrap();
    let mut script_changed = first.clone();
    if let External::Bitcoin {
        script_template, ..
    } = &mut script_changed.external
    {
        script_template[0] ^= 1;
    }
    assert!(
        proposal
            .accept(
                &first_peer,
                &expected(&script_changed, Role::ExternalContributor, &first_peer),
                NOW
            )
            .is_err()
    );
    let mut wrong_genesis = first;
    if let External::Bitcoin { genesis, .. } = &mut wrong_genesis.external {
        genesis[0] ^= 1;
    }
    assert_eq!(
        ad.advertisement
            .check_terms(&wrong_genesis, first_peer.verifying_key().to_bytes()),
        Err(Error::Terms)
    );
}

#[test]
fn public_v1_unknown_bitcoin_family_and_private_fields_refuse() {
    let issuer = key(1);
    let ad = advertisement(&terms(&issuer, &key(2)), Role::NativeContributor, &issuer);
    let value: Value = serde_json::from_slice(&ad.to_json().unwrap()).unwrap();
    let mut legacy = value.clone();
    legacy["advertisement"]["format"] = json!("CEC-NAM-SWAP-ADVERTISEMENT-v1");
    legacy["advertisement"]["external"]
        .as_object_mut()
        .unwrap()
        .remove("protocol");
    legacy["advertisement"]["external"]["script_template"] = json!(vec![10u8; 32]);
    assert!(SignedAdvertisement::from_json(&serde_json::to_vec(&legacy).unwrap()).is_err());
    assert!(serde_json::from_value::<Advertisement>(legacy["advertisement"].clone()).is_err());
    for protocol in [
        "p2wsh-sha256-timestamp-cltv-v2",
        "p2wsh-sha256-height-cltv-v1",
        "p2tr-sha256-timestamp-cltv-v1",
    ] {
        let mut bad = value.clone();
        bad["advertisement"]["external"]["protocol"] = json!(protocol);
        assert!(SignedAdvertisement::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for private in [
        "script_template",
        "peer",
        "hashlock",
        "refund_key",
        "refund_deadline",
        "fees",
        "path",
    ] {
        let mut bad = value.clone();
        bad["advertisement"]["external"][private] = json!(vec![10u8; 32]);
        assert!(SignedAdvertisement::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let payload = serde_json::to_vec(&ad.advertisement).unwrap();
    let mut wrong_domain = b"CEC-NAM-SWAP-ADVERTISEMENT-v1\0".to_vec();
    wrong_domain.extend((payload.len() as u32).to_be_bytes());
    wrong_domain.extend(payload);
    let mut cross_version = ad;
    cross_version.signature = issuer.sign(&wrong_domain).to_bytes().to_vec();
    assert_eq!(cross_version.verify(), Err(Error::Signature));
}

#[test]
fn evm_public_discovery_retains_exact_contract_and_asset_binding() {
    let issuer = key(1);
    let peer = key(2);
    for asset in [
        EvmAsset::NativeCoin {},
        EvmAsset::Erc20 {
            token: [20; 20],
            code_hash: [21; 32],
            implementation: TokenImplementation::Direct {},
        },
        EvmAsset::Erc20 {
            token: [20; 20],
            code_hash: [21; 32],
            implementation: TokenImplementation::Proxy {
                address: [22; 20],
                code_hash: [23; 32],
            },
        },
    ] {
        let mut private = terms(&issuer, &peer);
        private.external = External::Evm {
            chain_id: 31337,
            genesis: [9; 32],
            asset: asset.clone(),
            escrow: [24; 20],
            escrow_code_hash: [25; 32],
            template: [26; 32],
        };
        private.beneficiaries.external_claim = ExternalDestination::EvmAddress([27; 20]);
        private.beneficiaries.external_refund = ExternalDestination::EvmAddress([28; 20]);
        if matches!(asset, EvmAsset::NativeCoin {}) {
            private.fees.external_withdrawal.ceiling = 1;
        }
        let mut public =
            advertisement(&terms(&issuer, &peer), Role::NativeContributor, &issuer).advertisement;
        public.external = PublicExternal::Evm {
            chain_id: 31337,
            genesis: [9; 32],
            asset,
            escrow: [24; 20],
            escrow_code_hash: [25; 32],
            template: [26; 32],
        };
        let ad = SignedAdvertisement::create(public, &issuer, NOW).unwrap();
        let proposal = Proposal::create(
            ad.clone(),
            [31; 32],
            private.clone(),
            &issuer,
            &expected(&private, Role::NativeContributor, &issuer),
            NOW,
        )
        .unwrap();
        assert_eq!(
            proposal
                .accept(
                    &peer,
                    &expected(&private, Role::ExternalContributor, &peer),
                    NOW
                )
                .unwrap()
                .verify(),
            private.digest()
        );
        for changed in 0..6 {
            let mut wrong = private.clone();
            let External::Evm {
                chain_id,
                genesis,
                asset,
                escrow,
                escrow_code_hash,
                template,
            } = &mut wrong.external
            else {
                unreachable!()
            };
            match changed {
                0 => *chain_id += 1,
                1 => genesis[0] ^= 1,
                2 => {
                    *asset = EvmAsset::Erc20 {
                        token: [29; 20],
                        code_hash: [30; 32],
                        implementation: TokenImplementation::Direct {},
                    };
                    wrong.fees.external_withdrawal.ceiling = 0;
                }
                3 => escrow[0] ^= 1,
                4 => escrow_code_hash[0] ^= 1,
                _ => template[0] ^= 1,
            }
            assert_eq!(wrong.validate(), Ok(()));
            assert_eq!(
                ad.advertisement
                    .check_terms(&wrong, peer.verifying_key().to_bytes()),
                Err(Error::Terms)
            );
        }
    }
}
