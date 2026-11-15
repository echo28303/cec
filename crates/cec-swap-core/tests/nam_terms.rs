//! Synthetic public contexts/descriptors throughout. S02 adapter tests compare
//! typed intents; genuine NAM proofs have their own cec-nam tests. No native
//! certificate, chain access, private wallet state or settlement is manufactured.
use cec_swap_core::{Error, nam_terms::*};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_700_000_000;

fn key() -> SigningKey {
    let mut seed = [0; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}
fn owner(n: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[0] = n;
    bytes
}
fn terms(native: &SigningKey, external: &SigningKey) -> Terms {
    Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: NativeContext {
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
        },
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
fn evm(t: &mut Terms, token: bool) {
    t.external = External::Evm {
        chain_id: 31337,
        genesis: [20; 32],
        asset: if token {
            EvmAsset::Erc20 {
                token: [21; 20],
                code_hash: [22; 32],
                implementation: TokenImplementation::Proxy {
                    address: [23; 20],
                    code_hash: [24; 32],
                },
            }
        } else {
            EvmAsset::NativeCoin {}
        },
        escrow: [25; 20],
        escrow_code_hash: [26; 32],
        template: [27; 32],
    };
    t.beneficiaries.external_claim = ExternalDestination::EvmAddress([28; 20]);
    t.beneficiaries.external_refund = ExternalDestination::EvmAddress([29; 20]);
    t.fees.external_withdrawal.ceiling = if token { 0 } else { 104 };
}
fn expected(t: &Terms, role: Role, key: &SigningKey) -> ExpectedTerms {
    ExpectedTerms::new(t, role, key.verifying_key().to_bytes()).unwrap()
}
// Deliberately separate actors. Neither signing function receives both keys.
fn native_offer(t: Terms, native: &SigningKey, e: &ExpectedTerms) -> SignedOffer {
    SignedOffer::create(t, native, e, NOW).unwrap()
}
fn external_accept(o: SignedOffer, external: &SigningKey, e: &ExpectedTerms) -> SignedTerms {
    o.countersign(external, e, NOW).unwrap()
}
fn signed(t: Terms, native: &SigningKey, external: &SigningKey) -> SignedTerms {
    let n = expected(&t, Role::NativeContributor, native);
    let e = expected(&t, Role::ExternalContributor, external);
    external_accept(native_offer(t, native, &n), external, &e)
}

#[test]
fn independent_real_signatures_cec_and_non_cec_btc_and_evm_roundtrip() {
    let n = key();
    let e = key();
    for route in 0..3 {
        let mut t = terms(&n, &e);
        if route > 0 {
            evm(&mut t, route == 2);
            t.native_asset[31] = 128;
        }
        let principal = t.native_atoms;
        let digest = t.digest().unwrap();
        let n_expected = expected(&t, Role::NativeContributor, &n);
        let e_expected = expected(&t, Role::ExternalContributor, &e);
        assert_eq!(Terms::from_canonical(&t.canonical().unwrap()).unwrap(), t);
        assert_eq!(
            Terms::from_json(&serde_json::to_vec_pretty(&t).unwrap()).unwrap(),
            t
        );
        let offer = native_offer(t.clone(), &n, &n_expected);
        assert_eq!(offer.verify_expected(&e_expected, NOW), Ok(digest));
        let offer = SignedOffer::from_json(&offer.to_json().unwrap()).unwrap();
        let signed = external_accept(offer, &e, &e_expected);
        assert_eq!(signed.verify_expected(&n_expected, NOW), Ok(digest));
        assert_eq!(signed.verify_expected(&e_expected, NOW), Ok(digest));
        assert_eq!(
            SignedTerms::from_json(&signed.to_json().unwrap()).unwrap(),
            signed
        );
        assert_eq!(signed.offer.terms.native_atoms, principal);
        assert_eq!(signed.offer.terms.fees.native_claim.ceiling, 12);
        // The actual historical parser refuses the new envelope after success.
        assert!(
            cec_swap_core::terms::SignedAgreement::from_json(&signed.to_json().unwrap()).is_err()
        );
    }
}

#[test]
fn either_negotiation_author_preserves_fixed_contributor_roles() {
    let n = key();
    let e = key();
    let t = terms(&n, &e);
    let ne = expected(&t, Role::NativeContributor, &n);
    let ee = expected(&t, Role::ExternalContributor, &e);
    let offer = SignedOffer::create(t.clone(), &e, &ee, NOW).unwrap();
    assert_eq!(offer.author, Role::ExternalContributor);
    let signed = offer.countersign(&n, &ne, NOW).unwrap();
    assert!(signed.verify().is_ok());
    assert_eq!(
        signed.offer.terms.fees.native_funding.payer,
        Role::NativeContributor
    );
}

#[test]
fn wrong_actor_role_expected_context_and_original_offer_signature_refuse() {
    let n = key();
    let e = key();
    let wrong = key();
    let t = terms(&n, &e);
    let ne = expected(&t, Role::NativeContributor, &n);
    let ee = expected(&t, Role::ExternalContributor, &e);
    assert!(SignedOffer::create(t.clone(), &wrong, &ne, NOW).is_err());
    assert!(ExpectedTerms::new(&t, Role::NativeContributor, e.verifying_key().to_bytes()).is_err());
    let offer = native_offer(t.clone(), &n, &ne);
    assert!(offer.clone().countersign(&n, &ne, NOW).is_err());
    assert!(offer.clone().countersign(&wrong, &ee, NOW).is_err());
    let mut altered = t.clone();
    altered.beneficiaries.native_claim = owner(31);
    let other = expected(&altered, Role::ExternalContributor, &e);
    assert!(offer.clone().countersign(&e, &other, NOW).is_err());
    let mut signed = external_accept(offer, &e, &ee);
    for sig in [vec![], vec![0; 63], vec![0; 64], vec![0; 65]] {
        let mut bad = signed.clone();
        bad.offer.signature = sig.clone();
        assert!(bad.verify().is_err());
        let mut bad = signed.clone();
        bad.acceptance = sig;
        assert!(bad.verify().is_err());
    }
    signed.offer.author = Role::ExternalContributor;
    assert!(signed.verify().is_err());
}

#[test]
fn every_mutable_signed_leaf_is_bound_including_high_asset_bytes() {
    let n = key();
    let e = key();
    let mut t = terms(&n, &e);
    evm(&mut t, true);
    let valid = signed(t.clone(), &n, &e);
    // Recursively mutate every leaf in canonical terms. Structurally valid
    // changes MUST fail signature verification, independent of expectations.
    fn leaves(v: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    path.push(k.clone());
                    leaves(v, path, out);
                    path.pop();
                }
            }
            Value::Array(a) => {
                // Fixed byte identities are one field. Mutate their high byte;
                // repeating every byte would test the same binding repeatedly.
                if let Some(v) = a.last() {
                    path.push((a.len() - 1).to_string());
                    leaves(v, path, out);
                    path.pop();
                }
            }
            _ => out.push(path.clone()),
        }
    }
    let base = serde_json::to_value(&t).unwrap();
    let mut paths = Vec::new();
    leaves(&base, &mut Vec::new(), &mut paths);
    let mut valid_mutations = 0;
    for path in paths {
        let pointer = format!("/{}", path.join("/"));
        let mut changed = base.clone();
        let value = changed.pointer_mut(&pointer).unwrap();
        *value = match value {
            Value::Number(n) => json!(n.as_u64().unwrap() + 1),
            Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
                json!((s.parse::<u128>().unwrap() + 1).to_string())
            }
            Value::String(s) => json!(format!("{s}-unsupported")),
            _ => panic!("unexpected leaf"),
        };
        if let Ok(mutated) = serde_json::from_slice::<Terms>(&serde_json::to_vec(&changed).unwrap())
        {
            if mutated.validate().is_ok() {
                valid_mutations += 1;
                let mut bad = valid.clone();
                bad.offer.terms = mutated;
                assert_eq!(bad.verify(), Err(Error::Signature), "{pointer}");
            }
        }
    }
    assert!(
        valid_mutations > 40,
        "actual bound leaves: {valid_mutations}"
    );
    let mut high = t.clone();
    high.native_asset[31] = 1;
    assert_ne!(high.digest().unwrap(), t.digest().unwrap());
    let mut bad = valid;
    bad.offer.terms = high;
    assert_eq!(bad.verify(), Err(Error::Signature));
}

#[test]
fn explicit_replay_and_token_native_distinction_refuse() {
    let n = key();
    let e = key();
    let mut t = terms(&n, &e);
    evm(&mut t, true);
    let signed = signed(t.clone(), &n, &e);
    let mutations: [fn(&mut Terms); 8] = [
        |t| t.context.nam.bootstrap[31] ^= 1,
        |t| t.context.nam.genesis[31] ^= 1,
        |t| t.context.nam.proof[31] ^= 1,
        |t| t.context.nam.policy[31] ^= 1,
        |t| t.context.engine_genesis[31] ^= 1,
        |t| {
            t.external_atoms += 1;
            t.external_minimum += 1;
        },
        |t| {
            if let External::Evm { chain_id, .. } = &mut t.external {
                *chain_id += 1
            }
        },
        |t| {
            if let External::Evm { asset, .. } = &mut t.external {
                *asset = EvmAsset::NativeCoin {}
            };
            t.fees.external_withdrawal.ceiling = 1;
        },
    ];
    for mutate in mutations {
        let mut bad = signed.clone();
        mutate(&mut bad.offer.terms);
        bad.offer.terms.validate().unwrap();
        assert_eq!(bad.verify(), Err(Error::Signature));
    }
    let mut json = serde_json::to_value(&t).unwrap();
    json["fees"]["external_withdrawal"]["ceiling"] = json!("1");
    json["external"]["asset"] = json!({"kind":"native-coin","token":vec![1;20]});
    assert!(Terms::from_json(&serde_json::to_vec(&json).unwrap()).is_err());
}

#[test]
fn exact_amounts_fee_relationships_and_checked_bounds() {
    let n = key();
    let e = key();
    let t = terms(&n, &e);
    let mutations: [fn(&mut Terms); 10] = [
        |t| t.native_atoms = 0,
        |t| t.external_atoms = 0,
        |t| t.external_minimum -= 1,
        |t| t.external_minimum += 1,
        |t| t.native_atoms = u64::MAX,
        |t| t.external_atoms = u128::MAX,
        |t| t.fees.native_funding.ceiling = u64::MAX,
        |t| t.fees.external_claim.ceiling = u128::MAX,
        |t| t.fees.native_claim.payer = Role::NativeContributor,
        |t| t.fees.external_withdrawal.ceiling = 1,
    ];
    for mutate in mutations {
        let mut bad = t.clone();
        mutate(&mut bad);
        assert!(bad.validate().is_err());
    }
    // CEC ceilings are a distinct currency and never added to token principal.
    let mut token = t.clone();
    token.native_asset[31] = 1;
    token.native_atoms = u64::MAX;
    token.validate().unwrap();
    evm(&mut token, true);
    token.external_atoms = u128::MAX;
    token.external_minimum = u128::MAX;
    token.validate().unwrap();
    assert_eq!(
        Terms::from_json(&serde_json::to_vec(&token).unwrap()).unwrap(),
        token
    );
    evm(&mut token, false);
    assert!(token.validate().is_err());
    let mut btc = t;
    btc.external_atoms = 2_100_000_000_000_000;
    btc.external_minimum = btc.external_atoms;
    assert!(btc.validate().is_err()); // separate BTC reserve also must fit MAX_MONEY
    btc.external_atoms -= 306;
    btc.external_minimum = btc.external_atoms;
    btc.validate().unwrap();
    let mut zero = token;
    zero.external_atoms = 1;
    zero.external_minimum = 1;
    zero.fees.native_funding.ceiling = 0;
    zero.fees.native_claim.ceiling = 0;
    zero.fees.native_refund.ceiling = 0;
    zero.validate().unwrap();
}

#[test]
fn economic_json_requires_canonical_decimal_strings() {
    let n = key();
    let e = key();
    let t = terms(&n, &e);
    let base = serde_json::to_value(&t).unwrap();
    let paths = [
        "/native_atoms",
        "/external_atoms",
        "/external_minimum",
        "/fees/native_claim/ceiling",
        "/fees/external_claim/ceiling",
    ];
    let malformed = [
        json!(1),
        json!(1.5),
        json!(null),
        json!(true),
        json!(""),
        json!("00"),
        json!("01"),
        json!("+1"),
        json!("-1"),
        json!("1.0"),
        json!("1e2"),
        json!(" 1"),
        json!("1 "),
        json!("١"),
        json!("340282366920938463463374607431768211456"),
    ];
    for p in paths {
        for value in &malformed {
            let mut bad = base.clone();
            *bad.pointer_mut(p).unwrap() = value.clone();
            assert!(
                Terms::from_json(&serde_json::to_vec(&bad).unwrap()).is_err(),
                "{p}: {value}"
            );
        }
    }
    let mut bad = base;
    bad["native_atoms"] = json!("18446744073709551616");
    assert!(Terms::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    let bytes = serde_json::to_string(&t).unwrap();
    let escaped = bytes.replace(
        "\"native_atoms\":\"123456\"",
        "\"native_atoms\":\"\\u003123456\"",
    );
    assert!(Terms::from_json(escaped.as_bytes()).is_err());
}

#[test]
fn unsupported_versions_fields_standards_and_routes_refuse() {
    let n = key();
    let e = key();
    let mut t = terms(&n, &e);
    evm(&mut t, true);
    let base = serde_json::to_value(&t).unwrap();
    for (path, value) in [
        ("/format", json!({"CEC-NAM-SWAP-TERMS-v1":null})),
        ("/protocol", json!({"whole-sha256-htlc":null})),
        (
            "/fees/native_claim/payer",
            json!({"external-contributor":null}),
        ),
        ("/format", json!("CEC-SWAP-WHOLE-ORDER-v1")),
        ("/format", json!("CEC-NAM-SWAP-TERMS-v2")),
        ("/protocol", json!("partial-sha256-htlc")),
        ("/external/family", json!("xmr")),
        ("/external/family", json!("solana")),
        ("/external/family", json!("shielded-zec")),
        ("/external/asset/kind", json!("erc721")),
        (
            "/external/asset/implementation/kind",
            json!("dynamic-plugin"),
        ),
    ] {
        let mut bad = base.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            Terms::from_json(&serde_json::to_vec(&bad).unwrap()).is_err(),
            "{path}"
        );
    }
    for p in [
        "",
        "/context",
        "/context/nam",
        "/fees",
        "/fees/native_claim",
        "/timing",
        "/beneficiaries",
        "/external",
        "/external/asset",
        "/external/asset/implementation",
    ] {
        let mut bad = base.clone();
        bad.pointer_mut(p)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unsupported".into(), json!(1));
        assert!(
            Terms::from_json(&serde_json::to_vec(&bad).unwrap()).is_err(),
            "{p}"
        );
    }
    let mut direct = base.clone();
    direct["external"]["asset"]["implementation"] = json!({"kind":"direct","unexpected":1});
    assert!(Terms::from_json(&serde_json::to_vec(&direct).unwrap()).is_err());
    direct["external"]["asset"]["implementation"] = json!({"kind":"direct"});
    assert!(Terms::from_json(&serde_json::to_vec(&direct).unwrap()).is_ok());
    let s = signed(t, &n, &e);
    let bytes = s.to_json().unwrap();
    let mut bad: Value = serde_json::from_slice(&bytes).unwrap();
    bad["envelope"] = json!("schema-2");
    assert!(SignedTerms::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    assert!(SignedTerms::from_json(br#"{"schema":1,"terms":{}}"#).is_err());
    let mut offer: Value = serde_json::to_value(&s.offer).unwrap();
    offer["signature_scheme"] = json!("other");
    assert!(SignedOffer::from_json(&serde_json::to_vec(&offer).unwrap()).is_err());
}

#[test]
fn complete_bounded_binary_and_json_consumption_and_destinations() {
    let n = key();
    let e = key();
    let mut t = terms(&n, &e);
    let bytes = t.canonical().unwrap();
    for end in 0..bytes.len() {
        assert!(Terms::from_canonical(&bytes[..end]).is_err(), "{end}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Terms::from_canonical(&trailing).is_err());
    let mut wrong_domain = bytes.clone();
    wrong_domain[0] ^= 1;
    assert!(Terms::from_canonical(&wrong_domain).is_err());
    let mut over = bytes;
    over[TERMS_DOMAIN.len()..TERMS_DOMAIN.len() + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(Terms::from_canonical(&over).is_err());
    let json = serde_json::to_vec(&t).unwrap();
    for suffix in [b"x".as_slice(), b"{}", b"\0"] {
        let mut bad = json.clone();
        bad.extend(suffix);
        assert!(Terms::from_json(&bad).is_err());
    }
    let duplicate = String::from_utf8(json).unwrap().replacen(
        "\"native_atoms\":",
        "\"native_atoms\":\"1\",\"native_atoms\":",
        1,
    );
    assert!(Terms::from_json(duplicate.as_bytes()).is_err());
    let huge = vec![b' '; MAX_ENVELOPE + 1];
    assert_eq!(Terms::from_json(&huge), Err(Error::Limit));
    assert_eq!(Terms::from_canonical(&huge), Err(Error::Limit));
    assert_eq!(SignedOffer::from_json(&huge), Err(Error::Limit));
    assert_eq!(SignedTerms::from_json(&huge), Err(Error::Limit));
    t.beneficiaries.external_claim = ExternalDestination::BitcoinScript(vec![1; MAX_DESTINATION]);
    t.validate().unwrap();
    t.beneficiaries.external_claim =
        ExternalDestination::BitcoinScript(vec![1; MAX_DESTINATION + 1]);
    assert!(t.validate().is_err());
    t.beneficiaries.external_claim = ExternalDestination::BitcoinScript(vec![]);
    assert!(t.validate().is_err());
    t.beneficiaries.external_claim = ExternalDestination::EvmAddress([1; 20]);
    assert!(t.validate().is_err());
    t = terms(&n, &e);
    t.beneficiaries.native_claim = [0; 32];
    assert!(t.validate().is_err());
    t.beneficiaries.native_claim = [255; 32];
    assert!(t.validate().is_err());
    evm(&mut t, true);
    t.beneficiaries.native_claim = owner(1);
    t.beneficiaries.external_claim = ExternalDestination::EvmAddress([0; 20]);
    assert!(t.validate().is_err());
    let mut b = serde_json::to_value(terms(&n, &e)).unwrap();
    b["beneficiaries"]["native_claim"] = json!(vec![1; 31]);
    assert!(Terms::from_json(&serde_json::to_vec(&b).unwrap()).is_err());
}

#[test]
fn exact_expiry_exposure_reveal_and_safety_envelope_boundaries() {
    let n = key();
    let e = key();
    for bitcoin in [true, false] {
        let mut t = terms(&n, &e);
        if !bitcoin {
            evm(&mut t, true);
        }
        let p = &t.timing;
        assert_eq!(t.check_negotiation_time(p.quote_expiry - 1), Ok(()));
        assert_eq!(
            t.check_negotiation_time(p.quote_expiry),
            Err(Error::Deadline)
        );
        assert_eq!(
            t.check_negotiation_time(p.quote_expiry + 1),
            Err(Error::Deadline)
        );
        let cutoff = p.reveal_before(&t.external).unwrap();
        assert_eq!(t.check_reveal_time(cutoff - 1), Ok(()));
        assert_eq!(t.check_reveal_time(cutoff), Err(Error::Deadline));
        assert_eq!(t.check_reveal_time(cutoff + 1), Err(Error::Deadline));
        let signed = signed(t.clone(), &n, &e);
        assert!(signed.verify().is_ok());
        assert!(
            signed
                .verify_expected(&expected(&t, Role::NativeContributor, &n), p.quote_expiry)
                .is_err()
        );
        assert!(
            SignedOffer::create(
                t.clone(),
                &n,
                &expected(&t, Role::NativeContributor, &n),
                p.quote_expiry
            )
            .is_err()
        );
        assert!(
            signed
                .offer
                .countersign(
                    &e,
                    &expected(&t, Role::ExternalContributor, &e),
                    p.quote_expiry
                )
                .is_err()
        );
        t.timing.last_new_exposure = cutoff;
        assert!(t.validate().is_err());
        t.timing.last_new_exposure = cutoff - 1;
        t.validate().unwrap();
        t.timing.quote_expiry = t.timing.last_new_exposure;
        assert_eq!(t.check_negotiation_time(cutoff - 1), Err(Error::Deadline));
        let p = &mut t.timing;
        let finish = p.external_refund
            + u64::from(bitcoin)
            + p.external_clock_lag
            + p.external_resolution
            + p.secret_observation
            + p.native_claim
            + p.native_recovery
            + p.safety_margin;
        p.native_refund = finish + 2 * p.clock_uncertainty;
        assert!(t.validate().is_err());
        t.timing.native_refund += 1;
        t.validate().unwrap();
        t.timing.external_clock_lag = u64::MAX;
        assert!(t.validate().is_err());
        t.timing.external_clock_lag = 10;
        t.timing.external_refund = u64::MAX;
        assert!(t.validate().is_err());
    }
}

#[test]
fn frozen_synthetic_canonical_and_signature_fixture() {
    let n = SigningKey::from_bytes(&[41; 32]);
    let e = SigningKey::from_bytes(&[42; 32]);
    let t = terms(&n, &e);
    let s = signed(t.clone(), &n, &e);
    // Frozen SHA-256 over exact full canonical frame and complete signed JSON.
    assert_eq!(
        hex::encode(t.digest().unwrap()),
        "831c43e06a3a695ee58fddbf77853727391cb8948972374081bcb7e350d7cfa5"
    );
    assert_eq!(
        hex::encode(Sha256::digest(s.to_json().unwrap())),
        "3fd8d2f138acec4432c0bc31d1ca2e74281745d3bc54fd79fbfa09780e9bd881"
    );
}

#[test]
fn typed_native_approval_compares_fields_and_retains_protection_after_expiry() {
    use cec_swap_core::nam_intent::{ApprovedNativeIntent, native_intent};
    let n = key();
    let e = key();
    for token in [false, true] {
        let mut t = terms(&n, &e);
        if token {
            t.native_asset[31] = 128;
        }
        let local = expected(&t, Role::NativeContributor, &n);
        let other = expected(&t, Role::ExternalContributor, &e);
        let agreement = signed(t.clone(), &n, &e);
        let intent = native_intent(&t).unwrap();
        assert_eq!(intent.terms, agreement.verify().unwrap());
        assert_eq!(intent.asset, t.native_asset);
        assert_eq!(intent.principal, t.native_atoms);
        assert_eq!(intent.claim_owner.bytes(), t.beneficiaries.native_claim);
        assert_eq!(intent.refund_owner.bytes(), t.beneficiaries.native_refund);
        assert_eq!(intent.condition, t.hashlock);
        assert_eq!(intent.refund_after, t.timing.native_refund);
        let approved =
            ApprovedNativeIntent::approve(&agreement, &local, &t.context, &intent, NOW).unwrap();
        ApprovedNativeIntent::approve(&agreement, &other, &t.context, &intent, NOW).unwrap();
        approved
            .check_new_funding(&intent, t.timing.quote_expiry - 1)
            .unwrap();
        assert_eq!(
            approved.check_new_funding(&intent, t.timing.quote_expiry),
            Err(Error::Deadline)
        );
        assert!(approved.intent() == &intent);
        // No fabricated old clock: protective resolution reads retained approval
        // without re-running negotiation expiry at all.
        assert_eq!(approved.intent().refund_after, t.timing.native_refund);
        assert!(agreement.verify().is_ok());
        assert!(
            ApprovedNativeIntent::approve(
                &agreement,
                &local,
                &t.context,
                &intent,
                t.timing.native_refund,
            )
            .is_err()
        );

        // Preserve the authenticated terms ID in every attack. Equality must
        // reject altered monetary/native fields despite that identical digest.
        macro_rules! refuse {
            ($change:expr) => {{
                let mut bad = intent.clone();
                ($change)(&mut bad);
                assert!(
                    ApprovedNativeIntent::approve(&agreement, &local, &t.context, &bad, NOW,)
                        .is_err()
                );
                assert!(approved.check_new_funding(&bad, NOW).is_err());
            }};
        }
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.asset[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.principal -= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.claim_owner = intent.refund_owner);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.refund_owner = intent.claim_owner);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.nonce[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.condition[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.refund_after += 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.funding_fee_cap += 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.claim_fee_cap += 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.refund_fee_cap += 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.native_bindings[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.external_bindings[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.context.bootstrap[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.context.genesis[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.context.proof[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.context.policy[31] ^= 1);
        refuse!(|x: &mut cec_nam::swap::NativeIntent| x.terms[31] ^= 1);
        let mut wrong_environment = t.context.clone();
        wrong_environment.configuration[31] ^= 1;
        assert!(
            ApprovedNativeIntent::approve(&agreement, &local, &wrong_environment, &intent, NOW,)
                .is_err()
        );
        let mut forged = agreement.clone();
        forged.acceptance[0] ^= 1;
        assert!(ApprovedNativeIntent::approve(&forged, &local, &t.context, &intent, NOW).is_err());
    }
}

#[test]
fn native_adapter_binds_signed_core_external_deadline_and_policy_references() {
    use cec_swap_core::nam_intent::native_intent;
    let n = key();
    let e = key();
    let t = terms(&n, &e);
    let original = native_intent(&t).unwrap();
    let mut changed = t.clone();
    changed.context.engine_genesis[31] ^= 1;
    assert_ne!(
        original.native_bindings,
        native_intent(&changed).unwrap().native_bindings
    );
    changed = t.clone();
    changed.timing.external_refund += 1;
    assert_ne!(
        original.external_bindings,
        native_intent(&changed).unwrap().external_bindings
    );
    changed = t.clone();
    changed.finality_policy[31] ^= 1;
    assert_ne!(
        original.external_bindings,
        native_intent(&changed).unwrap().external_bindings
    );
}

#[test]
#[ignore = "real S01 approval to current native proof integration; selected explicitly"]
fn genuine_approved_native_intent_funding() {
    use cec_nam::{
        note::{self, FieldBytes, Opening},
        proof::{NoteTree, SpendWitness},
        swap::{Artifacts, EscrowOpening, Prover},
    };
    use cec_swap_core::nam_intent::{ApprovedNativeIntent, native_intent};
    use std::{sync::Arc, time::Instant};

    // Local Merkle membership and synthetic native environment only. This real
    // proof establishes native candidate linkage, never authenticated funding/finality.
    let artifacts =
        Artifacts::shared(Arc::new(cec_nam::proof::Artifacts::derive().unwrap())).unwrap();
    let n = key();
    let e = key();
    let mut t = terms(&n, &e);
    t.context.nam.proof = artifacts.nam_artifacts().identity();
    t.native_asset[31] = 128;
    t.hashlock = Sha256::digest([77; 32]).into();
    let local = expected(&t, Role::NativeContributor, &n);
    let agreement = signed(t.clone(), &n, &e);
    let supplied = native_intent(&t).unwrap();
    let approved =
        ApprovedNativeIntent::approve(&agreement, &local, &t.context, &supplied, NOW).unwrap();
    approved.check_new_funding(&supplied, NOW).unwrap();
    let escrow = EscrowOpening::new(approved.intent().clone()).unwrap();
    let principal_secret = FieldBytes::new(owner(51)).unwrap().field();
    let fee_secret = FieldBytes::new(owner(52)).unwrap().field();
    let principal_owner = FieldBytes::from_field(note::owner(principal_secret).unwrap());
    let fee_owner = FieldBytes::from_field(note::owner(fee_secret).unwrap());
    let principal = Opening::new(t.native_asset, t.native_atoms + 20, principal_owner).unwrap();
    let fee_input = Opening::new(note::NATIVE, 17, fee_owner).unwrap();
    let principal_change = Opening::new(t.native_asset, 20, principal_owner).unwrap();
    let fee_change = Opening::new(note::NATIVE, 12, fee_owner).unwrap();
    let tree = NoteTree::new(&[
        principal.commitment().unwrap(),
        fee_input.commitment().unwrap(),
    ])
    .unwrap();
    let prover = Prover::new(artifacts.clone()).unwrap();
    let start = Instant::now();
    let proof = prover
        .fund(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            &escrow,
            SpendWitness::new(principal, principal_secret, tree.membership(0).unwrap()).unwrap(),
            vec![SpendWitness::new(fee_input, fee_secret, tree.membership(1).unwrap()).unwrap()],
            Some(principal_change.clone()),
            &[fee_change.clone()],
            5,
        )
        .unwrap();
    let prove_time = start.elapsed();
    let bytes = proof.encode().unwrap();
    let verifier =
        cec_nam::proof::Verifier::new(approved.intent().context.clone(), artifacts.nam_artifacts())
            .unwrap()
            .with_swap_bindings(approved.intent().native_bindings);
    let start = Instant::now();
    let checked = verifier.verify(&bytes).unwrap();
    let verify_time = start.elapsed();
    assert!(checked.body().outputs[0] == escrow.commitment().unwrap());
    assert!(checked.body().outputs[1] == principal_change.commitment().unwrap());
    assert!(checked.body().outputs[2] == fee_change.commitment().unwrap());
    assert_eq!(checked.body().fee, 5);
    let mut altered = proof.clone();
    altered.body.outputs.swap(0, 1);
    assert!(altered.encode().is_err());
    let mut altered = proof.clone();
    altered.proof[0] ^= 1;
    assert!(verifier.verify(&altered.encode().unwrap()).is_err());
    let mut altered = proof.clone();
    altered.proof.push(0);
    assert!(verifier.verify(&altered.encode().unwrap()).is_err());
    println!(
        "signed-S01 -> retained-approval -> real token funding: proof={} candidate={} prove_ms={} verify_ms={} nam={} swap_profile={}",
        proof.proof.len(),
        bytes.len(),
        prove_time.as_millis(),
        verify_time.as_millis(),
        hex::encode(artifacts.nam_artifacts().identity()),
        hex::encode(artifacts.identity()),
    );
}

#[test]
fn private_native_intent_and_exact_opening_roundtrip_refuse_foreign_associations() {
    use cec_nam::{
        note::FieldBytes,
        swap::{ESCROW_OPENING_LEN, EscrowOpening, NATIVE_INTENT_LEN, NativeIntent},
    };
    use cec_swap_core::nam_intent::native_intent;
    let n = key();
    let e = key();
    let t = terms(&n, &e);
    let intent = native_intent(&t).unwrap();
    let encoded = intent.encode().unwrap();
    assert_eq!(encoded.len(), NATIVE_INTENT_LEN);
    assert!(NativeIntent::decode(&encoded).unwrap() == intent);
    assert!(
        NativeIntent::decode_checked(&encoded, &intent.context, intent.native_bindings).is_ok()
    );
    let mut foreign = intent.context.clone();
    foreign.genesis[0] ^= 1;
    assert!(NativeIntent::decode_checked(&encoded, &foreign, intent.native_bindings).is_err());
    assert!(NativeIntent::decode_checked(&encoded, &intent.context, [255; 32]).is_err());
    for end in 0..encoded.len() {
        assert!(
            NativeIntent::decode(&encoded[..end]).is_err(),
            "intent {end}"
        );
    }
    let mut bad = encoded.clone();
    bad.push(0);
    assert!(NativeIntent::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad[15] = b'2';
    assert!(NativeIntent::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad[240..248].fill(0); // zero principal
    assert!(NativeIntent::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad[248..280].fill(255); // noncanonical claim owner
    assert!(NativeIntent::decode(&bad).is_err());
    let mut bad = encoded;
    bad[248..280].fill(0);
    assert!(NativeIntent::decode(&bad).is_err());

    let opening = EscrowOpening::new(intent.clone()).unwrap();
    let c = opening.commitment().unwrap();
    let consumed = opening.consumption().unwrap();
    let bytes = opening.encode_private().unwrap();
    assert_eq!(bytes.len(), ESCROW_OPENING_LEN);
    let restored = EscrowOpening::decode_private(&bytes, &intent, c, consumed).unwrap();
    assert_eq!(
        restored.encode_private().unwrap().as_slice(),
        bytes.as_slice()
    );
    assert!(restored.commitment().unwrap() == c);
    assert!(restored.consumption().unwrap() == consumed);
    assert!(restored.intent() == &intent);
    for end in 0..bytes.len() {
        assert!(EscrowOpening::decode_private(&bytes[..end], &intent, c, consumed).is_err());
    }
    let mut bad = bytes.to_vec();
    bad.push(0);
    assert!(EscrowOpening::decode_private(&bad, &intent, c, consumed).is_err());
    let mut bad = bytes.to_vec();
    bad[16] = b'2';
    assert!(EscrowOpening::decode_private(&bad, &intent, c, consumed).is_err());
    let mut bad = bytes.to_vec();
    bad[ESCROW_OPENING_LEN - 32..].fill(255);
    assert!(EscrowOpening::decode_private(&bad, &intent, c, consumed).is_err());
    let mut bad = bytes.to_vec();
    bad[ESCROW_OPENING_LEN - 32..].fill(0); // canonical but different original rho
    assert!(EscrowOpening::decode_private(&bad, &intent, c, consumed).is_err());
    let wrong = FieldBytes::new(owner(99)).unwrap();
    assert!(EscrowOpening::decode_private(&bytes, &intent, wrong, consumed).is_err());
    assert!(EscrowOpening::decode_private(&bytes, &intent, c, wrong).is_err());
    let mut other = intent.clone();
    other.context = foreign;
    assert!(EscrowOpening::decode_private(&bytes, &other, c, consumed).is_err());
    let mut other = intent.clone();
    other.refund_owner = wrong;
    assert!(EscrowOpening::decode_private(&bytes, &other, c, consumed).is_err());
    let mut other = intent;
    other.claim_fee_cap += 1;
    assert!(EscrowOpening::decode_private(&bytes, &other, c, consumed).is_err());
}

#[test]
fn retained_approval_restores_bilateral_signatures_and_independent_policy_after_expiry() {
    use cec_swap_core::nam_intent::{ApprovedNativeIntent, native_intent};
    let n = key();
    let e = key();
    let t = terms(&n, &e);
    let intent = native_intent(&t).unwrap();
    let agreement = signed(t.clone(), &n, &e);
    // Approval is created independently before receiving/restoring the agreement.
    let approved_local = expected(&t, Role::NativeContributor, &n);
    let local_bytes = approved_local.encode_private();
    let restored_local = ExpectedTerms::decode_private(
        &local_bytes,
        Role::NativeContributor,
        n.verifying_key().to_bytes(),
    )
    .unwrap();
    assert_eq!(restored_local.role(), Role::NativeContributor);
    assert_eq!(restored_local.identity(), n.verifying_key().to_bytes());
    assert_eq!(restored_local.digest(), t.digest().unwrap());
    assert_eq!(restored_local.encode_private(), local_bytes);
    let bytes = agreement.canonical().unwrap();
    let restored_agreement = SignedTerms::from_canonical(&bytes).unwrap();
    assert_eq!(restored_agreement, agreement);
    assert_eq!(restored_agreement.canonical().unwrap(), bytes);
    let restored =
        ApprovedNativeIntent::restore(&restored_agreement, &restored_local, &t.context, &intent)
            .unwrap();
    assert!(restored.intent() == &intent);
    assert_eq!(
        restored.check_new_funding(&intent, t.timing.native_refund),
        Err(Error::Deadline)
    );
    assert!(
        ApprovedNativeIntent::approve(
            &restored_agreement,
            &restored_local,
            &t.context,
            &intent,
            t.timing.quote_expiry,
        )
        .is_err()
    );
    assert!(
        ExpectedTerms::decode_private(
            &local_bytes,
            Role::ExternalContributor,
            n.verifying_key().to_bytes(),
        )
        .is_err()
    );
    assert!(
        ExpectedTerms::decode_private(
            &local_bytes,
            Role::NativeContributor,
            e.verifying_key().to_bytes(),
        )
        .is_err()
    );
    for end in 0..local_bytes.len() {
        assert!(
            ExpectedTerms::decode_private(
                &local_bytes[..end],
                Role::NativeContributor,
                n.verifying_key().to_bytes(),
            )
            .is_err()
        );
    }
    let mut bad = local_bytes.clone();
    bad.push(0);
    assert!(
        ExpectedTerms::decode_private(&bad, Role::NativeContributor, n.verifying_key().to_bytes())
            .is_err()
    );
    let mut bad = local_bytes.clone();
    bad[0] ^= 1;
    assert!(
        ExpectedTerms::decode_private(&bad, Role::NativeContributor, n.verifying_key().to_bytes())
            .is_err()
    );
    let mut different = local_bytes;
    *different.last_mut().unwrap() ^= 1;
    let different = ExpectedTerms::decode_private(
        &different,
        Role::NativeContributor,
        n.verifying_key().to_bytes(),
    )
    .unwrap();
    assert!(ApprovedNativeIntent::restore(&agreement, &different, &t.context, &intent).is_err());
    let mut bad = agreement.clone();
    bad.acceptance[0] ^= 1;
    assert!(ApprovedNativeIntent::restore(&bad, &restored_local, &t.context, &intent).is_err());
    let mut bad = agreement.clone();
    bad.offer.signature[0] ^= 1;
    assert!(ApprovedNativeIntent::restore(&bad, &restored_local, &t.context, &intent).is_err());
    let mut foreign = t.context.clone();
    foreign.configuration[0] ^= 1;
    assert!(ApprovedNativeIntent::restore(&agreement, &restored_local, &foreign, &intent).is_err());
    let mut bad = intent.clone();
    bad.principal -= 1;
    assert!(ApprovedNativeIntent::restore(&agreement, &restored_local, &t.context, &bad).is_err());
    let mut other_terms = t.clone();
    other_terms.beneficiaries.native_claim = owner(99);
    let other = signed(other_terms, &n, &e);
    assert!(ApprovedNativeIntent::restore(&other, &restored_local, &t.context, &intent).is_err());
    for end in [0, 1, 24, bytes.len() - 1] {
        assert!(SignedTerms::from_canonical(&bytes[..end]).is_err());
    }
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(SignedTerms::from_canonical(&bad).is_err());
    let mut bad = bytes;
    bad[0] ^= 1;
    assert!(SignedTerms::from_canonical(&bad).is_err());
    // A valid JSON agreement with whitespace is not a canonical private frame.
    let domain = b"CEC-NAM-SWAP-AGREEMENT-v1\0";
    let mut noncanonical = domain.to_vec();
    let payload = serde_json::to_vec_pretty(&agreement).unwrap();
    noncanonical.extend((payload.len() as u32).to_be_bytes());
    noncanonical.extend(payload);
    assert!(SignedTerms::from_canonical(&noncanonical).is_err());
    assert_eq!(
        SignedTerms::from_canonical(&vec![0; MAX_ENVELOPE + 1]),
        Err(Error::Limit)
    );
}
