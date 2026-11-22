//! Ordinary Linux consumer of the S08 native swap quote contract.
//! Run the host in a disposable loopback-only network namespace.
use cec_swap_base::{nam as evm_nam, native_eth};
use cec_swap_btc::{
    Cursor, Escrow,
    bitcoin::{BlockHash, OutPoint, PublicKey, Txid, hashes::Hash, secp256k1},
    nam::SelectedLocalPolicy,
};
use cec_swap_core::{
    nam_offer::{
        Acceptance, Advertisement, AdvertisementFormat, BitcoinFamily, Proposal, PublicExternal,
        SignedAdvertisement, SignedCancellation,
    },
    nam_terms::{
        Beneficiaries, EvmAsset, ExpectedTerms, External, ExternalDestination, ExternalFee, Fees,
        Format, NamContext, NativeContext, NativeFee, Protocol, Role, Terms, Timing,
        TokenImplementation,
    },
};
use cec_wallet::{
    native_network::{
        AccountRoute, InstalledNetwork, LocalSelection, NativeNetwork, NetworkConfiguration,
        NetworkKind, ReleaseDefault,
    },
    native_session::{
        ExternalAddress, ExternalChain, ExternalSwapAccounts, NativeWallet, PreFundSwapPolicy,
        Session, SwapQuoteReadError,
    },
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    native_swap_quote::{
        FeeCost, FeeDenomination, FeePurpose, FixedQuoteExpectation, FixedSwapQuote,
        QuoteAvailability, QuoteExecution, QuoteOrigin, SwapQuote, SwapQuoteError, SwapQuotePolicy,
    },
    native_swap_quote_source::{
        LocalSwapQuoteSource, SWAP_QUOTE_FIND_MAX_REQUEST, SWAP_QUOTE_FIND_MAX_RESPONSE,
        SWAP_QUOTE_FIND_REQUEST_DOMAIN, SWAP_QUOTE_FIND_RESPONSE_DOMAIN, SWAP_QUOTE_FIND_TIMEOUT,
        SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN, SwapQuoteFindRequest, SwapQuoteFindResponse,
        SwapQuoteSelector, SwapQuoteSourceEnrollment, SwapQuoteSourceError,
    },
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::LazyLock,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

type Id = [u8; 32];
const SLOT: [u8; 16] = [0x81; 16];
const NATIVE_ATOMS: u64 = 1_234_567;
const EXTERNAL_ATOMS: u128 = 98_765;
const ETH_ATOMS: u128 = 100_000_000_000_000_001;
// Final S07 signed setup-only profile. The public engine genesis envelope
// commits the NAM genesis bytes, and the public signed setup authorization
// binds the configuration, engine genesis SHA-256, proof and resource policy.
static A: LazyLock<AccountContext> = LazyLock::new(|| AccountContext {
    network: [9; 32],
    configuration: pin("be723b96e87ae4ddc77454d6173a614adab9270cfa0a40b356c361cbf00d2c0c"),
    profile: pin("e4a2b4603fb7f3e2597d2b74ebdbe69f621c4089fedeeb0759692f58984ced04"),
    genesis: pin("d1a3a214b62b9d1eed2a6dcdd1a26d5b347e6f5c3f432e00d4f8225e26f2c0a2"),
});
const B: AccountContext = AccountContext {
    network: [0xa1; 32],
    configuration: [0xa2; 32],
    profile: [0xa3; 32],
    genesis: [0xa4; 32],
};

fn random() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn pin(value: &str) -> Id {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

struct Owner {
    directory: PathBuf,
    vault: Id,
    password: Zeroizing<Id>,
    owner: Id,
}

impl Owner {
    fn create(root: &Path, label: &str) -> Self {
        dir(root);
        let mut result = Self {
            directory: root.join("custody"),
            vault: random(),
            password: Zeroizing::new(random()),
            owner: [0; 32],
        };
        let intent = SetupIntent::create(
            random(),
            result.vault,
            random(),
            A.network,
            &result.directory,
            label,
            ProtectionChoice::Password { slot: SLOT },
        )
        .unwrap();
        let mut setup = NativeSetup::begin(&root.join("setup"), intent).unwrap();
        let mut custody = setup
            .create_root(
                Protection::Password {
                    slot: SLOT,
                    password: result.password.as_ref(),
                },
                result.credential(),
            )
            .unwrap();
        setup
            .allocate_initial(&mut custody, result.credential())
            .unwrap();
        result.owner = setup.public_owner(&custody).unwrap();
        assert!(custody.is_protected().unwrap());
        result
    }

    fn credential(&self) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password: self.password.as_ref(),
        }
    }

    fn open(&self) -> (NativeWallet, Session, NativeNetwork, AccountRoute) {
        self.open_with(false, false)
    }

    fn open_with(
        &self,
        fixed_read_only: bool,
        recovery_only: bool,
    ) -> (NativeWallet, Session, NativeNetwork, AccountRoute) {
        let installed = |context: AccountContext, label: &str| InstalledNetwork {
            id: context.network,
            label: label.into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        };
        let configuration = NetworkConfiguration::new(
            vec![
                installed(*A, "S08 local account A"),
                installed(B, "S08 local account B"),
            ],
            ReleaseDefault::PublicTestnet { testnet: A.network },
        )
        .unwrap();
        let binding = AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: A.network,
                version: 1,
                genesis: A.genesis,
                configuration: A.configuration,
                profile: A.profile,
            },
            context: *A,
        };
        let mut custody =
            ProtectedSetup::open(&self.directory, self.vault, self.credential()).unwrap();
        let mut network = if fixed_read_only {
            NativeNetwork::open_read_only(&custody, configuration)
        } else {
            NativeNetwork::open(&mut custody, self.credential(), configuration)
        }
        .unwrap();
        let account = AccountRoute::authenticate(&custody, &binding).unwrap();
        drop(custody);
        let opening = NativeWallet::begin_open(&self.directory, self.vault).unwrap();
        let (wallet, session) = if recovery_only {
            opening.open_recovery(self.credential())
        } else {
            opening.open_methods(self.credential())
        }
        .unwrap();
        network.attach_native(&wallet, &session).unwrap();
        (wallet, session, network, account)
    }

    fn enroll(&self, evm: native_eth::Identity) -> ExternalSwapAccounts {
        let (mut wallet, session, network, account) = self.open();
        let action = wallet
            .prepare_external_swap_enrollment(
                &session,
                &network,
                &account,
                random(),
                ExternalChain::bitcoin_regtest(),
                ExternalChain::EvmLocal { identity: evm },
            )
            .unwrap();
        let accounts = wallet
            .enroll_external_swap_accounts(&session, &network, &account, &action, self.credential())
            .unwrap();
        assert_eq!(accounts.owner, self.owner);
        assert_ne!(accounts.bitcoin.id, accounts.evm.id);
        assert!(wallet.close().unwrap().is_none());
        accounts
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&Zeroizing::new(random()))
}

fn bitcoin_key() -> PublicKey {
    let secp = secp256k1::Secp256k1::signing_only();
    loop {
        let candidate = Zeroizing::new(random());
        if let Ok(mut key) = secp256k1::SecretKey::from_slice(candidate.as_ref()) {
            let public = PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, &key));
            key.non_secure_erase();
            return public;
        }
    }
}

fn bitcoin_policy(
    root: &Path,
    issued: u64,
    hashlock: Id,
    refund_key: PublicKey,
) -> SelectedLocalPolicy {
    let reserve = |index| OutPoint {
        txid: Txid::from_byte_array([index; 32]),
        vout: 0,
    };
    SelectedLocalPolicy {
        escrow: Escrow {
            hash: hashlock,
            claim_key: bitcoin_key(),
            refund_key,
            expiry: (issued + 1_000).try_into().unwrap(),
        },
        // This owns a checked quote policy only. No Core executable or observed
        // UTXO participates in the fixture's acceptance or liquidity claims.
        bitcoind: root.join("offline-bitcoind"),
        bitcoind_sha256: pin("c2e73c31a0b371bd0721bc8bb6d199736fa1f3d2bb45edb7c8056eab3cec168a"),
        bitcoin_cli: root.join("offline-bitcoin-cli"),
        bitcoin_cli_sha256: pin("cbf9e57b8aa71f337bd790e8a6a3eac8739da00e476e0c0b646961599ee3b936"),
        core_version: 280100,
        datadir: root.join("offline-bitcoin"),
        port: 18443,
        wallet: "quote-only-fixture".into(),
        wallet_descriptor_sha256: Sha256::digest(b"S08 quote-only descriptor pin").into(),
        anchor: Cursor {
            height: 1,
            hash: BlockHash::from_byte_array([0xb1; 32]),
        },
        claim_fee_reserve: reserve(1),
        refund_fee_reserve: reserve(2),
        confirmations: 1,
        maximum_tip_age: 60,
        maximum_scan_blocks: 128,
        minimum_sat_vbyte: 1,
        dust_relay_sat_kvb: 3000,
        incremental_relay_sat_kvb: 1000,
    }
}

struct OfferFixture {
    selector: SwapQuoteSelector,
    policy: SwapQuotePolicy,
    ad: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
    cancellation: Vec<u8>,
    reprice: Option<(SwapQuotePolicy, Zeroizing<Vec<u8>>)>,
}

fn native_context() -> NativeContext {
    NativeContext {
        nam: NamContext {
            bootstrap: pin("5ad2844cd87788f17577d64618d2fdf36151010d6735c672f9ef2ea4a03c47ae"),
            genesis: A.genesis,
            proof: A.profile,
            policy: pin("d690b22c9f75b769b96b4733391a4b5097994ba24d33c280691c2c29cc46eb1e"),
        },
        network: A.network,
        configuration: A.configuration,
        suite: 1,
        profile: A.profile,
        engine_genesis: pin("0b2d0342987946a8c44411904b8b77916ee5f51db271a1c3f80976e65aaca8c6"),
    }
}

fn selected_evm() -> native_eth::Identity {
    native_eth::Identity {
        chain: 31337,
        // Public contract and genesis pins from the independently retained
        // S07 diagnostic-10 agreement. No claim about current chain state.
        genesis: pin("c1767e17811d88d7b2e9174dd188d46f9e0e67c390ec5c9fe38a05e65c805391"),
        escrow: [0x82; 20],
        escrow_code_hash: pin("f8031e007df6580a0bae2a04626349f52d41a1b2ded95b428cb4b6bfae1cd07d"),
        local_fixture: true,
    }
}

struct ExternalTerms {
    public: PublicExternal,
    private: External,
    amount: u128,
    claim: ExternalDestination,
    refund: ExternalDestination,
    hashes: [Id; 3],
    fees: [u128; 4],
    policy: PreFundSwapPolicy,
}

fn bitcoin_offer(
    root: &Path,
    accounts: &ExternalSwapAccounts,
    refund_key: PublicKey,
    issued: u64,
) -> OfferFixture {
    let ExternalChain::BitcoinRegtest { genesis } = accounts.bitcoin.chain else {
        panic!("expected protected regtest selection");
    };
    assert_eq!(
        BlockHash::from_byte_array(genesis).to_string(),
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    );
    let hashlock = Sha256::digest(&Zeroizing::new(random())[..]).into();
    let local = bitcoin_policy(root, issued, hashlock, refund_key);
    let refund = local.refund_script().unwrap().into_bytes();
    assert!(matches!(
        &accounts.bitcoin.address,
        ExternalAddress::BitcoinP2wpkh { script_pubkey, .. } if *script_pubkey == refund
    ));
    signed_offer(
        accounts.owner,
        issued,
        hashlock,
        ExternalTerms {
            public: PublicExternal::Bitcoin {
                genesis,
                protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
            },
            private: External::Bitcoin {
                genesis,
                script_template: local.script_template().unwrap(),
            },
            amount: EXTERNAL_ATOMS,
            claim: ExternalDestination::BitcoinScript(local.claim_script().unwrap().into_bytes()),
            refund: ExternalDestination::BitcoinScript(refund),
            hashes: [
                local.execution_digest(),
                local.finality_digest(),
                SelectedLocalPolicy::asset_behavior_digest(),
            ],
            fees: [37, 41, 43, 0],
            policy: PreFundSwapPolicy::Bitcoin(local),
        },
    )
}

fn evm_offer(accounts: &ExternalSwapAccounts, issued: u64) -> OfferFixture {
    let ExternalChain::EvmLocal { identity } = &accounts.evm.chain else {
        panic!("expected protected local ETH selection");
    };
    let ExternalAddress::Evm { address: refund } = accounts.evm.address else {
        panic!("expected protected local ETH owner");
    };
    assert_eq!(identity, &selected_evm());
    let policy = evm_nam::SelectedLocalPolicy {
        route: evm_nam::LocalRoute::NativeEth,
        genesis: identity.genesis,
        token: [0; 20],
        token_code_hash: [0; 32],
        escrow: identity.escrow,
        escrow_code_hash: identity.escrow_code_hash,
        maximum_head_age: 60,
        maximum_ancestry: 128,
    };
    let hashlock = Sha256::digest(&Zeroizing::new(random())[..]).into();
    signed_offer(
        accounts.owner,
        issued,
        hashlock,
        ExternalTerms {
            public: PublicExternal::Evm {
                chain_id: identity.chain,
                genesis: identity.genesis,
                asset: EvmAsset::NativeCoin {},
                escrow: identity.escrow,
                escrow_code_hash: identity.escrow_code_hash,
                template: policy.selected_template(),
            },
            private: External::Evm {
                chain_id: identity.chain,
                genesis: identity.genesis,
                asset: EvmAsset::NativeCoin {},
                escrow: identity.escrow,
                escrow_code_hash: identity.escrow_code_hash,
                template: policy.selected_template(),
            },
            amount: ETH_ATOMS,
            claim: ExternalDestination::EvmAddress(random()[..20].try_into().unwrap()),
            refund: ExternalDestination::EvmAddress(refund),
            hashes: [
                policy.selected_execution_digest(),
                policy.selected_finality_digest(),
                policy.selected_asset_behavior_digest(),
            ],
            fees: [37, 41, 43, 47],
            policy: PreFundSwapPolicy::Evm {
                policy,
                emergency_reserve: 10u128.pow(16),
            },
        },
    )
}

fn signed_offer(owner: Id, issued: u64, hashlock: Id, external: ExternalTerms) -> OfferFixture {
    let issuer = signing_key();
    let peer = signing_key();
    let native = native_context();
    let native_role = Role::NativeContributor;
    let external_role = Role::ExternalContributor;
    let native_fee = |payer, ceiling| NativeFee { ceiling, payer };
    let external_fee = |payer, ceiling| ExternalFee { ceiling, payer };
    let mut native_refund = [0; 32];
    native_refund[0] = 2;
    let terms = Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: native.clone(),
        native_asset: [0; 32],
        native_atoms: NATIVE_ATOMS,
        external: external.private,
        external_atoms: external.amount,
        external_minimum: external.amount,
        native_identity: issuer.verifying_key().to_bytes(),
        external_identity: peer.verifying_key().to_bytes(),
        beneficiaries: Beneficiaries {
            native_claim: owner,
            native_refund,
            external_claim: external.claim,
            external_refund: external.refund,
        },
        fees: Fees {
            native_funding: native_fee(native_role, 19),
            native_claim: native_fee(external_role, 23),
            native_refund: native_fee(native_role, 31),
            external_funding: external_fee(external_role, external.fees[0]),
            external_claim: external_fee(native_role, external.fees[1]),
            external_refund: external_fee(external_role, external.fees[2]),
            external_withdrawal: external_fee(native_role, external.fees[3]),
        },
        timing: Timing {
            quote_expiry: issued + 300,
            last_new_exposure: issued + 300,
            native_refund: issued + 10_000,
            external_refund: issued + 1_000,
            native_clock_lag: 60,
            external_clock_lag: 60,
            clock_uncertainty: 1,
            max_observation_age: 60,
            external_resolution: 10,
            secret_observation: 10,
            native_claim: 10,
            native_recovery: 10,
            external_claim: 10,
            safety_margin: 10,
        },
        hashlock,
        nonce: random(),
        execution_policy: external.hashes[0],
        finality_policy: external.hashes[1],
        asset_behavior_policy: external.hashes[2],
    };
    let ad = SignedAdvertisement::create(
        Advertisement {
            format: AdvertisementFormat::V2,
            offer_id: random(),
            issuer: terms.native_identity,
            context: native.clone(),
            native_asset: [0; 32],
            external: external.public.clone(),
            issuer_role: native_role,
            native_atoms: terms.native_atoms,
            external_atoms: terms.external_atoms,
            expires_at: terms.timing.quote_expiry,
        },
        &issuer,
        issued,
    )
    .unwrap();
    let sign_reviewed = |reviewed: Terms| {
        let issuer_expected =
            ExpectedTerms::new(&reviewed, native_role, reviewed.native_identity).unwrap();
        let peer_expected =
            ExpectedTerms::new(&reviewed, external_role, reviewed.external_identity).unwrap();
        let expected = FixedQuoteExpectation::new(
            &reviewed,
            external_role,
            reviewed.external_identity,
            external.policy.clone(),
        )
        .unwrap();
        let policy = SwapQuotePolicy::new(
            native.clone(),
            [0; 32],
            external.public.clone(),
            external_role,
            ad.digest().unwrap(),
            Some(expected),
        )
        .unwrap();
        let proposal = Proposal::create(
            ad.clone(),
            random(),
            reviewed,
            &issuer,
            &issuer_expected,
            issued,
        )
        .unwrap();
        let acceptance = proposal.accept(&peer, &peer_expected, issued).unwrap();
        (policy, Zeroizing::new(acceptance.to_json().unwrap()))
    };
    let (policy, private) = sign_reviewed(terms.clone());
    let reprice = matches!(&external.policy, PreFundSwapPolicy::Bitcoin(_)).then(|| {
        let mut reviewed = terms;
        reviewed.fees.native_claim.ceiling += 1;
        sign_reviewed(reviewed)
    });
    let cancellation = SignedCancellation::create(&ad, &issuer)
        .unwrap()
        .to_json()
        .unwrap();
    OfferFixture {
        selector: SwapQuoteSelector {
            native,
            native_asset: [0; 32],
            external: external.public,
            role: external_role,
            pay_atoms: external.amount.to_string(),
        },
        policy,
        ad: ad.to_json().unwrap(),
        private,
        cancellation,
        reprice,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    mode: u32,
    device: u64,
    inode: u64,
    links: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    digest: Option<Id>,
}

fn inventory(root: &Path) -> BTreeMap<PathBuf, Entry> {
    fn visit(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Entry>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let stat = fs::symlink_metadata(&path).unwrap();
            let digest = if stat.is_dir() {
                visit(root, &path, entries);
                None
            } else {
                assert!(stat.is_file());
                Some(Sha256::digest(fs::read(&path).unwrap()).into())
            };
            entries.insert(
                path.strip_prefix(root).unwrap().into(),
                Entry {
                    mode: stat.mode(),
                    device: stat.dev(),
                    inode: stat.ino(),
                    links: stat.nlink(),
                    size: stat.size(),
                    modified: (stat.mtime(), stat.mtime_nsec()),
                    changed: (stat.ctime(), stat.ctime_nsec()),
                    digest,
                },
            );
        }
    }
    let mut entries = BTreeMap::new();
    visit(root, root, &mut entries);
    entries
}

#[derive(Deserialize, Serialize)]
struct SourceInput {
    enrollment: SwapQuoteSourceEnrollment,
    selector: SwapQuoteSelector,
    offer: Acceptance,
}

const SOURCE_CASES: [&str; 8] = [
    "valid",
    "wrong-signer",
    "wrong-challenge",
    "extra-field",
    "redirect",
    "over-cap",
    "timeout",
    "absent",
];

fn source_process() {
    let mut input = io::stdin().lock();
    let mut secret = Zeroizing::new([0u8; 32]);
    input.read_exact(secret.as_mut()).unwrap();
    let signer = SigningKey::from_bytes(&secret);
    drop(secret);
    let config: SourceInput = serde_json::from_reader(input.take(100_000)).unwrap();
    assert_eq!(config.enrollment.signer, signer.verifying_key().to_bytes());
    let listener = TcpListener::bind(config.enrollment.endpoint).unwrap();
    assert_eq!(listener.local_addr().unwrap(), config.enrollment.endpoint);
    println!("ready");
    io::stdout().flush().unwrap();
    let mut prior = None;
    for case in SOURCE_CASES {
        let (mut connection, peer) = listener.accept().unwrap();
        assert!(peer.ip().is_loopback());
        connection
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        connection
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut preface = vec![0; SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN.len() + 32];
        connection.read_exact(&mut preface).unwrap();
        let challenge: Id = preface
            .strip_prefix(SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN)
            .unwrap()
            .try_into()
            .unwrap();
        let proof = config.enrollment.proof_message(challenge).unwrap();
        let proof_signer = if case == "wrong-signer" {
            signing_key()
        } else {
            signer.clone()
        };
        connection
            .write_all(&proof_signer.sign(&proof).to_bytes())
            .unwrap();
        let mut wire = Vec::new();
        (&mut connection)
            .take((SWAP_QUOTE_FIND_MAX_REQUEST + 1) as u64)
            .read_to_end(&mut wire)
            .unwrap();
        if case == "wrong-signer" {
            assert!(wire.is_empty(), "untrusted peer received a selector");
            println!("wrong-signer challenge-only");
            continue;
        }
        let request = SwapQuoteFindRequest::decode(&wire).unwrap();
        assert_eq!(request.selector, config.selector);
        assert_eq!(request.challenge, challenge);
        let payload = wire.strip_prefix(SWAP_QUOTE_FIND_REQUEST_DOMAIN).unwrap();
        let length = u32::from_be_bytes(payload[..4].try_into().unwrap()) as usize;
        assert_eq!(length, payload.len() - 4);
        let value: serde_json::Value = serde_json::from_slice(&payload[4..]).unwrap();
        let fields = value.as_object().unwrap();
        let selector_fields = fields["selector"].as_object().unwrap();
        assert_eq!(fields.len(), 2);
        assert!(fields.contains_key("challenge"));
        assert_eq!(selector_fields.len(), 5);
        for field in ["native", "native_asset", "external", "role", "pay_atoms"] {
            assert!(selector_fields.contains_key(field));
        }
        let digest: Id = Sha256::digest(&wire).into();
        assert_eq!(request.digest().unwrap(), digest);
        assert_ne!(prior, Some(digest), "every request needs a fresh challenge");
        println!("{case} {} {}", wire.len(), hex::encode(digest));
        io::stdout().flush().unwrap();
        match case {
            "over-cap" => {
                connection
                    .write_all(&vec![0; SWAP_QUOTE_FIND_MAX_RESPONSE + 1])
                    .unwrap();
                continue;
            }
            "timeout" => {
                thread::sleep(SWAP_QUOTE_FIND_TIMEOUT + Duration::from_millis(150));
                continue;
            }
            "redirect" => {
                connection
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\n\r\n")
                    .unwrap();
                connection.shutdown(Shutdown::Write).unwrap();
                continue;
            }
            _ => {}
        }
        let issued_at = now();
        let response = SwapQuoteFindResponse {
            enrollment: config.enrollment.binding().unwrap(),
            request_digest: if case == "wrong-challenge" {
                prior.unwrap()
            } else {
                digest
            },
            issued_at,
            expires_at: issued_at + 20,
            acceptance: (case != "absent").then(|| config.offer.clone()),
        };
        let mut signed = if case == "extra-field" {
            let mut payload = serde_json::to_value(&response).unwrap();
            payload
                .as_object_mut()
                .unwrap()
                .insert("unsolicited".into(), true.into());
            let payload = serde_json::to_vec(&payload).unwrap();
            let mut frame = SWAP_QUOTE_FIND_RESPONSE_DOMAIN.to_vec();
            frame.extend((payload.len() as u32).to_be_bytes());
            frame.extend(payload);
            frame
        } else {
            response.signing_message().unwrap()
        };
        signed.extend(signer.sign(&signed).to_bytes());
        connection.write_all(&signed).unwrap();
        connection.shutdown(Shutdown::Write).unwrap();
        if case == "valid" {
            prior = Some(digest);
        }
    }
}

struct SourceProcess {
    process: Child,
    audit: BufReader<ChildStdout>,
}

impl SourceProcess {
    fn start(signer: &SigningKey, input: &SourceInput) -> Self {
        let mut process = Command::new(env::current_exe().unwrap())
            .arg("source")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let audit = BufReader::new(process.stdout.take().unwrap());
        let mut result = Self { process, audit };
        let mut pipe = result.process.stdin.take().unwrap();
        pipe.write_all(Zeroizing::new(signer.to_bytes()).as_ref())
            .unwrap();
        serde_json::to_writer(&mut pipe, input).unwrap();
        drop(pipe);
        let mut ready = String::new();
        result.audit.read_line(&mut ready).unwrap();
        assert_eq!(ready, "ready\n");
        result
    }

    fn finish(mut self) {
        let mut audit = String::new();
        self.audit.read_to_string(&mut audit).unwrap();
        assert!(self.process.wait().unwrap().success());
        let lines: Vec<_> = audit.lines().collect();
        assert_eq!(lines.len(), SOURCE_CASES.len());
        let mut request_digests = std::collections::BTreeSet::new();
        for (line, case) in lines.iter().zip(SOURCE_CASES) {
            let fields: Vec<_> = line.split_whitespace().collect();
            assert_eq!(fields[0], case);
            if case == "wrong-signer" {
                assert_eq!(fields, ["wrong-signer", "challenge-only"]);
            } else {
                assert_eq!(fields.len(), 3);
                assert!(fields[1].parse::<usize>().unwrap() <= SWAP_QUOTE_FIND_MAX_REQUEST);
                assert!(request_digests.insert(pin(fields[2])));
            }
            println!("wire case {line}");
        }
    }
}

impl Drop for SourceProcess {
    fn drop(&mut self) {
        if !matches!(self.process.try_wait(), Ok(Some(_))) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

fn fixed_quote(quote: &SwapQuote, amount: u128, external: FeeDenomination) -> &FixedSwapQuote {
    let SwapQuote::Fixed(quote) = quote else {
        panic!("private agreement must produce a fixed quote");
    };
    assert_eq!(quote.pay_atoms, amount.to_string());
    assert_eq!(quote.receive_atoms, NATIVE_ATOMS.to_string());
    assert_eq!(quote.availability, QuoteAvailability::Unverified);
    assert_eq!(quote.execution, QuoteExecution::Disabled);
    assert_eq!(quote.service_charge, FeeCost::Unknown);
    use FeePurpose::{Claim, Funding, Refund, Withdrawal};
    use Role::{ExternalContributor as External, NativeContributor as Native};
    let rows = [
        (Funding, Native, FeeDenomination::CecAtoms, "19"),
        (Claim, External, FeeDenomination::CecAtoms, "23"),
        (Refund, Native, FeeDenomination::CecAtoms, "31"),
        (Funding, External, external, "37"),
        (Claim, Native, external, "41"),
        (Refund, External, external, "43"),
        (
            Withdrawal,
            Native,
            external,
            if external == FeeDenomination::EthWei {
                "47"
            } else {
                "0"
            },
        ),
    ];
    for (fee, (purpose, payer, denomination, ceiling)) in quote.fees.iter().zip(rows) {
        assert_eq!(
            (fee.purpose, fee.payer, fee.denomination),
            (purpose, payer, denomination)
        );
        assert_eq!(fee.signed_ceiling_atoms, ceiling);
        let applicable = if ceiling == "0" {
            FeeCost::NotApplicable
        } else {
            FeeCost::Unknown
        };
        assert_eq!((fee.actual, fee.estimate), (applicable, applicable));
        assert_eq!(fee.separate_fee_funding, ceiling != "0");
        assert_eq!(
            fee.includes_refund_credit_withdrawal,
            purpose == Refund && denomination == FeeDenomination::EthWei,
        );
    }
    quote
}

fn run(root: &Path, host_namespace: u64) {
    let namespace = fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
    assert_ne!(namespace, host_namespace);
    assert_ne!(host_namespace, 0);
    assert!(
        fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .all(|line| line.split_once(':').unwrap().0.trim() == "lo")
    );
    assert!(root.is_absolute());
    dir(root);
    let owner = Owner::create(&root.join("selected"), "S08 protected Derived fixture");
    let unrelated = Owner::create(&root.join("unrelated"), "S08 foreign account fixture");
    let (view_wallet, view_session, view_network, view_account) = owner.open_with(true, false);
    view_network
        .publish_account_capabilities(
            &view_wallet,
            &view_network.token().unwrap(),
            &view_account,
            |view| assert_eq!(view.local_selection, LocalSelection::FixedReadOnly),
        )
        .unwrap();
    assert!(
        view_wallet
            .open_swap_quote_context(
                &view_session,
                &view_network,
                &view_account,
                &native_context(),
                owner.credential(),
            )
            .is_err()
    );
    assert!(view_wallet.close().unwrap().is_none());
    let (foreign_wallet, _, _, foreign_account) = unrelated.open();
    let accounts = owner.enroll(selected_evm());
    let (recovery, recovery_session, recovery_network, recovery_account) =
        owner.open_with(false, true);
    assert!(
        recovery
            .open_swap_quote_context(
                &recovery_session,
                &recovery_network,
                &recovery_account,
                &native_context(),
                owner.credential(),
            )
            .is_err()
    );
    assert!(recovery.close().unwrap().is_none());
    let (mut wallet, session, mut network, account) = owner.open();
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, owner.credential())
            .unwrap()
            .as_ref()
            == Some(&accounts)
    );
    let mut context = wallet
        .open_swap_quote_context(
            &session,
            &network,
            &account,
            &native_context(),
            owner.credential(),
        )
        .unwrap();
    let refund_key = context
        .selected_bitcoin_public_key(&wallet, &network, &account)
        .unwrap();
    let issued = now();
    let btc = bitcoin_offer(root, &accounts, refund_key, issued);
    let expired = bitcoin_offer(root, &accounts, refund_key, issued - 600);
    let eth = evm_offer(&accounts, issued);
    let protected_record = owner.directory.join("external-swap-custody-v1");
    assert!(protected_record.is_file());
    let protected_digest: Id = Sha256::digest(fs::read(&protected_record).unwrap()).into();
    let before = inventory(root);
    assert!(
        !owner
            .directory
            .join("account/keyring/current-head")
            .exists()
    );
    assert!(!owner.directory.join("external-swap-originals-v1").exists());

    assert!(matches!(
        context.prepare_find(
            &wallet,
            &network,
            &account,
            btc.selector.clone(),
            btc.policy.clone(),
            |_| panic!("unavailable source disclosed a query")
        ),
        Err(SwapQuoteReadError::SourceUnavailable)
    ));
    let review = context
        .preview_direct(
            &wallet,
            &network,
            &account,
            &btc.selector,
            &btc.policy,
            &btc.ad,
            None,
            None,
        )
        .unwrap();
    context
        .publish_preview(&wallet, &network, &account, &review, |quote| {
            let SwapQuote::Indicative(ad) = quote else {
                panic!("public ad alone rendered a complete quote")
            };
            assert!(ad.needs_private_terms);
            assert_eq!(ad.source, QuoteOrigin::DirectImport);
            assert_eq!(ad.pay_atoms, EXTERNAL_ATOMS.to_string());
            assert_eq!(ad.receive_atoms, NATIVE_ATOMS.to_string());
        })
        .unwrap();
    for (offer, amount, denomination) in [
        (&btc, EXTERNAL_ATOMS, FeeDenomination::BtcSatoshis),
        (&eth, ETH_ATOMS, FeeDenomination::EthWei),
    ] {
        let review = context
            .preview_direct(
                &wallet,
                &network,
                &account,
                &offer.selector,
                &offer.policy,
                &offer.ad,
                Some(&offer.private),
                None,
            )
            .unwrap();
        context
            .publish_preview(&wallet, &network, &account, &review, |quote| {
                let quote = fixed_quote(quote, amount, denomination);
                assert_eq!(quote.source, QuoteOrigin::DirectImport);
                println!(
                    "direct {denomination:?} advertisement {} terms {}",
                    hex::encode(quote.advertisement_digest),
                    hex::encode(quote.terms_digest)
                );
            })
            .unwrap();
    }
    let (revised_policy, revised) = btc.reprice.as_ref().unwrap();
    let original_agreement = Acceptance::from_json(&btc.private).unwrap();
    let revised_agreement = Acceptance::from_json(revised).unwrap();
    assert_eq!(revised_agreement.proposal.ad.to_json().unwrap(), btc.ad);
    assert_ne!(
        revised_agreement.verify().unwrap(),
        original_agreement.verify().unwrap()
    );
    assert!(matches!(
        context.preview_direct(
            &wallet,
            &network,
            &account,
            &btc.selector,
            &btc.policy,
            &btc.ad,
            Some(revised),
            None,
        ),
        Err(SwapQuoteReadError::Quote(SwapQuoteError::Offer)),
    ));
    let revised_review = context
        .preview_direct(
            &wallet,
            &network,
            &account,
            &btc.selector,
            revised_policy,
            &btc.ad,
            Some(revised),
            None,
        )
        .unwrap();
    context
        .publish_preview(&wallet, &network, &account, &revised_review, |quote| {
            let SwapQuote::Fixed(quote) = quote else {
                panic!("reviewed revision lost its full quote")
            };
            assert_eq!(quote.terms_digest, revised_agreement.verify().unwrap());
            assert_eq!(quote.pay_atoms, btc.selector.pay_atoms);
            assert_eq!(quote.fees[1].signed_ceiling_atoms, "24");
        })
        .unwrap();
    println!(
        "same advertisement changed signed claim ceiling 23 to 24 CEC atoms after fresh independent review PASS"
    );
    let mut wrong_amount = btc.selector.clone();
    wrong_amount.pay_atoms = (EXTERNAL_ATOMS + 1).to_string();
    let mut wrong_role = btc.selector.clone();
    wrong_role.role = Role::NativeContributor;
    let signer = signing_key();
    let mut wrong_context = btc.selector.clone();
    wrong_context.native.engine_genesis[0] ^= 1;
    let mut erc20 = eth.selector.clone();
    let PublicExternal::Evm { asset, .. } = &mut erc20.external else {
        unreachable!()
    };
    *asset = EvmAsset::Erc20 {
        token: [0x83; 20],
        code_hash: [0x84; 32],
        implementation: TokenImplementation::Direct {},
    };
    let mut changed_deployment = eth.selector.clone();
    let PublicExternal::Evm { escrow, .. } = &mut changed_deployment.external else {
        unreachable!()
    };
    escrow[0] ^= 1;
    for (offer, selector) in [
        (&btc, wrong_context),
        (&eth, erc20),
        (&eth, changed_deployment),
    ] {
        let mut ad = SignedAdvertisement::from_json(&offer.ad)
            .unwrap()
            .advertisement;
        ad.context = selector.native.clone();
        ad.external = selector.external.clone();
        ad.issuer = signer.verifying_key().to_bytes();
        let ad = SignedAdvertisement::create(ad, &signer, issued).unwrap();
        let policy = SwapQuotePolicy::new(
            selector.native.clone(),
            selector.native_asset,
            selector.external.clone(),
            selector.role,
            ad.digest().unwrap(),
            None,
        )
        .unwrap();
        assert!(matches!(
            context.preview_direct(
                &wallet,
                &network,
                &account,
                &selector,
                &policy,
                &ad.to_json().unwrap(),
                None,
                None,
            ),
            Err(SwapQuoteReadError::Quote(SwapQuoteError::Policy)),
        ));
    }
    println!(
        "independently signed changed native context, ERC20 and changed EVM deployment refused PASS"
    );
    let mut altered = Acceptance::from_json(&btc.private).unwrap();
    altered.signature[0] ^= 1;
    let altered = Zeroizing::new(serde_json::to_vec(&altered).unwrap());
    let mut changed_ad = SignedAdvertisement::from_json(&btc.ad).unwrap();
    changed_ad.advertisement.native_atoms += 1;
    let changed_ad = serde_json::to_vec(&changed_ad).unwrap();
    for (selector, ad, private, cancelled, route) in [
        (
            &btc.selector,
            changed_ad.as_slice(),
            btc.private.as_slice(),
            None,
            &account,
        ),
        (
            &btc.selector,
            btc.ad.as_slice(),
            altered.as_slice(),
            None,
            &account,
        ),
        (
            &btc.selector,
            btc.ad.as_slice(),
            eth.private.as_slice(),
            None,
            &account,
        ),
        (
            &wrong_amount,
            btc.ad.as_slice(),
            btc.private.as_slice(),
            None,
            &account,
        ),
        (
            &wrong_role,
            btc.ad.as_slice(),
            btc.private.as_slice(),
            None,
            &account,
        ),
        (
            &btc.selector,
            btc.ad.as_slice(),
            btc.private.as_slice(),
            Some(btc.cancellation.as_slice()),
            &account,
        ),
        (
            &btc.selector,
            btc.ad.as_slice(),
            btc.private.as_slice(),
            None,
            &foreign_account,
        ),
    ] {
        assert!(
            context
                .preview_direct(
                    &wallet,
                    &network,
                    route,
                    selector,
                    &btc.policy,
                    ad,
                    Some(private),
                    cancelled
                )
                .is_err()
        );
    }
    assert!(
        context
            .preview_direct(
                &wallet,
                &network,
                &account,
                &expired.selector,
                &expired.policy,
                &expired.ad,
                Some(&expired.private),
                None
            )
            .is_err()
    );
    println!("direct BTC and local ETH fixed quote, public ad, expiry and trust refusals PASS");

    let selection = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let endpoint = selection.local_addr().unwrap();
    drop(selection);
    let source_key = signing_key();
    let enrollment = SwapQuoteSourceEnrollment {
        endpoint,
        signer: source_key.verifying_key().to_bytes(),
        native: btc.selector.native.clone(),
        native_asset: btc.selector.native_asset,
        external: btc.selector.external.clone(),
        role: btc.selector.role,
        not_before: issued - 1,
        expires_at: issued + 300,
    };
    let endorsement = source_key
        .sign(&enrollment.signing_message().unwrap())
        .to_bytes();
    let mut private_endpoint = enrollment.clone();
    private_endpoint
        .endpoint
        .set_ip(Ipv4Addr::new(10, 0, 0, 2).into());
    assert!(matches!(
        LocalSwapQuoteSource::install(private_endpoint, endorsement, host_namespace),
        Err(SwapQuoteSourceError::InvalidEnrollment),
    ));
    let mut wrong_endpoint = enrollment.clone();
    wrong_endpoint
        .endpoint
        .set_port(if endpoint.port() == 9 { 10 } else { 9 });
    assert!(LocalSwapQuoteSource::install(wrong_endpoint, endorsement, host_namespace).is_err());
    assert!(LocalSwapQuoteSource::install(enrollment.clone(), endorsement, namespace).is_err());
    let source =
        LocalSwapQuoteSource::install(enrollment.clone(), endorsement, host_namespace).unwrap();
    let binding = source.binding();
    context
        .set_local_source(&wallet, &network, &account, Some(source))
        .unwrap();
    assert!(
        context
            .prepare_find(
                &wallet,
                &network,
                &account,
                eth.selector.clone(),
                eth.policy.clone(),
                |_| panic!("unsupported pair reached approval")
            )
            .is_err()
    );
    let disclose = |details: &cec_wallet::native_swap_quote_source::SwapQuoteSourceDisclosure| {
        assert_eq!(details.endpoint, endpoint);
        assert_eq!(details.signer, enrollment.signer);
        assert_eq!(details.enrollment, binding);
        assert_eq!(details.selector, btc.selector);
        assert_eq!(
            details.outbound_fields,
            [
                "selector.native",
                "selector.native_asset",
                "selector.external",
                "selector.role",
                "selector.pay_atoms",
                "challenge",
            ]
        );
        assert_eq!(details.timeout, SWAP_QUOTE_FIND_TIMEOUT);
        assert!(details.retention.contains("keeps no source logs"));
    };
    // There is no listener yet. A disclosure and cancellation must succeed
    // without connecting even when the source is currently offline.
    let cancelled = context
        .prepare_find(
            &wallet,
            &network,
            &account,
            btc.selector.clone(),
            btc.policy.clone(),
            disclose,
        )
        .unwrap();
    context.cancel_review(&wallet, &network, &account).unwrap();
    assert!(matches!(
        context.approve_find(&wallet, &network, &account, cancelled),
        Err(SwapQuoteReadError::InvalidReview)
    ));
    let process = SourceProcess::start(
        &source_key,
        &SourceInput {
            enrollment: enrollment.clone(),
            selector: btc.selector.clone(),
            offer: Acceptance::from_json(&btc.private).unwrap(),
        },
    );
    drop(source_key);
    println!(
        "selected source {} signer {} enrollment {}",
        endpoint,
        hex::encode(enrollment.signer),
        hex::encode(binding),
    );
    for case in SOURCE_CASES {
        let review = context
            .prepare_find(
                &wallet,
                &network,
                &account,
                btc.selector.clone(),
                btc.policy.clone(),
                disclose,
            )
            .unwrap();
        let reply = context.approve_find(&wallet, &network, &account, review);
        match case {
            "valid" => {
                let review = reply.unwrap().unwrap();
                context
                    .publish_preview(&wallet, &network, &account, &review, |quote| {
                        let fixed =
                            fixed_quote(quote, EXTERNAL_ATOMS, FeeDenomination::BtcSatoshis);
                        assert!(matches!(
                            &fixed.source,
                            QuoteOrigin::LocalFixture {
                                endpoint: selected, signer, enrollment: bound, reply_expires_at, ..
                            } if *selected == endpoint && *signer == enrollment.signer
                                && *bound == binding && *reply_expires_at > now()
                                && quote.valid_until() <= *reply_expires_at,
                        ));
                    })
                    .unwrap();
            }
            "absent" => assert!(reply.unwrap().is_none()),
            "timeout" => assert!(matches!(
                reply,
                Err(SwapQuoteReadError::Source(
                    SwapQuoteSourceError::Unavailable
                ))
            )),
            "over-cap" => assert!(matches!(
                reply,
                Err(SwapQuoteReadError::Source(
                    SwapQuoteSourceError::InvalidResponse
                )),
            )),
            _ => assert!(reply.is_err(), "malformed source reply rendered a quote"),
        }
    }
    process.finish();
    assert_eq!(inventory(root), before);
    println!(
        "explicit loopback lookup, challenge-only wrong peer, replay, extra field, redirect, response cap, timeout and absence PASS"
    );

    let short = bitcoin_offer(root, &accounts, refund_key, now() - 296);
    let visibly_current = context
        .preview_direct(
            &wallet,
            &network,
            &account,
            &short.selector,
            &short.policy,
            &short.ad,
            Some(&short.private),
            None,
        )
        .unwrap();
    let expiry = context
        .publish_preview(
            &wallet,
            &network,
            &account,
            &visibly_current,
            SwapQuote::valid_until,
        )
        .unwrap();
    let remaining = expiry.saturating_sub(now());
    assert!(remaining <= 4);
    thread::sleep(Duration::from_secs(remaining));
    assert!(matches!(
        context.publish_preview(&wallet, &network, &account, &visibly_current, |_| panic!(
            "expired review published"
        ),),
        Err(SwapQuoteReadError::InvalidReview),
    ));
    assert_eq!(inventory(root), before);
    println!("visible quote expired and its original review refused PASS");

    let stale = context
        .preview_direct(
            &wallet,
            &network,
            &account,
            &btc.selector,
            &btc.policy,
            &btc.ad,
            Some(&btc.private),
            None,
        )
        .unwrap();
    let assert_stale = |context: &cec_wallet::native_session::NativeSwapQuoteContext,
                        wallet: &NativeWallet,
                        network: &NativeNetwork| {
        assert!(
            context
                .publish_preview(wallet, network, &account, &stale, |_| panic!(
                    "revoked quote published"
                ))
                .is_err()
        );
    };
    network.select(random(), B.network).unwrap();
    network.select(random(), A.network).unwrap();
    assert_stale(&context, &wallet, &network);
    let context = wallet
        .open_swap_quote_context(
            &session,
            &network,
            &account,
            &native_context(),
            owner.credential(),
        )
        .unwrap();
    network.set_hide_amounts(random(), true).unwrap();
    assert!(
        wallet
            .open_swap_quote_context(
                &session,
                &network,
                &account,
                &native_context(),
                owner.credential()
            )
            .is_err()
    );
    network.set_hide_amounts(random(), false).unwrap();
    assert!(
        context
            .selected_bitcoin_public_key(&wallet, &network, &account)
            .is_err()
    );
    let context = wallet
        .open_swap_quote_context(
            &session,
            &network,
            &account,
            &native_context(),
            owner.credential(),
        )
        .unwrap();
    drop(
        wallet
            .open_copy_records(&session, owner.credential())
            .unwrap(),
    );
    assert!(
        context
            .selected_bitcoin_public_key(&wallet, &network, &account)
            .is_err()
    );
    assert!(wallet.close().unwrap().is_none());
    let (mut wallet, session, network, account) = owner.open();
    let mut context = wallet
        .open_swap_quote_context(
            &session,
            &network,
            &account,
            &native_context(),
            owner.credential(),
        )
        .unwrap();
    assert!(matches!(
        context.prepare_find(
            &wallet,
            &network,
            &account,
            btc.selector.clone(),
            btc.policy.clone(),
            |_| panic!("source persisted through close")
        ),
        Err(SwapQuoteReadError::SourceUnavailable)
    ));
    let review = context
        .preview_direct(
            &wallet,
            &network,
            &account,
            &btc.selector,
            &btc.policy,
            &btc.ad,
            Some(&btc.private),
            None,
        )
        .unwrap();
    assert!(wallet.lock().unwrap().is_none());
    assert!(
        context
            .publish_preview(&wallet, &network, &account, &review, |_| panic!(
                "locked quote published"
            ))
            .is_err()
    );
    assert!(wallet.close().unwrap().is_none());
    assert!(foreign_wallet.close().unwrap().is_none());
    let current_digest: Id = Sha256::digest(fs::read(protected_record).unwrap()).into();
    assert_eq!(current_digest, protected_digest);
    assert!(
        !owner
            .directory
            .join("account/keyring/current-head")
            .exists()
    );
    assert!(!owner.directory.join("external-swap-originals-v1").exists());
    println!(
        "fixed read-only, same-owner recovery-only, A/B/A, Hide Amounts, changed CURRENT and Lock PASS"
    );
    println!(
        "passive fixture inventory identical with {} entries",
        before.len()
    );
    println!(
        "protected external custody SHA-256 {}",
        hex::encode(protected_digest)
    );
}

fn main() {
    let args: Vec<_> = env::args_os().collect();
    match args.get(1).and_then(|arg| arg.to_str()) {
        Some("source") if args.len() == 2 => source_process(),
        Some("host") if args.len() == 4 => {
            run(
                Path::new(&args[2]),
                args[3].to_str().unwrap().parse().unwrap(),
            );
        }
        _ => panic!("usage: native_swap_quote_handoff host ABSENT_FIXTURE_DIR HOST_NETNS_INODE"),
    }
}
