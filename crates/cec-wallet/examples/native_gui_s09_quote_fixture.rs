//! Disposable quote material and responder for the isolated GUI S09 run.
//! This process has no wallet factors, monetary signers, or chain RPC clients.
use cec_core::pndr_swaps_s09_binding::GUI_S09_ROOT;
use cec_swap_base::nam as evm;
use cec_swap_btc::{Escrow, bitcoin::PublicKey, nam::SelectedLocalPolicy as BitcoinPolicy};
use cec_swap_core::{
    nam_offer::{
        Acceptance, Advertisement, AdvertisementFormat, BitcoinFamily, MAX_PRIVATE_ENVELOPE,
        Proposal, PublicExternal, SignedAdvertisement,
    },
    nam_terms::{
        Beneficiaries, EvmAsset, ExpectedTerms, External, ExternalDestination, ExternalFee, Fees,
        Format, NativeFee, Protocol, Role, Terms, Timing,
    },
};
use cec_wallet::{
    native_session::PreFundSwapPolicy,
    native_swap_quote::{FixedQuoteExpectation, SwapQuotePolicy},
    native_swap_quote_source::{
        LocalSwapQuoteSource, SWAP_QUOTE_FIND_MAX_REPLY_LIFETIME, SWAP_QUOTE_FIND_MAX_REQUEST,
        SWAP_QUOTE_FIND_TIMEOUT, SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN, SwapQuoteFindRequest,
        SwapQuoteFindResponse, SwapQuoteSelector, SwapQuoteSourceEnrollment,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Id = [u8; 32];

const ETH_ATOMS: u128 = 100_000_000_000_000_001;
const ETH_NATIVE_ATOMS: u64 = 1_234_567;

#[derive(Deserialize)]
struct Actor {
    owner: Id,
    evm_address: [u8; 20],
    pubkey: PublicKey,
}

#[derive(Deserialize)]
struct Accounts {
    actors: Actors,
}

#[derive(Deserialize)]
struct Actors {
    bob: Actor,
    carol: Actor,
}

#[derive(Deserialize)]
struct SelectedBitcoin {
    policy: BitcoinPolicy,
}

#[derive(Serialize)]
struct Pin {
    path: PathBuf,
    sha256_hex: String,
}

#[derive(Serialize)]
struct Route {
    id: &'static str,
    terms: Pin,
    advertisement: Pin,
    acceptance: Pin,
    own_identity_hex: String,
    advertisement_digest_hex: String,
    eth_policy: Option<Pin>,
    btc_policy: Option<Pin>,
}

#[derive(Serialize)]
struct EnrolledSource {
    enrollment: SwapQuoteSourceEnrollment,
    signature_hex: String,
}

#[derive(Serialize)]
struct Material {
    quote_routes: [Route; 3],
    quote_source: EnrolledSource,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn random() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&Zeroizing::new(random()))
}

fn read_selected(path: &Path, directory: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if !path.starts_with(directory) || path.canonicalize()? != path || !path.is_file() {
        return Err("quote input must be a regular file in the selected fixture".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_PRIVATE_ENVELOPE + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PRIVATE_ENVELOPE {
        return Err("quote fixture input exceeds native envelope limit".into());
    }
    Ok(bytes)
}

fn write_selected(path: PathBuf, bytes: &[u8]) -> Result<Pin> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(Pin {
        path,
        sha256_hex: hex::encode(Sha256::digest(bytes)),
    })
}

fn publish_ready(staged: &Path, ready: &Path) -> Result<()> {
    let staged = CString::new(staged.as_os_str().as_encoded_bytes())?;
    let ready = CString::new(ready.as_os_str().as_encoded_bytes())?;
    // Absolute paths live through this call. The private fixture requires a
    // single link and keeps any previously published selection intact.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            staged.as_ptr(),
            libc::AT_FDCWD,
            ready.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn eth_policy() -> Result<evm::SelectedLocalPolicy> {
    // Immutable public genesis and runtime-code pins of the retained S07
    // diagnostic-10 deployment, also used by the S08 native quote handoff.
    // The current GUI setup enrolls fresh keys under this same quote-only identity.
    let genesis = hex::decode("c1767e17811d88d7b2e9174dd188d46f9e0e67c390ec5c9fe38a05e65c805391")?;
    let escrow_code_hash =
        hex::decode("f8031e007df6580a0bae2a04626349f52d41a1b2ded95b428cb4b6bfae1cd07d")?;
    Ok(evm::SelectedLocalPolicy {
        route: evm::LocalRoute::NativeEth,
        genesis: genesis
            .try_into()
            .map_err(|_| "invalid selected ETH genesis")?,
        token: [0; 20],
        token_code_hash: [0; 32],
        escrow: [0x82; 20],
        escrow_code_hash: escrow_code_hash
            .try_into()
            .map_err(|_| "invalid selected ETH code hash")?,
        maximum_head_age: 60,
        maximum_ancestry: 128,
    })
}

fn timing(expires_at: u64) -> Timing {
    Timing {
        quote_expiry: expires_at,
        last_new_exposure: expires_at,
        native_refund: expires_at + 10_000,
        external_refund: expires_at + 1_000,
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
    }
}

fn make_quote(
    directory: &Path,
    id: &'static str,
    now: u64,
    btc_context: &Terms,
    role: Role,
    actors: &Actors,
    mut policy: PreFundSwapPolicy,
) -> Result<Route> {
    let issuer = signing_key();
    let peer = signing_key();
    let issuer_role = match role {
        Role::NativeContributor => Role::ExternalContributor,
        Role::ExternalContributor => Role::NativeContributor,
    };
    let (native, external) = match role {
        Role::NativeContributor => (&actors.bob, &actors.carol),
        Role::ExternalContributor => (&actors.carol, &actors.bob),
    };
    let (native_identity, external_identity) = match role {
        Role::NativeContributor => (peer.verifying_key(), issuer.verifying_key()),
        Role::ExternalContributor => (issuer.verifying_key(), peer.verifying_key()),
    };
    let hashlock: Id = Sha256::digest(&Zeroizing::new(random())[..]).into();
    let timing = timing(btc_context.timing.quote_expiry);
    let mut terms = btc_context.clone();
    let public = match &mut policy {
        PreFundSwapPolicy::Evm { policy, .. } => {
            let identity = policy.eth_identity();
            let asset = EvmAsset::NativeCoin {};
            let public = PublicExternal::Evm {
                chain_id: identity.chain,
                genesis: identity.genesis,
                asset: asset.clone(),
                escrow: identity.escrow,
                escrow_code_hash: identity.escrow_code_hash,
                template: policy.selected_template(),
            };
            terms.native_atoms = ETH_NATIVE_ATOMS;
            terms.external_atoms = ETH_ATOMS;
            terms.external_minimum = ETH_ATOMS;
            terms.external = External::Evm {
                chain_id: identity.chain,
                genesis: identity.genesis,
                asset,
                escrow: identity.escrow,
                escrow_code_hash: identity.escrow_code_hash,
                template: policy.selected_template(),
            };
            terms.beneficiaries.external_claim =
                ExternalDestination::EvmAddress(native.evm_address);
            terms.beneficiaries.external_refund =
                ExternalDestination::EvmAddress(external.evm_address);
            let native_fee = |payer, ceiling| NativeFee { ceiling, payer };
            let external_fee = |payer, ceiling| ExternalFee { ceiling, payer };
            terms.fees = Fees {
                native_funding: native_fee(Role::NativeContributor, 19),
                native_claim: native_fee(Role::ExternalContributor, 23),
                native_refund: native_fee(Role::NativeContributor, 31),
                external_funding: external_fee(Role::ExternalContributor, 37),
                external_claim: external_fee(Role::NativeContributor, 41),
                external_refund: external_fee(Role::ExternalContributor, 43),
                external_withdrawal: external_fee(Role::NativeContributor, 47),
            };
            terms.execution_policy = policy.selected_execution_digest();
            terms.finality_policy = policy.selected_finality_digest();
            terms.asset_behavior_policy = policy.selected_asset_behavior_digest();
            public
        }
        PreFundSwapPolicy::Bitcoin(policy) => {
            let External::Bitcoin { genesis, .. } = btc_context.external else {
                return Err("expected regtest quote context".into());
            };
            policy.escrow = Escrow {
                hash: hashlock,
                claim_key: native.pubkey,
                refund_key: external.pubkey,
                expiry: timing.external_refund.try_into()?,
            };
            terms.external = External::Bitcoin {
                genesis,
                script_template: policy.script_template()?,
            };
            terms.beneficiaries.external_claim =
                ExternalDestination::BitcoinScript(policy.claim_script()?.into_bytes());
            terms.beneficiaries.external_refund =
                ExternalDestination::BitcoinScript(policy.refund_script()?.into_bytes());
            terms.execution_policy = policy.execution_digest();
            terms.finality_policy = policy.finality_digest();
            terms.asset_behavior_policy = BitcoinPolicy::asset_behavior_digest();
            PublicExternal::Bitcoin {
                genesis,
                protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
            }
        }
    };
    terms.format = Format::V1;
    terms.protocol = Protocol::WholeSha256Htlc;
    terms.native_identity = native_identity.to_bytes();
    terms.external_identity = external_identity.to_bytes();
    terms.beneficiaries = Beneficiaries {
        native_claim: external.owner,
        native_refund: native.owner,
        external_claim: terms.beneficiaries.external_claim,
        external_refund: terms.beneficiaries.external_refund,
    };
    terms.timing = timing;
    terms.hashlock = hashlock;
    terms.nonce = random();
    let issuer_identity = issuer.verifying_key().to_bytes();
    let own_identity = peer.verifying_key().to_bytes();
    let advertisement = SignedAdvertisement::create(
        Advertisement {
            format: AdvertisementFormat::V2,
            offer_id: random(),
            issuer: issuer_identity,
            context: terms.context.clone(),
            native_asset: terms.native_asset,
            external: public.clone(),
            issuer_role,
            native_atoms: terms.native_atoms,
            external_atoms: terms.external_atoms,
            expires_at: terms.timing.quote_expiry,
        },
        &issuer,
        now,
    )?;
    let advertisement_digest = advertisement.digest()?;
    let expected_issuer = ExpectedTerms::new(&terms, issuer_role, issuer_identity)?;
    let expected_peer = ExpectedTerms::new(&terms, role, own_identity)?;
    SwapQuotePolicy::new(
        terms.context.clone(),
        terms.native_asset,
        public,
        role,
        advertisement_digest,
        Some(FixedQuoteExpectation::new(
            &terms,
            role,
            own_identity,
            policy.clone(),
        )?),
    )?;
    let proposal = Proposal::create(
        advertisement.clone(),
        random(),
        terms.clone(),
        &issuer,
        &expected_issuer,
        now,
    )?;
    let acceptance = proposal.accept(&peer, &expected_peer, now)?;
    acceptance.verify_expected(&expected_peer, now)?;

    let file = |suffix| directory.join(format!("{id}-{suffix}.json"));
    let policy_pin = write_selected(file("policy"), &serde_json::to_vec(&policy)?)?;
    let (eth_policy, btc_policy) = match policy {
        PreFundSwapPolicy::Evm { .. } => (Some(policy_pin), None),
        PreFundSwapPolicy::Bitcoin(_) => (None, Some(policy_pin)),
    };
    Ok(Route {
        id,
        terms: write_selected(file("terms"), &Zeroizing::new(serde_json::to_vec(&terms)?))?,
        advertisement: write_selected(file("advertisement"), &advertisement.to_json()?)?,
        acceptance: write_selected(file("acceptance"), &Zeroizing::new(acceptance.to_json()?))?,
        own_identity_hex: hex::encode(own_identity),
        advertisement_digest_hex: hex::encode(advertisement_digest),
        eth_policy,
        btc_policy,
    })
}

fn respond(
    mut stream: TcpStream,
    source: &SwapQuoteSourceEnrollment,
    key: &SigningKey,
    selector: &SwapQuoteSelector,
    acceptance: Option<&Acceptance>,
) -> Result<()> {
    if !stream.peer_addr()?.ip().is_loopback() || stream.local_addr()? != source.endpoint {
        return Err("wrong quote connection".into());
    }
    stream.set_read_timeout(Some(SWAP_QUOTE_FIND_TIMEOUT))?;
    stream.set_write_timeout(Some(SWAP_QUOTE_FIND_TIMEOUT))?;
    let mut preface = [0; SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN.len() + 32];
    stream.read_exact(&mut preface)?;
    let challenge: Id = preface
        .strip_prefix(SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN)
        .ok_or("invalid quote challenge")?
        .try_into()?;
    stream.write_all(&key.sign(&source.proof_message(challenge)?).to_bytes())?;
    let mut wire = Vec::new();
    (&mut stream)
        .take((SWAP_QUOTE_FIND_MAX_REQUEST + 1) as u64)
        .read_to_end(&mut wire)?;
    let request = SwapQuoteFindRequest::decode(&wire)?;
    if request.challenge != challenge
        || request.selector.native != selector.native
        || request.selector.native_asset != selector.native_asset
        || request.selector.external != selector.external
        || request.selector.role != selector.role
    {
        return Err("quote request does not match the source enrollment".into());
    }
    let issued_at = now()?;
    let expires_at = source
        .expires_at
        .min(issued_at + SWAP_QUOTE_FIND_MAX_REPLY_LIFETIME);
    if issued_at < source.not_before || expires_at <= issued_at {
        return Err("quote source has expired".into());
    }
    let response = SwapQuoteFindResponse {
        enrollment: source.binding()?,
        request_digest: request.digest()?,
        issued_at,
        expires_at,
        acceptance: acceptance
            .filter(|_| request.selector == *selector)
            .cloned(),
    };
    let message = Zeroizing::new(response.signing_message()?);
    stream.write_all(&message)?;
    stream.write_all(&key.sign(&message).to_bytes())?;
    stream.shutdown(Shutdown::Write)?;
    Ok(())
}

fn serve(
    listener: TcpListener,
    source: SwapQuoteSourceEnrollment,
    signer: SigningKey,
    selector: SwapQuoteSelector,
    acceptance: Acceptance,
) -> Result<()> {
    let mut available = true;
    let mut control = io::stdin().lock();
    let mut fds = [
        libc::pollfd {
            fd: control.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // Both descriptors stay live and uniquely read by this process.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if fds[0].revents != 0 {
            let mut command = String::new();
            if control.read_line(&mut command)? == 0 {
                return Ok(());
            }
            match command.trim_end() {
                "available" => available = true,
                "unavailable" => available = false,
                "stop" => return Ok(()),
                _ => return Err("unknown quote fixture control command".into()),
            }
            println!("{}", command.trim_end());
            io::stdout().flush()?;
        }
        if fds[1].revents != 0 {
            let (stream, _) = listener.accept()?;
            // Invalid or cancelled requests affect this connection only. No
            // request, selector or signed agreement is logged by the source.
            let offered = available.then_some(&acceptance);
            let _ = respond(stream, &source, &signer, &selector, offered);
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [desktop, btc_terms, btc_acceptance, accounts, host_namespace] = args.as_slice() else {
        return Err("usage: native_gui_s09_quote_fixture DESKTOP BTC_TERMS BTC_ACCEPTANCE ACCOUNTS HOST_NETWORK_NAMESPACE".into());
    };
    let root = Path::new(GUI_S09_ROOT);
    let directory = Path::new(desktop);
    if directory != root.join("desktop") || directory.canonicalize()? != directory {
        return Err("quote fixture requires the selected new desktop directory".into());
    }
    let host_namespace: u64 = host_namespace
        .to_str()
        .ok_or("invalid host namespace")?
        .parse()?;
    let terms: Terms = serde_json::from_slice(&read_selected(Path::new(btc_terms), directory)?)?;
    let acceptance = Acceptance::from_json(&read_selected(Path::new(btc_acceptance), directory)?)?;
    let accounts: Accounts = serde_json::from_slice(&read_selected(Path::new(accounts), root)?)?;
    let bitcoin: SelectedBitcoin = serde_json::from_slice(&read_selected(
        &root.join("w21-s09-bitcoin-policy.json"),
        root,
    )?)?;
    if acceptance.agreement.offer.terms != terms
        || terms.beneficiaries.native_claim != accounts.actors.bob.owner
        || terms.beneficiaries.native_refund != accounts.actors.carol.owner
        || bitcoin.policy.escrow.claim_key != accounts.actors.carol.pubkey
        || bitcoin.policy.escrow.refund_key != accounts.actors.bob.pubkey
        || accounts.actors.bob.evm_address == accounts.actors.carol.evm_address
    {
        return Err("BTC quote differs from the separately selected terms and owners".into());
    }
    let issued_at = now()?;
    let role = Role::ExternalContributor;
    let expected = ExpectedTerms::new(&terms, role, terms.external_identity)?;
    let External::Bitcoin { genesis, .. } = terms.external else {
        return Err("only the selected BTC quote may be served".into());
    };
    let external = PublicExternal::Bitcoin {
        genesis,
        protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
    };
    acceptance.verify_expected(&expected, issued_at)?;
    FixedQuoteExpectation::new(
        &terms,
        role,
        terms.external_identity,
        PreFundSwapPolicy::Bitcoin(bitcoin.policy.clone()),
    )?;
    let selector = SwapQuoteSelector {
        native: terms.context.clone(),
        native_asset: terms.native_asset,
        external,
        role,
        pay_atoms: terms.external_atoms.to_string(),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let signer = signing_key();
    let enrollment = SwapQuoteSourceEnrollment {
        endpoint: listener.local_addr()?,
        signer: signer.verifying_key().to_bytes(),
        native: selector.native.clone(),
        native_asset: selector.native_asset,
        external: selector.external.clone(),
        role,
        not_before: issued_at,
        expires_at: terms.timing.quote_expiry,
    };
    let signature = signer.sign(&enrollment.signing_message()?).to_bytes();
    // The same native validator used by the app refuses the host namespace,
    // other interfaces, expired enrollment and invalid source identity.
    LocalSwapQuoteSource::install(enrollment.clone(), signature, host_namespace)?;

    let output = directory.join(format!("quotes-{}", hex::encode(enrollment.binding()?)));
    fs::DirBuilder::new().mode(0o700).create(&output)?;
    let evm = PreFundSwapPolicy::Evm {
        policy: eth_policy()?,
        emergency_reserve: 10u128.pow(16),
    };
    let quote_routes = [
        make_quote(
            &output,
            "btc_native",
            issued_at,
            &terms,
            Role::NativeContributor,
            &accounts.actors,
            PreFundSwapPolicy::Bitcoin(bitcoin.policy),
        )?,
        make_quote(
            &output,
            "eth_external",
            issued_at,
            &terms,
            Role::ExternalContributor,
            &accounts.actors,
            evm.clone(),
        )?,
        make_quote(
            &output,
            "eth_native",
            issued_at,
            &terms,
            Role::NativeContributor,
            &accounts.actors,
            evm,
        )?,
    ];
    let material = Material {
        quote_routes,
        quote_source: EnrolledSource {
            enrollment: enrollment.clone(),
            signature_hex: hex::encode(signature),
        },
    };
    let staged = write_selected(
        output.join("quote-material.json"),
        &serde_json::to_vec(&material)?,
    )?;
    publish_ready(&staged.path, &directory.join("quote-material.json"))?;
    println!("ready");
    io::stdout().flush()?;
    serve(listener, enrollment, signer, selector, acceptance)
}

fn main() -> Result<()> {
    run()
}
