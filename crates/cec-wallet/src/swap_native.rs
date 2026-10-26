//! Native half of BTC/Base pair adapters. Every observation comes from the
//! wallet's protected replay; transport acknowledgements never grant finality.
use cec_core::swap::Control;
use cec_crypto::swap::{SwapBranch, VerifiedSwapLock};
use cec_swap_core::{
    Error, Result, Secret,
    adapter::*,
    terms::{Agreement, Role},
};
use sha2::{Digest, Sha256};

/// Binds public evidence to the exact authenticated native cursor, consensus time,
/// branch bytes and verified recipient readiness. No private note or witness leaves
/// the wallet. A seconds-only legacy observation cannot supply this object.
pub(crate) fn native_public_evidence(
    state: LegState,
    cursor: Cursor,
    consensus_time: cec_core::block_context::ConsensusTime,
    branches: [[u8; 32]; 2],
    recipient_spendable: bool,
    observed_at: u64,
) -> Result<cec_swap_core::public_policy::CecVerifiedEvidence> {
    use cec_swap_core::public_policy::{CecVerifiedEvidence, NativeTime};
    let time = NativeTime {
        seconds: u64::try_from(consensus_time.seconds).map_err(|_| Error::Observation)?,
        nanoseconds: consensus_time.nanos,
    };
    time.validate()?;
    if cursor.native_time != time.seconds {
        return Err(Error::Observation);
    }
    let encoded = serde_json::to_vec(&(
        &state,
        &cursor,
        time,
        branches,
        recipient_spendable,
        observed_at,
    ))
    .map_err(|_| Error::Observation)?;
    let mut binding = Sha256::new();
    binding.update(b"cec-native-public-observation-v2\0");
    binding.update(encoded);
    Ok(CecVerifiedEvidence {
        cursor,
        time,
        state,
        observed_at,
        branches,
        recipient_spendable,
        evidence_ref: binding.finalize().into(),
    })
}

/// Read-only recognition binds the retained control's canonical bytes and its
/// original locator. The caller must independently authenticate native finality.
pub(crate) fn completed_control_binding(
    a: &Agreement,
    e: &PreparedEffect,
    lock: &[u8],
    id: [u8; 32],
) -> Result<()> {
    if e.agreement_digest != a.digest()?
        || e.adapter_version != 1
        || e.signer.scheme != SignerScheme::CecNative
        || e.replacement_of.is_some()
        || e.payload_digest != <[u8; 32]>::from(Sha256::digest(&e.payload))
    {
        return Err(Error::Terms);
    }
    let (control, fee) = match e.action {
        Action::FundCec => (
            Control::Seal {
                lock: lock.to_vec(),
            },
            u128::from(a.fees.cec_native_fee),
        ),
        Action::ClaimCec => {
            let secret: [u8; 32] = e
                .payload
                .get(e.payload.len().checked_sub(32).ok_or(Error::Terms)?..)
                .ok_or(Error::Terms)?
                .try_into()
                .map_err(|_| Error::Terms)?;
            if cec_crypto::swap::secret_hash(&secret) != a.hashlock {
                return Err(Error::Terms);
            }
            (
                Control::Claim {
                    lock_id: id,
                    secret,
                },
                0,
            )
        }
        Action::RefundCec => (Control::Refund { lock_id: id }, 0),
        _ => return Err(Error::Network),
    };
    if e.fee != fee || control.encode_entry().map_err(|_| Error::Terms)? != e.payload {
        return Err(Error::Terms);
    }
    Ok(())
}
pub(crate) fn completed_native_locator(
    a: &Agreement,
    e: &PreparedEffect,
    lock: &[u8],
    observed: &LegState,
) -> Result<Option<[u8; 32]>> {
    let (locator, assurance) = match (e.action, observed) {
        (Action::FundCec, LegState::Funded(f)) => {
            if lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
                return Err(Error::Terms);
            }
            let start = lock.len() - 2 * cec_crypto::GENESIS_BYTES;
            let branches = [
                <[u8; 32]>::from(Sha256::digest(
                    &lock[start..start + cec_crypto::GENESIS_BYTES],
                )),
                <[u8; 32]>::from(Sha256::digest(&lock[start + cec_crypto::GENESIS_BYTES..])),
            ];
            if f.agreement_digest != a.digest()? || f.cec_branches != Some(branches) {
                return Err(Error::Observation);
            }
            (&f.locator, &f.assurance)
        }
        (Action::FundCec | Action::ClaimCec, LegState::Claimed { locator, assurance })
        | (Action::FundCec | Action::RefundCec, LegState::Refunded { locator, assurance }) => {
            (locator, assurance)
        }
        _ => return Ok(None),
    };
    if *assurance != Assurance::CanonicalFinalized {
        return Ok(None);
    }
    Ok(Some(
        locator
            .as_slice()
            .try_into()
            .map_err(|_| Error::Observation)?,
    ))
}

#[cfg(test)]
fn post_native_guarded(
    address: std::net::SocketAddr,
    request: &cec_api::Request,
    mut guard: impl FnMut() -> Result<()>,
) -> Result<()> {
    let refusal = std::cell::RefCell::new(None);
    let response = cec_api::http::post_blocking_guarded(
        address,
        request,
        64 * 1024 * 1024,
        std::time::Duration::from_secs(90),
        || {
            guard().map_err(|error| {
                refusal.replace(Some(error));
                cec_api::Code::RecoveryGuarded
            })
        },
    );
    if let Some(error) = refusal.into_inner() {
        return Err(error);
    }
    response
        .map_err(|_| Error::Adapter)?
        .into_result()
        .map_err(|_| Error::Adapter)?;
    Ok(())
}

/// Shared by the current indexed wallet and actor frontend. Verification of
/// native proofs/root membership must precede this exact signed-terms check.
pub fn validate_agreement_native_terms(
    lock: &VerifiedSwapLock,
    a: &Agreement,
    salt: &Secret,
) -> Result<()> {
    a.validate()?;
    let t = lock.terms();
    if a.native_suite != 1
        || t.context.network_id != a.cec_network
        || t.context.config_hash != a.cec_configuration
        || t.context.profile_id != a.native_profile
        || t.genesis_hash != a.cec_genesis
        || t.secret_hash != a.hashlock
        || t.nonce != a.nonce
        || t.expiry_unix_seconds != a.cec_expiry
        || t.context.fee != a.fees.cec_native_fee
        || t.private_terms_commitment != a.private_commitment(salt)?
        || t.activation_cutoff_unix_seconds != a.cec_activation_cutoff
        || t.minimum_remaining_seconds != a.cec_minimum_remaining
        || t.fee_policy_id != a.cec_fee_policy
    {
        return Err(Error::Terms);
    }
    Ok(())
}
pub fn validate_native_wallet_payout(
    lock: &VerifiedSwapLock,
    a: &Agreement,
    role: Role,
    fvk: &cec_crypto::FullViewingKey,
) -> Result<()> {
    let (branch, raw) = match role {
        Role::CecContributor => (SwapBranch::Refund, &a.cec_refund_destination),
        Role::ExternalContributor => (SwapBranch::Claim, &a.cec_claim_destination),
    };
    let raw: [u8; 43] = raw.as_slice().try_into().map_err(|_| Error::Terms)?;
    let address = Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(&raw))
        .ok_or(Error::Terms)?;
    let scope = fvk.scope_for_address(&address).ok_or(Error::Terms)?;
    lock.check_private_output(branch, &fvk.to_ivk(scope), &address, a.cec_min_receive)
        .map_err(|_| Error::Terms)?;
    Ok(())
}

/// Refusal-only check at the actual native funding boundary. Authentication of
/// `context` belongs to the protected wallet replay; clocks never grant maturity.
pub fn validate_native_funding_time(
    a: &Agreement,
    context: cec_core::block_context::BlockContext,
    latest: u64,
) -> Result<()> {
    a.validate()?;
    let native = context
        .time
        .ok_or(Error::Stale)?
        .validate()
        .map_err(|_| Error::Observation)?;
    let now = u64::try_from(native.seconds).map_err(|_| Error::Observation)?;
    if context.height == 0
        || latest.saturating_sub(now) > a.deadlines.cec_clock_lag_max
        || latest.saturating_sub(now) > a.deadlines.max_observation_age
        || now > latest.saturating_add(a.deadlines.clock_uncertainty)
    {
        return Err(Error::Stale);
    }
    if latest >= a.quote_expiry
        || latest >= a.deadlines.latest_new_exposure
        || !native.at_or_before_second(a.cec_activation_cutoff)
        || !native.at_or_before_second(
            a.cec_expiry
                .checked_sub(a.cec_minimum_remaining)
                .ok_or(Error::Deadline)?,
        )
    {
        return Err(Error::Deadline);
    }
    Ok(())
}

/// Implementations refresh through the existing independently verifying wallet
/// observer. Funding drives seal -> committed seal -> report/fence -> FundSwap;
/// an acknowledgement remains pending until a later authenticated refresh.
/// Complete configured native storage surfaces. These paths remain local DATA;
/// the adapter compares wallet/keyring roots with its actual held store before
/// the shared policy ledger can accept a physical census.
#[derive(Clone)]
pub struct NativePublicStoragePaths {
    pub wallet_dir: std::path::PathBuf,
    pub keyring_dir: std::path::PathBuf,
    pub history_cache: std::path::PathBuf,
    pub public_pages: Option<std::path::PathBuf>,
}

/// Local cooperating recipients can hand off historical readiness from the
/// actual held wallet. This capability is neither a wire DTO nor a remote
/// cryptographic attestation. It contains only signed terms/public commitments;
/// private keys, viewing keys, output nullifiers and witnesses never leave.
#[cfg(any(test, feature = "local-fault-tests"))]
#[derive(Clone)]
pub struct VerifiedNativeRecipientSpendabilitySnapshot {
    pub(crate) agreement: [u8; 32],
    pub(crate) context: [[u8; 32]; 4],
    pub(crate) cursor: Cursor,
    pub(crate) lock_id: [u8; 32],
    pub(crate) lock_digest: [u8; 32],
    pub(crate) branch: SwapBranch,
    pub(crate) branches: [[u8; 32]; 2],
    pub(crate) recipient_role: Role,
    pub(crate) recipient_identity: [u8; 32],
    pub(crate) recipient: [u8; 43],
    pub(crate) commitment: [u8; 32],
    pub(crate) position: u64,
    pub(crate) action: usize,
    pub(crate) release_height: u64,
    pub(crate) release_index: u32,
    pub(crate) captured_at: u64,
}
#[cfg(any(test, feature = "local-fault-tests"))]
impl VerifiedNativeRecipientSpendabilitySnapshot {
    /// Retain this capture time when presenting the historical readiness fact.
    pub fn captured_at(&self) -> u64 {
        self.captured_at
    }
    /// Shared public binding for the actual Joint observer and its frontend.
    /// Monetary/private readiness is proved only by the original recipient
    /// wallet; the receiver independently checks signed release commitments.
    pub(crate) fn check_actor_binding(
        &self,
        a: &Agreement,
        role: Role,
        lock_bytes: &[u8],
        state: &LegState,
        cursor: &Cursor,
        native_ceiling: u64,
        latest: u64,
        branches: [[u8; 32]; 2],
    ) -> Result<()> {
        let (branch, recipient_role, identity, destination) = match state {
            LegState::Claimed {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => (
                SwapBranch::Claim,
                Role::ExternalContributor,
                a.external_identity,
                &a.cec_claim_destination,
            ),
            LegState::Refunded {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => (
                SwapBranch::Refund,
                Role::CecContributor,
                a.cec_identity,
                &a.cec_refund_destination,
            ),
            _ => return Err(Error::State),
        };
        if role == recipient_role
            || self.agreement != a.digest()?
            || self.context
                != [
                    a.cec_network,
                    a.cec_configuration,
                    a.cec_genesis,
                    a.native_profile,
                ]
            || self.cursor != *cursor
            || self.lock_digest != <[u8; 32]>::from(Sha256::digest(lock_bytes))
            || self.branch != branch
            || self.branches != branches
            || self.recipient_role != recipient_role
            || self.recipient_identity != identity
            || destination.as_slice() != self.recipient
            || self.captured_at < native_ceiling
            || self.captured_at > latest
            || self.release_height == 0
            || self.release_height > cursor.height
        {
            return Err(Error::Observation);
        }
        let safety_now = latest.checked_add(5).ok_or(Error::Deadline)?;
        if safety_now
            .checked_sub(self.captured_at)
            .ok_or(Error::Stale)?
            > a.deadlines.max_observation_age
        {
            return Err(Error::Stale);
        }
        let locator = match state {
            LegState::Claimed { locator, .. } | LegState::Refunded { locator, .. } => locator,
            _ => return Err(Error::State),
        };
        if locator.as_slice() != self.lock_id {
            return Err(Error::Observation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use cec_swap_core::terms::{DeadlinePolicy, ExternalNetwork, FeePolicy};
    pub(super) fn agreement() -> Agreement {
        let epoch = 1_800_000_000;
        Agreement {
            schema: 1,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::Bitcoin {
                genesis: hex::decode(
                    "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f",
                )
                .unwrap()
                .try_into()
                .unwrap(),
                script_template: [4; 32],
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 1000,
            external_min_receive: 900,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: 10,
                external_claim_max: 10,
                external_refund_max: 10,
                external_withdrawal_max: 0,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![1; 43],
            cec_refund_destination: vec![2; 43],
            external_claim_destination: vec![3; 22],
            external_refund_destination: vec![4; 22],
            hashlock: [7; 32],
            cec_expiry: epoch + 500,
            cec_activation_cutoff: epoch + 100,
            cec_minimum_remaining: 200,
            cec_fee_policy: [5; 32],
            external_expiry: epoch + 200,
            quote_expiry: epoch + 100,
            confirmation_policy: [5; 32],
            deadlines: DeadlinePolicy {
                cec_refund_earliest: epoch + 498,
                external_refund_earliest: epoch + 199,
                external_refund_latest: epoch + 231,
                external_resolution_budget: 30,
                secret_observation_budget: 10,
                cec_claim_budget: 20,
                cec_recovery_budget: 20,
                external_claim_budget: 10,
                safety_margin: 5,
                max_observation_age: 10,
                cec_clock_lag_max: 60,
                external_clock_lag_max: 30,
                clock_uncertainty: 1,
                latest_new_exposure: epoch + 180,
            },
            nonce: [6; 32],
            cec_identity: [8; 32],
            external_identity: [9; 32],
            adapter_version: 1,
        }
    }
    #[test]
    fn normal_actor_claim_validation_sends_only_secret_free_observe() {
        use rand_core::RngCore;
        use std::{
            io::{Read, Write},
            os::unix::{
                fs::{DirBuilderExt, PermissionsExt},
                net::UnixListener,
            },
        };
        let mut a = agreement();
        let secret = [44; 32];
        a.hashlock = cec_crypto::swap::secret_hash(&secret);
        let cec = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let external = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        a.cec_identity = cec.verifying_key().to_bytes();
        a.external_identity = external.verifying_key().to_bytes();
        let quote =
            cec_swap_core::terms::SignedAgreement::sign(a.clone(), &cec, &external).unwrap();
        // The repository path exceeds Linux's Unix-socket pathname limit.
        let mut suffix = [0; 8];
        rand_core::OsRng.fill_bytes(&mut suffix);
        let root = std::env::temp_dir().join(format!("cec-ipc-{}", hex::encode(suffix)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let socket = root.join("actor.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => panic!("ACTOR_VALIDATION_SOCKET_TIMEOUT"),
                }
            };
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut size = [0; 4];
            stream.read_exact(&mut size).unwrap();
            let size = u32::from_be_bytes(size) as usize;
            assert!(size <= crate::runtime_ipc::MAX_FRAME);
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes).unwrap();
            // Diagnose only a fixed parser class; never print the private frame.
            let parsed = serde_json::from_slice::<crate::runtime_ipc::RuntimeRequest>(&bytes);
            if let Err(error) = &parsed {
                if error.to_string().contains("u128") {
                    panic!("ACTOR_IPC_UNSUPPORTED_U128");
                }
                panic!("ACTOR_IPC_REQUEST_CODEC_FAILURE");
            }
            let request = crate::runtime_ipc::decode_request(&bytes).unwrap();
            assert!(matches!(
                request.command,
                crate::runtime_ipc::TypedRuntimeCommand::SwapNative {
                    operation: crate::runtime_ipc::SwapNativeCommand::Observe { .. }
                }
            ));
            assert!(
                !bytes
                    .windows(cec_api::encode(&secret).len())
                    .any(|w| w == cec_api::encode(&secret).as_bytes())
            );
            let response = crate::runtime_ipc::RuntimeResponse::refused(
                crate::runtime_ipc::ResponseCode::RuntimeRefused,
            );
            let bytes = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
        });
        let payload = Control::Claim {
            lock_id: [19; 32],
            secret,
        }
        .encode_entry()
        .unwrap();
        let effect = PreparedEffect {
            action: Action::ClaimCec,
            agreement_digest: a.digest().unwrap(),
            adapter_version: 1,
            payload_digest: Sha256::digest(&payload).into(),
            payload,
            signer: SignerRef {
                provider: "native-local".into(),
                key_reference: "original-owner".into(),
                scheme: SignerScheme::CecNative,
            },
            fee: 0,
            replacement_of: None,
        };
        let mut actor = crate::swap_actor_client::ActorCecWallet::new(
            socket.clone(),
            quote,
            vec![23; cec_crypto::swap::SWAP_LOCK_BYTES],
            Secret::from_bytes([33; 32]),
            Role::ExternalContributor,
        )
        .unwrap();
        assert!(matches!(
            actor.validate_native_effect(&a, &effect),
            Err(Error::Adapter)
        ));
        server.join().unwrap();
        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    fn retained_native_control_binding_rejects_changed_locator_and_framing() {
        // Framing/binding only. These synthetic bytes cannot establish native
        // finality; production confirmation separately requires protected replay.
        let mut a = agreement();
        let secret = [44; 32];
        a.hashlock = cec_crypto::swap::secret_hash(&secret);
        let id = [19; 32];
        let lock = vec![23; cec_crypto::swap::SWAP_LOCK_BYTES];
        for (action, control, fee) in [
            (
                Action::FundCec,
                Control::Seal { lock: lock.clone() },
                u128::from(a.fees.cec_native_fee),
            ),
            (
                Action::ClaimCec,
                Control::Claim {
                    lock_id: id,
                    secret,
                },
                0,
            ),
            (Action::RefundCec, Control::Refund { lock_id: id }, 0),
        ] {
            let payload = control.encode_entry().unwrap();
            let mut e = PreparedEffect {
                action,
                agreement_digest: a.digest().unwrap(),
                adapter_version: 1,
                payload_digest: Sha256::digest(&payload).into(),
                payload,
                signer: SignerRef {
                    provider: "native-local".into(),
                    key_reference: "original-owner".into(),
                    scheme: SignerScheme::CecNative,
                },
                fee,
                replacement_of: None,
            };
            assert!(completed_control_binding(&a, &e, &lock, id).is_ok());
            if action != Action::FundCec {
                assert!(matches!(
                    completed_control_binding(&a, &e, &lock, [20; 32]),
                    Err(Error::Terms)
                ));
            }
            e.payload.push(0);
            e.payload_digest = Sha256::digest(&e.payload).into();
            assert!(matches!(
                completed_control_binding(&a, &e, &lock, id),
                Err(Error::Terms)
            ));
        }
    }
    #[test]
    fn pending_or_unconfirmed_native_state_never_completes_original_effect() {
        let a = agreement();
        let lock = vec![23; cec_crypto::swap::SWAP_LOCK_BYTES];
        let payload = Control::Seal { lock: lock.clone() }.encode_entry().unwrap();
        let e = PreparedEffect {
            action: Action::FundCec,
            agreement_digest: a.digest().unwrap(),
            adapter_version: 1,
            payload_digest: Sha256::digest(&payload).into(),
            payload,
            signer: SignerRef {
                provider: "native-local".into(),
                key_reference: "original-owner".into(),
                scheme: SignerScheme::CecNative,
            },
            fee: 1,
            replacement_of: None,
        };
        assert!(
            completed_native_locator(&a, &e, &lock, &LegState::Unfunded)
                .unwrap()
                .is_none()
        );
        assert!(
            completed_native_locator(&a, &e, &lock, &LegState::Preparing)
                .unwrap()
                .is_none()
        );
        assert!(
            completed_native_locator(
                &a,
                &e,
                &lock,
                &LegState::FundingPending {
                    locator: vec![19; 32]
                }
            )
            .unwrap()
            .is_none()
        );
        assert!(
            completed_native_locator(
                &a,
                &e,
                &lock,
                &LegState::Claimed {
                    locator: vec![19; 32],
                    assurance: Assurance::Unconfirmed
                }
            )
            .unwrap()
            .is_none()
        );
    }
    #[test]
    fn delayed_seal_funding_refuses_actual_socket_write_at_cutoff() {
        use std::io::Read;
        let agreement = agreement();
        agreement.validate().unwrap();
        // Retain the same observed Seal context while a connection delay moves
        // the refusal clock across the signed quote cutoff. This is a transport
        // component regression; genuine Seal inclusion is tested by the lab.
        let context = cec_core::block_context::BlockContext {
            engine_hash: None,
            height: 2,
            time: Some(cec_core::block_context::ConsensusTime {
                seconds: (agreement.quote_expiry - 1) as i64,
                nanos: 0,
            }),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let received = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).unwrap();
            bytes
        });
        let mut checks = 0;
        let result = post_native_guarded(
            address,
            &cec_api::Request::FundSwap {
                seal_id_hex: "01".repeat(32),
            },
            || {
                checks += 1;
                let latest = if checks == 1 {
                    agreement.quote_expiry - 1
                } else {
                    agreement.quote_expiry
                };
                validate_native_funding_time(&agreement, context, latest)
            },
        );
        assert!(matches!(result, Err(Error::Deadline)));
        assert!(checks >= 2);
        assert!(received.join().unwrap().is_empty());
    }
    #[test]
    fn funding_deadline_check_preserves_authenticated_time_and_freshness() {
        let agreement = agreement();
        let mut context = cec_core::block_context::BlockContext {
            engine_hash: None,
            height: 2,
            time: Some(cec_core::block_context::ConsensusTime {
                seconds: 1_800_000_000,
                nanos: 0,
            }),
        };
        assert!(validate_native_funding_time(&agreement, context, 1_800_000_001).is_ok());
        assert!(matches!(
            validate_native_funding_time(&agreement, context, 1_800_000_011),
            Err(Error::Stale)
        ));
        context.time = None;
        assert!(matches!(
            validate_native_funding_time(&agreement, context, 1_800_000_001),
            Err(Error::Stale)
        ));
    }
}

#[cfg(test)]
mod joint_recipient_binding_tests {
    use super::*;

    // Public binding component only. This does not construct a protected wallet,
    // mint a recipient capability through IPC or claim genuine payment proof.
    fn fixture(
        branch: SwapBranch,
    ) -> (
        Agreement,
        VerifiedNativeRecipientSpendabilitySnapshot,
        LegState,
        Vec<u8>,
        Role,
    ) {
        let mut a = boundary_tests::agreement();
        a.deadlines.max_observation_age = 30;
        let lock_bytes = vec![42; 128];
        let cursor = Cursor {
            height: 7,
            block_hash: [7; 32],
            parent_hash: [6; 32],
            native_time: 1_800_000_000,
            undo_digest: [8; 32],
        };
        let (recipient_role, receiver, recipient, identity, state) = match branch {
            SwapBranch::Claim => (
                Role::ExternalContributor,
                Role::CecContributor,
                a.cec_claim_destination.clone(),
                a.external_identity,
                LegState::Claimed {
                    locator: vec![9; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
            ),
            SwapBranch::Refund => (
                Role::CecContributor,
                Role::ExternalContributor,
                a.cec_refund_destination.clone(),
                a.cec_identity,
                LegState::Refunded {
                    locator: vec![9; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
            ),
        };
        let snapshot = VerifiedNativeRecipientSpendabilitySnapshot {
            agreement: a.digest().unwrap(),
            context: [
                a.cec_network,
                a.cec_configuration,
                a.cec_genesis,
                a.native_profile,
            ],
            cursor,
            lock_id: [9; 32],
            lock_digest: Sha256::digest(&lock_bytes).into(),
            branch,
            branches: [[10; 32], [11; 32]],
            recipient_role,
            recipient_identity: identity,
            recipient: recipient.try_into().unwrap(),
            commitment: [12; 32],
            position: 20,
            action: 0,
            release_height: 6,
            release_index: 1,
            captured_at: 1_800_000_005,
        };
        (a, snapshot, state, lock_bytes, receiver)
    }
    #[test]
    fn joint_recipient_snapshot_binds_both_roles_identity_cursor_and_signed_state() {
        for branch in [SwapBranch::Claim, SwapBranch::Refund] {
            let (a, snapshot, state, lock_bytes, receiver) = fixture(branch);
            let check = |candidate: &VerifiedNativeRecipientSpendabilitySnapshot,
                         terms: &Agreement,
                         state: &LegState,
                         cursor: &Cursor,
                         role: Role| {
                candidate.check_actor_binding(
                    terms,
                    role,
                    &lock_bytes,
                    state,
                    cursor,
                    cursor.native_time,
                    1_800_000_005,
                    snapshot.branches,
                )
            };
            check(&snapshot, &a, &state, &snapshot.cursor, receiver).unwrap();
            assert!(
                check(
                    &snapshot,
                    &a,
                    &state,
                    &snapshot.cursor,
                    snapshot.recipient_role
                )
                .is_err()
            );
            let mut wrong = a.clone();
            wrong.nonce[0] ^= 1;
            assert!(check(&snapshot, &wrong, &state, &snapshot.cursor, receiver).is_err());
            let mut cursor = snapshot.cursor.clone();
            cursor.undo_digest[0] ^= 1;
            assert!(check(&snapshot, &a, &state, &cursor, receiver).is_err());
            let mut candidate = snapshot.clone();
            candidate.recipient_identity[0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            candidate = snapshot.clone();
            candidate.context[2][0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            candidate = snapshot.clone();
            candidate.branches[0][0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            let wrong_locator = match branch {
                SwapBranch::Claim => LegState::Claimed {
                    locator: vec![8; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
                SwapBranch::Refund => LegState::Refunded {
                    locator: vec![8; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
            };
            assert!(check(&snapshot, &a, &wrong_locator, &snapshot.cursor, receiver).is_err());
            candidate = snapshot.clone();
            candidate.lock_digest[0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            assert!(
                check(
                    &snapshot,
                    &a,
                    &LegState::Unknown,
                    &snapshot.cursor,
                    receiver
                )
                .is_err()
            );
            let unproven = match branch {
                SwapBranch::Claim => LegState::Claimed {
                    locator: vec![9; 32],
                    assurance: Assurance::LocalDevelopment,
                },
                SwapBranch::Refund => LegState::Refunded {
                    locator: vec![9; 32],
                    assurance: Assurance::Unconfirmed,
                },
            };
            assert!(check(&snapshot, &a, &unproven, &snapshot.cursor, receiver).is_err());
        }
    }
    #[test]
    fn joint_recipient_snapshot_age_uses_engine_safety_and_never_redates_readiness() {
        let (a, snapshot, state, lock_bytes, receiver) = fixture(SwapBranch::Claim);
        let original_capture = snapshot.captured_at();
        let check = |latest| {
            snapshot.check_actor_binding(
                &a,
                receiver,
                &lock_bytes,
                &state,
                &snapshot.cursor,
                snapshot.cursor.native_time,
                latest,
                snapshot.branches,
            )
        };
        // Current common upper + policy allowance is the engine safety domain.
        check(original_capture + a.deadlines.max_observation_age - 5).unwrap();
        assert_eq!(
            check(original_capture + a.deadlines.max_observation_age - 4),
            Err(Error::Stale)
        );
        assert_eq!(check(original_capture - 1), Err(Error::Observation));
        assert_eq!(snapshot.captured_at(), original_capture);
        let mut future = snapshot.clone();
        future.captured_at = u64::MAX;
        assert_eq!(
            future.check_actor_binding(
                &a,
                receiver,
                &lock_bytes,
                &state,
                &snapshot.cursor,
                snapshot.cursor.native_time,
                original_capture,
                snapshot.branches
            ),
            Err(Error::Observation)
        );
    }
}

#[cfg(test)]
mod public_evidence_tests {
    use super::*;
    #[test]
    fn public_native_time_is_exact_and_not_legacy_seconds() {
        let cursor = Cursor {
            height: 2,
            block_hash: [1; 32],
            parent_hash: [2; 32],
            native_time: 100,
            undo_digest: [3; 32],
        };
        let observe = |nanos| {
            native_public_evidence(
                LegState::Unfunded,
                cursor.clone(),
                cec_core::block_context::ConsensusTime {
                    seconds: 100,
                    nanos,
                },
                [[4; 32], [5; 32]],
                false,
                101,
            )
        };
        let subsecond = observe(7).unwrap();
        assert_eq!(subsecond.time.nanoseconds, 7);
        assert!(!subsecond.time.at_or_before(100));
        assert!(subsecond.time.mature(100));
        assert_ne!(subsecond.evidence_ref, observe(0).unwrap().evidence_ref);
        assert!(observe(1_000_000_000).is_err());
        assert!(
            native_public_evidence(
                LegState::Unfunded,
                cursor,
                cec_core::block_context::ConsensusTime {
                    seconds: 99,
                    nanos: 7
                },
                [[4; 32], [5; 32]],
                false,
                101
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod public_storage_tests {
    use super::*;
    use cec_swap_core::public_store::{RoleLease, SharedRoleBudget, Usage};
    use rand_core::RngCore;
    use std::{fs, path::PathBuf};

    struct Fixture {
        root: PathBuf,
        store: Option<crate::secret_store::EncryptedStore>,
        paths: NativePublicStoragePaths,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "cec-public-native-census-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            crate::secret_store::create_private_dir(&root).unwrap();
            let paths = NativePublicStoragePaths {
                wallet_dir: root.join("wallet"),
                keyring_dir: root.join("keys"),
                history_cache: root.join("history"),
                public_pages: Some(root.join("pages")),
            };
            let store = crate::secret_store::EncryptedStore::create(
                &paths.wallet_dir,
                &paths.keyring_dir,
                b"synthetic census component payload",
            )
            .unwrap();
            crate::secret_store::create_private_dir(&paths.history_cache).unwrap();
            crate::secret_store::create_private_dir(paths.public_pages.as_ref().unwrap()).unwrap();
            Self {
                root,
                store: Some(store),
                paths,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.store.take();
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn actor_public_authority_keeps_single_registration_and_exact_role_budget() {
        use crate::swap_actor_client::{ActorPublicAuthority, actor_public_authority_for_pages};
        let f = Fixture::new();
        let mut a = boundary_tests::agreement();
        let mut address = [0; 20];
        rand_core::OsRng.try_fill_bytes(&mut address).unwrap();
        a.schema = 2;
        a.external = cec_swap_core::terms::ExternalNetwork::EthereumEth {
            chain_id: cec_swap_core::public_policy::CHAIN_ID,
            genesis: cec_swap_core::public_policy::GENESIS,
            contract: [7; 20],
            bytecode: cec_swap_core::public_policy::RUNTIME_HASH,
            template: cec_swap_core::public_policy::DOMAIN_HASH,
        };
        a.external_min_receive = a.external_gross;
        a.external_claim_destination = address.to_vec();
        a.external_refund_destination = vec![2; 20];
        a.fees.external_withdrawal_max = 10;
        a.confirmation_policy = cec_swap_core::public_policy::PolicyVersion::V1_1.digest();
        a.deadlines.external_refund_earliest =
            a.external_expiry - 2 * a.deadlines.clock_uncertainty;
        let profile = cec_swap_core::public_policy::deadline_profile(1_700_000_000).unwrap();
        a.external_expiry = profile.external_expiry;
        a.cec_expiry = profile.cec_expiry;
        a.cec_activation_cutoff = profile.activation;
        a.cec_minimum_remaining = profile.minimum_remaining;
        a.quote_expiry = profile.activation;
        a.deadlines = profile.deadlines;
        let fees = cec_swap_core::public_policy::PolicyVersion::V1_1.action_fee();
        a.fees.external_funding_max = fees[0];
        a.fees.external_claim_max = fees[1];
        a.fees.external_refund_max = fees[2];
        a.fees.external_withdrawal_max = fees[3];
        let b = SharedRoleBudget::create(
            &f.root,
            &f.root.join("budget"),
            &f.root.join("budget-keys"),
            a.confirmation_policy,
            Usage::default(),
            RoleLease::acquire(cec_swap_core::public_policy::CHAIN_ID, address).unwrap(),
            a.digest().unwrap(),
        )
        .unwrap();
        for digest in [
            [0; 32],
            cec_swap_core::public_policy::PolicyVersion::V1.digest(),
        ] {
            let mut mismatched = a.clone();
            mismatched.confirmation_policy = digest;
            assert!(
                ActorPublicAuthority::register(
                    f.paths.clone(),
                    mismatched,
                    Role::CecContributor,
                    b.clone()
                )
                .is_err()
            );
        }
        let mut mainnet = a.clone();
        if let cec_swap_core::terms::ExternalNetwork::EthereumEth { chain_id, .. } =
            &mut mainnet.external
        {
            *chain_id = 1;
        }
        assert!(
            ActorPublicAuthority::register(
                f.paths.clone(),
                mainnet,
                Role::CecContributor,
                b.clone()
            )
            .is_err()
        );
        let authority = ActorPublicAuthority::register(
            f.paths.clone(),
            a.clone(),
            Role::CecContributor,
            b.clone(),
        )
        .unwrap();
        assert!(authority.budget().same_budget(&b));
        assert!(authority.matches(&a, Role::ExternalContributor).is_err());
        for _ in 0..16 {
            authority.record_public_class("actor.ipc.response", "observed".into());
        }
        authority.record_public_error("actor.loan.selection_refused", &Error::Limit);
        let original_ring = authority.qualification_diagnostics();
        assert_eq!(original_ring.len(), 16);
        assert_eq!(
            original_ring[0],
            ("actor.ipc.response".into(), "observed".into())
        );
        assert_eq!(
            original_ring[15],
            (
                "actor.loan.selection_refused".into(),
                Error::Limit.to_string()
            )
        );
        for stage in [
            "actor.loan.body_refused",
            "actor.loan.fund_selection_refused",
            "actor.census.selection_refused",
        ] {
            authority.record_first_public_error(stage, &Error::Limit);
            for _ in 0..64 {
                authority.record_first_public_error(stage, &Error::Deadline);
            }
            assert_eq!(authority.qualification_diagnostics(), original_ring);
            let first = authority.qualification_first_refusals();
            let event = first.iter().find(|(name, _, _)| name == stage).unwrap();
            assert_eq!(event.1, Error::Limit.to_string());
        }
        assert_eq!(authority.qualification_first_refusals().len(), 4);
        assert!(matches!(
            ActorPublicAuthority::register(
                f.paths.clone(),
                a.clone(),
                Role::CecContributor,
                b.clone()
            ),
            Err(Error::Busy)
        ));
        let worker =
            actor_public_authority_for_pages(f.paths.public_pages.as_ref().unwrap()).unwrap();
        drop(authority);
        assert!(matches!(
            ActorPublicAuthority::register(
                f.paths.clone(),
                a.clone(),
                Role::CecContributor,
                b.clone()
            ),
            Err(Error::Busy)
        ));
        assert!(worker.operation(1, [0; 32]).is_err());
        drop(worker);
        assert!(actor_public_authority_for_pages(f.paths.public_pages.as_ref().unwrap()).is_none());
        let replacement =
            ActorPublicAuthority::register(f.paths.clone(), a, Role::CecContributor, b).unwrap();
        drop(replacement);
    }
}
