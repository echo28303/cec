//! S10 private fixture scheduling over ordinary owner and native APIs. Monetary
//! authority remains in the existing wallet, financial writer and evaluator.
use super::*;

fn fixture_root(root: &Path) -> bool {
    cec_core::pndr_nam_s10_binding::is_fixture_root(root)
        || cec_core::pndr_nam_s12_binding::is_fixture_root(root)
}

pub(super) fn identities(root: &Path) -> Check {
    need(fixture_root(root), "FEE_FRESH_ROOT")?;
    save(
        &root.join("identity-input.json"),
        &json!({"schema":if cec_core::pndr_nam_s12_binding::is_fixture_root(root) { "cec-nam-s12-identity-v1" } else { "cec-nam-s10-identity-v1" },"root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run(
            "identity",
            &root.join("identity-input.json"),
            &root.join("identities.json"),
        ),
        "FEE_FRESH_IDENTITIES",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    let mut authorities = serde_json::Map::new();
    for purpose in ["admission", "issuer_k0", "issuer_k1"] {
        authorities.insert(
            purpose.into(),
            json!(hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&*authority_seed(root, purpose)?)
                    .verifying_key()
                    .to_bytes()
            )),
        );
    }
    need(
        authorities["admission"] == result["admission_key_hex"],
        "FEE_ADMISSION_PURPOSE_BINDING",
    )?;
    save(&root.join("supply-authorities.json"), &authorities)?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":if cec_core::pndr_nam_s12_binding::is_fixture_root(root) { cec_core::pndr_s28_capacity::NamS12Local::MAX_NATIVE_HEIGHT } else { cec_core::pndr_s28_capacity::NamS10Local::MAX_NATIVE_HEIGHT },
        "funded_seconds":cec_core::pndr_publication::S28Local::FUNDED_SECONDS}),
    )
}

pub(super) fn authority_seed(root: &Path, purpose: &str) -> Check<zeroize::Zeroizing<Id>> {
    if cec_core::pndr_nam_s12_binding::is_fixture_root(root) && purpose == "issuer_k0" {
        return authority_seed(root, "admission");
    }
    need(
        fixture_root(root) && ["admission", "issuer_k0", "issuer_k1"].contains(&purpose),
        "FEE_AUTHORITY_PURPOSE",
    )?;
    let master = zeroize::Zeroizing::new(read(&root.join("w/p/setup-secrets"), 224)?);
    need(master.len() == 224, "FEE_AUTHORITY_MASTER")?;
    let mut hash = Sha256::new();
    hash.update(if cec_core::pndr_nam_s12_binding::is_fixture_root(root) {
        if purpose == "admission" {
            b"CEC-NAM-S12-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else {
            b"CEC-NAM-S12-SUPPLY-AUTHORITY-v1\0".as_slice()
        }
    } else if purpose == "admission" {
        b"CEC-NAM-S10-FRESH-GENESIS-KEY-v1\0".as_slice()
    } else {
        b"CEC-NAM-S10-SUPPLY-AUTHORITY-v1\0".as_slice()
    });
    hash.update(purpose.as_bytes());
    hash.update(&master[..96]);
    Ok(zeroize::Zeroizing::new(hash.finalize().into()))
}

fn maximum_phase_parent_ns(root: Option<&std::ffi::OsStr>) -> u128 {
    if root
        .is_some_and(|root| cec_core::pndr_swaps_s18_binding::for_root(Path::new(root)).is_some())
    {
        28_800_000_000_000
    } else if root
        .is_some_and(|root| cec_core::pndr_swaps_s09_binding::is_fixture_root(Path::new(root)))
    {
        21_600_000_000_000
    } else {
        7_200_000_000_000
    }
}

#[test]
fn swaps_s09_phase_parent_is_exact_and_preserves_historical_bounds() {
    assert_eq!(
        maximum_phase_parent_ns(Some(std::ffi::OsStr::new(
            cec_core::pndr_swaps_s18_binding::RUN_ROOT
        ))),
        28_800_000_000_000
    );
    for route in cec_core::pndr_swaps_s18_binding::ROUTES {
        assert_eq!(
            maximum_phase_parent_ns(Some(std::ffi::OsStr::new(route.root))),
            28_800_000_000_000
        );
        for alias in [
            format!("{}/.", route.root),
            format!("{}/", route.root),
            format!("{}/../r3", route.root),
        ] {
            assert_eq!(
                maximum_phase_parent_ns(Some(std::ffi::OsStr::new(&alias))),
                7_200_000_000_000
            );
        }
    }
    let selected = cec_core::pndr_swaps_s09_binding::RUN_ROOT;
    assert_eq!(
        maximum_phase_parent_ns(Some(std::ffi::OsStr::new(selected))),
        21_600_000_000_000
    );
    for root in [
        None,
        Some(cec_core::pndr_swaps_s07_binding::RUN_ROOT),
        Some(cec_core::pndr_swaps_s08_binding::RUN_ROOT),
        Some(&format!("{selected}/.")),
    ] {
        assert_eq!(
            maximum_phase_parent_ns(root.map(std::ffi::OsStr::new)),
            7_200_000_000_000
        );
    }
}

pub(super) fn phase_deadline() -> Check<Instant> {
    let end = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "FEE_PHASE_PARENT")?
        .parse::<u128>()
        .map_err(|_| "FEE_PARENT_ENCODING")?;
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } == 0
            && now.tv_sec >= 0
            && now.tv_nsec >= 0,
        "FEE_PARENT_CLOCK",
    )?;
    let current = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
    let maximum = maximum_phase_parent_ns(std::env::var_os("CEC_NAM_PAYMENTS_ROOT").as_deref());
    let left = end
        .checked_sub(current)
        .filter(|left| *left > 0 && *left <= maximum)
        .ok_or("FEE_PARENT_EXPIRED_OR_UNBOUNDED")?;
    Ok(Instant::now() + Duration::from_nanos(u64::try_from(left).map_err(|_| "FEE_PARENT_RANGE")?))
}

fn checked_target_record(
    stage: &str,
    evidence: &Value,
    snapshots: &[Value],
) -> Check<(Vec<u8>, Vec<u8>)> {
    need(matches!(stage, "t" | "u"), "FEE_TARGET_STAGE")?;
    let transaction = evidence["evidence"]["transaction_id_hex"]
        .as_str()
        .ok_or("FEE_TARGET_EVIDENCE_ID")?;
    let expected = hash(transaction)?;
    let mut target = None;
    for snapshot in snapshots {
        if snapshot["candidate_b64"].is_null() {
            continue;
        }
        let bytes = ck(
            cec_api::decode(
                snapshot["candidate_b64"]
                    .as_str()
                    .ok_or("FEE_TARGET_CANDIDATE")?,
                cec_nam::operation::MAX_CANDIDATE,
            ),
            "FEE_TARGET_CANDIDATE",
        )?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&bytes),
            "FEE_TARGET_CANDIDATE",
        )?;
        need(
            snapshot["stage"] == stage
                && snapshot["observation"]["transaction"] == transaction
                && ck(candidate.identity(), "FEE_TARGET_ID")? == expected,
            "FEE_TARGET_RESERVE_IDENTITY",
        )?;
        if let Some(previous) = &target {
            need(previous == &bytes, "FEE_EXACT_RETAINED_TARGET_BYTES")?;
        } else {
            target = Some(bytes);
        }
    }
    let reserve = ck(
        cec_api::decode(
            evidence["evidence"]["reserve_b64"]
                .as_str()
                .ok_or("FEE_TARGET_RESERVE")?,
            cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
        ),
        "FEE_TARGET_RESERVE",
    )?;
    Ok((target.ok_or("FEE_RETAINED_TARGET_REQUIRED")?, reserve))
}

fn target_record(root: &Path, stage: &str) -> Check<(Vec<u8>, Vec<u8>)> {
    need(fixture_root(root), "FEE_EXACT_TARGET_ROOT")?;
    need(matches!(stage, "t" | "u"), "FEE_TARGET_STAGE")?;
    let evidence: Value = ck(
        serde_json::from_slice(&read(
            &root.join(format!("fee-{stage}-reserved.json")),
            262144,
        )?),
        "FEE_TARGET_EVIDENCE",
    )?;
    let mut snapshots = Vec::new();
    for (index, entry) in ck(std::fs::read_dir(root), "FEE_TARGET_CAPTURES")?.enumerate() {
        need(index < 16384, "FEE_TARGET_CAPTURE_BOUND")?;
        let entry = ck(entry, "FEE_TARGET_CAPTURE")?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|name| {
            name.starts_with(&format!("fee-{stage}-")) && name.ends_with("-snapshot.json")
        }) {
            snapshots.push(ck(
                serde_json::from_slice(&read(&entry.path(), 1048576)?),
                "FEE_TARGET_SNAPSHOT",
            )?);
            need(snapshots.len() <= 2048, "FEE_TARGET_CAPTURE_BOUND")?;
        }
    }
    checked_target_record(stage, &evidence, &snapshots)
}

impl Run {
    pub(super) fn fee_journey(&self) -> bool {
        fixture_root(&self.root)
    }
    pub(super) fn fee_phase(&self, phase: &str, target: u64) -> Check {
        need(self.fee_journey(), "FEE_EXACT_JOURNEY")?;
        if self.s12_journey() {
            for prefix in [
                "fee-submit-",
                "fee-continue-",
                "fee-capture-",
                "fee-query-",
                "fee-archive-pending-",
                "fee-archive-terminal-",
            ] {
                if let Some(stage) = phase.strip_prefix(prefix) {
                    need(
                        matches!(stage, "i" | "t" | "c" | "o"),
                        "S12_EXACT_FOUR_OPERATIONS",
                    )?;
                }
            }
        }
        match phase {
            "fee-capacity" => self.fee_capacity(),
            "fee-accounting" if self.s12_journey() => self.s12_accounting(target),
            "fee-create" => self.create(),
            "fee-protect" => self.protect(),
            "fee-contacts" => self.contacts(),
            "fee-provision" => self.supply_provision(),
            name if name.starts_with("fee-submit-") => {
                self.fee_operation(name.trim_start_matches("fee-submit-"), target, false)
            }
            name if name.starts_with("fee-continue-") => {
                self.fee_operation(name.trim_start_matches("fee-continue-"), target, true)
            }
            name if name.starts_with("fee-capture-") => self
                .fee_capture(name.trim_start_matches("fee-capture-"), target, "captured")
                .map(|_| ()),
            name if name.starts_with("fee-query-") => {
                self.fee_query(name.trim_start_matches("fee-query-"), target)
            }
            name if name.starts_with("fee-archive-pending-") => self.fee_archive(
                name.trim_start_matches("fee-archive-pending-"),
                target,
                false,
            ),
            name if name.starts_with("fee-archive-terminal-") => self.fee_archive(
                name.trim_start_matches("fee-archive-terminal-"),
                target,
                true,
            ),
            name if name.starts_with("fee-target-group-") => {
                self.fee_target_group(name.trim_start_matches("fee-target-group-"))
            }
            "fee-observe-alice" => self.fee_observe(0, target, "alice"),
            "fee-observe-bob" => self.fee_observe(1, target, "bob"),
            "fee-observe-carol" => self.fee_observe(2, target, "carol"),
            _ => Err("FEE_PHASE".into()),
        }
    }
}

impl Run {
    fn fee_observe(&self, owner: usize, target: u64, name: &str) -> Check {
        for ordinal in 0..256 {
            let label = format!("fee-{name}-{target}-v{ordinal}");
            if !self.root.join(format!("{label}-snapshot.json")).exists() {
                return self.observe(owner, target, &label);
            }
        }
        Err("FEE_OBSERVATION_CAPTURE_LIMIT".into())
    }
    fn fee_sender(stage: &str) -> Check<usize> {
        match stage {
            "t" | "g" | "i" => Ok(0),
            "u" | "o" => Ok(1),
            "c" | "l" | "r" => Ok(2),
            _ => Err("FEE_STAGE".into()),
        }
    }
    fn fee_legs(&self, stage: &str) -> Check<Vec<api::PaymentLeg>> {
        let leg = |root_hex: String, asset_hex: String, amount| api::PaymentLeg {
            root_hex,
            asset_hex,
            amount,
        };
        let native = hex::encode(cec_nam::note::NATIVE);
        match stage {
            "t" if self.s12_journey() => {
                let r = self.card(1, false)?.0;
                Ok(vec![
                    leg(r.clone(), native, 100),
                    leg(r, "01".repeat(32), 200),
                ])
            }
            "o" if self.s12_journey() => {
                let r = self.card(0, false)?.0;
                Ok(vec![
                    leg(r.clone(), native, 40),
                    leg(r.clone(), "01".repeat(32), 60),
                    leg(r, "02".repeat(32), 30),
                ])
            }
            "t" => {
                let r = self.card(1, false)?.0;
                Ok(vec![
                    leg(r.clone(), native, 100),
                    leg(r.clone(), "01".repeat(32), 200),
                    leg(r, "02".repeat(32), 100),
                ])
            }
            "u" => Ok(vec![leg(self.card(0, false)?.0, native, 10)]),
            "r" => Ok(vec![leg(self.card(1, false)?.0, native, 10)]),
            _ => Err("FEE_PAYMENT_LEGS".into()),
        }
    }
    fn fee_original(&self, stage: &str) -> Check<Value> {
        ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("fee-operation-{stage}.json")),
                65536,
            )?),
            "FEE_ORIGINAL_APPROVAL",
        )
    }
    fn fee_funding(&self, amount: u64, target: u64) -> Check<Vec<String>> {
        let config = self.config(2, target, true)?;
        let mut owner = self.published(2, &config)?;
        let mut choices = Vec::new();
        for note in ck(owner.wallet.store.nam_notes(None, 128), "FEE_OWN_NOTES")? {
            let opening = ck(note.opening(), "FEE_OWN_OPENING")?;
            if opening.asset == cec_nam::note::NATIVE
                && opening.amount == amount
                && ck(owner.view.spend(&note.nullifier), "FEE_OWN_SPEND")?.is_none()
                && ck(
                    owner.wallet.store.lock_data(&note.nullifier),
                    "FEE_OWN_LOCK",
                )?
                .is_none()
            {
                choices.push(hex::encode(note.nullifier));
            }
        }
        need(choices.len() == 1, "FEE_EXACT_ORIGINAL_FUNDING")?;
        Ok(choices)
    }
    fn fee_approval(
        &self,
        client: &RuntimeClient,
        stage: &str,
        command: String,
        funding: Option<&Vec<String>>,
    ) -> Check<Command> {
        if matches!(stage, "t" | "u" | "r" | "o") {
            let fee = match stage {
                "t" => 1,
                "u" => 2,
                _ => 0,
            };
            let estimate_request = Command::Estimate {
                legs: self.fee_legs(stage)?,
                max_age_seconds: 300,
            };
            let estimate_end =
                std::cmp::min(phase_deadline()?, Instant::now() + Duration::from_secs(120));
            let estimate = loop {
                need(Instant::now() < estimate_end, "FEE_ESTIMATE_PARENT")?;
                match client.contact_payment(estimate_request.clone()) {
                    Ok(response) => break response,
                    Err(ClientError::UnknownQueryOriginal) => {
                        std::thread::sleep(Duration::from_millis(200))
                    }
                    Err(error) => return Err(format!("FEE_ESTIMATE_{error}")),
                }
            };
            need(
                estimate.valid_for(&estimate_request),
                "FEE_ORDINARY_ESTIMATE_BINDING",
            )?;
            save(
                &self.root.join(format!("fee-{stage}-estimate.json")),
                &json!({"ordinary_estimate":estimate,"manually_approved_fee":fee.to_string(),"automatic_offer_increase":false}),
            )?;
            let request = Command::Quote {
                legs: self.fee_legs(stage)?,
                fee,
                memo: format!(
                    "{} manually approved {stage}",
                    if self.s12_journey() { "S12" } else { "S10" }
                ),
                request_id: None,
            };
            let end = phase_deadline()?;
            let reply = loop {
                need(Instant::now() < end, "FEE_QUOTE_PARENT")?;
                match client.contact_payment(request.clone()) {
                    Ok(reply) => break reply,
                    Err(ClientError::UnknownQueryOriginal) => {
                        std::thread::sleep(Duration::from_millis(200))
                    }
                    Err(error) => return Err(format!("FEE_QUOTE_{error}")),
                }
            };
            need(reply.valid_for(&request), "FEE_EXACT_QUOTE")?;
            let Response::Quote { quote } = reply else {
                return Err("FEE_QUOTE_RESPONSE".into());
            };
            need(
                quote.fee == fee && quote.payments() == self.fee_legs(stage)?,
                "FEE_EXACT_OFFER",
            )?;
            return Ok(if matches!(stage, "r" | "o") {
                Command::Confirm {
                    command_id: command,
                    quote,
                }
            } else {
                Command::Reserve {
                    command_id: command,
                    quote,
                }
            });
        }
        if matches!(stage, "c" | "l") {
            let target_stage = if stage == "c" { "t" } else { "u" };
            let (target, reserve) = target_record(&self.root, target_stage)?;
            return Ok(Command::Contribute {
                command_id: command,
                request: api::ContributionRequest {
                    review: None,
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                    target_b64: cec_api::encode(&target),
                    reserve_b64: cec_api::encode(&reserve),
                    slot: 0,
                    certify_only: true,
                    fee: if stage == "c" {
                        self.input["fee_contribution_offer"]
                            .as_u64()
                            .filter(|fee| {
                                *fee == if self.root == Path::new(FEE_PREFLIGHT_ROOT) {
                                    40
                                } else {
                                    9
                                }
                            })
                            .ok_or("FEE_PROSPECTIVE_OFFER")?
                    } else {
                        5
                    },
                    funding: funding.ok_or("FEE_APPROVED_OWN_FUNDING")?.clone(),
                },
            });
        }
        let keys = self.supply_keys()?;
        let request = match stage {
            "g" => api::SupplyRequest::Register {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: "03".repeat(32),
                precision: 0,
                policy: api::SupplyPolicy::LifetimeCap { cap: 100 },
                issuer_hex: keys["issuer_k0"].as_str().ok_or("FEE_ISSUER")?.to_owned(),
                fee: 1,
            },
            "i" => api::SupplyRequest::Mint {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: if self.s12_journey() { "02" } else { "03" }.repeat(32),
                legs: vec![api::PaymentLeg {
                    root_hex: self.card(1, false)?.0,
                    asset_hex: if self.s12_journey() { "02" } else { "03" }.repeat(32),
                    amount: 80,
                }],
                fee: 2,
            },
            _ => return Err("FEE_STAGE".into()),
        };
        Ok(Command::Supply {
            command_id: command,
            request,
        })
    }
    fn fee_capture(&self, stage: &str, target: u64, suffix: &str) -> Check<Value> {
        let original = self.fee_original(stage)?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(original["command"].as_str().ok_or("FEE_COMMAND")?),
                "FEE_COMMAND",
            )?
            .try_into(),
            "FEE_COMMAND",
        )?;
        let sender = Self::fee_sender(stage)?;
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "FEE_WORKFLOW",
        )?
        .ok_or("FEE_WORKFLOW_MISSING")?;
        let observation = self.financial_observation(&mut owner, operation.native_command)?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "FEE_OUTBOX",
        )?;
        let candidate = outbox
            .as_ref()
            .map(|o| cec_nam::operation::Candidate::decode(&o.bytes))
            .transpose()
            .map_err(|_| "FEE_CANDIDATE")?;
        if (matches!(stage, "g" | "i" | "r") || (self.s12_journey() && matches!(stage, "t" | "o")))
            && candidate.is_some()
        {
            let approved: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("fee-{stage}-preproof-funding.json")),
                    65536,
                )?),
                "FEE_PREPROOF_RETAINED_SELECTION",
            )?;
            need(
                candidate
                    .as_ref()
                    .unwrap()
                    .body
                    .nullifiers
                    .iter()
                    .map(|nf| hex::encode(nf.bytes()))
                    .collect::<Vec<_>>()
                    == approved["selected_nullifiers"]
                        .as_array()
                        .ok_or("FEE_PREPROOF_RETAINED_SELECTION")?
                        .iter()
                        .map(|v| v.as_str().ok_or("FEE_PREPROOF_RETAINED_SELECTION"))
                        .collect::<Result<Vec<_>, _>>()?,
                "FEE_ACTUAL_PROOF_USES_APPROVED_ORIGINAL_FUNDING",
            )?;
        }
        let frames = ck(
            owner.wallet.store.pndr_frames(&operation.native_command),
            "FEE_FRAMES",
        )?;
        let output_data=outbox.as_ref().map(|outbox|outbox.outputs.iter().map(|output| -> Check<Value> {
            let payload=ck(cec_nam::private::Payload::decode(&output.payload),"FEE_OUTPUT_PAYLOAD")?;
            let commitment=ck(payload.opening.commitment(),"FEE_OUTPUT_COMMITMENT")?;
            Ok(json!({"index":payload.output_index,"asset":hex::encode(payload.opening.asset),"amount":payload.opening.amount.to_string(),
                "commitment":hex::encode(commitment.bytes()),"role":output.role,"leg":output.leg}))
        }).collect::<Check<Vec<_>>>()).transpose()?;
        let record = json!({"stage":stage,"command":original["command"],"original_approval":original,"native_command":hex::encode(operation.native_command),
            "observation":observation,"candidate_b64":outbox.as_ref().map(|o|cec_api::encode(&o.bytes)),
            "proof_sha256":candidate.as_ref().map(|c|hex::encode(Sha256::digest(&c.proof))),
            "frames_sha256":frames.as_ref().map(|v|v.iter().map(|f|hex::encode(Sha256::digest(&f.note))).collect::<Vec<_>>()),
            "outputs":output_data});
        let base = self
            .root
            .join(format!("fee-{stage}-{suffix}-snapshot.json"));
        if base.exists() {
            let old: Value = ck(
                serde_json::from_slice(&read(&base, 1048576)?),
                "FEE_CAPTURE_BASELINE",
            )?;
            for key in [
                "command",
                "original_approval",
                "native_command",
                "candidate_b64",
                "proof_sha256",
                "frames_sha256",
                "outputs",
            ] {
                need(
                    old[key] == record[key],
                    "FEE_EXACT_RETAINED_FINANCIAL_BYTES",
                )?;
            }
            let mut selected = None;
            for ordinal in 0..256 {
                let path = self.root.join(format!(
                    "fee-{stage}-{suffix}-attempt{ordinal}-snapshot.json"
                ));
                if !path.exists() {
                    selected = Some(path);
                    break;
                }
            }
            save(&selected.ok_or("FEE_CAPTURE_LIMIT")?, &record)?;
        } else {
            save(&base, &record)?;
        }
        Ok(record)
    }
    fn fee_operation(&self, stage: &str, target: u64, continuation: bool) -> Check {
        let sender = Self::fee_sender(stage)?;
        if !continuation {
            self.fee_preproof_funding(stage, target)?;
        }
        let path = self.root.join(format!("fee-operation-{stage}.json"));
        need(
            path.exists() == continuation,
            "FEE_EXPLICIT_ORIGINAL_CONTINUATION",
        )?;
        let deadline = phase_deadline()?;
        // The original C reply cut remains due on exact continuation until an
        // actual suppressed reply has durably recorded its marker.
        let cut = stage == "c" && !self.root.join("fee-c-cut.json").exists();
        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready: NativeReadyHook = match native_ready_handoff()? {
            Some((_, ready)) => ready,
            None => Arc::new(|| Ok(())),
        };
        let response: Option<NativeResponseHook> = if cut {
            let marker = self.root.join("fee-c-cut.json");
            let flag = seen.clone();
            Some(Arc::new(move |reply| {
                let raw = serde_json::to_vec(reply).map_err(|_| cec_api::Code::Unavailable)?;
                save(&marker,&json!({"status":"ACTUAL_CONDITIONAL_REPLY_SUPPRESSED","response_sha256":hex::encode(Sha256::digest(&raw)),
                    "response_b64":cec_api::encode(&raw),"possible_native_publication":false,"conditional_signing_outcome_uncertain":true,"cut_after_exact_proof_outbox_and_protection":true})).map_err(|_|cec_api::Code::Unavailable)?;
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Err(cec_api::Code::Unavailable)
            }))
        } else {
            None
        };
        let label = self.unused_label(&format!(
            "fee-{stage}-{}",
            if continuation { "continue" } else { "submit" }
        ))?;
        // Own funding selection happens while the actor writer is not open.
        let funding = if !continuation && matches!(stage, "c" | "l") {
            Some(self.fee_funding(
                if self.s12_journey() {
                    100
                } else if stage == "c" {
                    40
                } else {
                    30
                },
                target,
            )?)
        } else {
            None
        };
        self.actor_until_with_recovery(sender,target,true,&label,Some(deadline),Some(ready),None,response,|client,actor|{
            let (command,retained)=if continuation {
                let original=self.fee_original(stage)?;
                let retained=ck(client.load(original["local_request_id"].as_str().ok_or("FEE_ORIGINAL_REQUEST")?),"FEE_LOAD_ORIGINAL")?;
                need(retained.request_sha256_hex()==original["request_sha256"].as_str().ok_or("FEE_ORIGINAL_HASH")?,"FEE_EXACT_ORIGINAL_REQUEST")?;
                (original["command"].as_str().ok_or("FEE_COMMAND")?.to_owned(),retained)
            }else{
                let command=ck(client.new_contact_command_id(),"FEE_NEW_COMMAND")?;
                let approval=self.fee_approval(client,stage,command,funding.as_ref())?;
                let command=approval.command_id().ok_or("FEE_COMMAND")?.to_owned();
                let retained=ck(client.retain(crate::runtime_ipc::TypedRuntimeCommand::ContactPayment{operation:approval.clone()}),"FEE_RETAIN_APPROVAL")?;
                save(&path,&json!({"stage":stage,"command":command,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"approval":approval}))?;
                (command,retained)
            };
            let receipt=ck(client.receipt_file(&retained),"FEE_RECEIPT_PATH")?;
            let admission=if receipt.exists(){client.continue_original_contact_payment(&retained)}else{client.deliver_once(&retained)};
            match admission {
                Ok(reply)=>need(matches!(reply.status,ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Deferred|ResponseStatus::Unknown),"FEE_ADMISSION")?,
                Err(ClientError::UnknownQueryOriginal)=>(),
                Err(error)=>return Err(format!("FEE_ADMISSION_{error}")),
            }
            loop {
                if cut&&seen.load(std::sync::atomic::Ordering::SeqCst){return Ok(())}
                need(!actor.is_finished()&&Instant::now()<deadline,"FEE_OPERATION_PARENT")?;
                if let Ok(reply)=client.query_original(&retained) {
                    if let Some(Response::Operation{operation})=reply.contact_payment {
                        need(operation.command_id.as_deref()==Some(command.as_str()),"FEE_WHOLE_ORIGINAL_OPERATION")?;
                        if operation.transaction_id_hex.is_some() {
                            if matches!(stage,"t"|"u"|"c"|"l") {
                                if let Ok(evidence)=client.contact_payment(Command::FeeEvidence{command_id:command.clone()}) {
                                    if evidence.valid_for(&Command::FeeEvidence{command_id:command.clone()}) {
                                        save(&self.root.join(format!("fee-{stage}-reserved.json")),&evidence)?;return Ok(())
                                    }
                                }
                            }else{
                                let address=ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("FEE_API")?.parse(),"FEE_API")?;
                                if cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:operation.transaction_id_hex.unwrap()},65536,Duration::from_secs(3)).is_ok_and(|r|r.into_result().is_ok_and(|v|v["status"]=="CHECKPOINTED")){return Ok(())}
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        self.fee_capture(
            stage,
            target,
            if cut {
                "uncertain"
            } else if continuation {
                "continued"
            } else {
                "reserved"
            },
        )?;
        Ok(())
    }
}

impl Run {
    fn fee_query(&self, stage: &str, target: u64) -> Check {
        if self
            .root
            .join(format!("fee-{stage}-terminal.json"))
            .exists()
        {
            return self.fee_capture(stage, target, "terminal").map(|_| ());
        }
        let original = self.fee_original(stage)?;
        let command = original["command"]
            .as_str()
            .ok_or("FEE_QUERY_COMMAND")?
            .to_owned();
        let sender = Self::fee_sender(stage)?;
        let label = self.unused_label(&format!("fee-{stage}-terminal-query"))?;
        self.actor(sender, target, true, &label, |client, actor| {
            let end = phase_deadline()?;
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "FEE_TERMINAL_QUERY_PARENT",
                )?;
                if let Ok(response) = client.contact_payment(Command::Query {
                    command_id: command.clone(),
                }) {
                    if let Response::Operation { operation } = &response {
                        let terminal = if stage == "l" {
                            api::FinancialState::RetiredUncollected
                        } else {
                            api::FinancialState::VerifiedFinal
                        };
                        if operation.financial == terminal {
                            save(
                                &self.root.join(format!("fee-{stage}-terminal.json")),
                                &response,
                            )?;
                            return Ok(());
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        self.fee_capture(stage, target, "terminal")?;
        Ok(())
    }
    fn fee_archive(&self, stage: &str, target: u64, terminal: bool) -> Check {
        use crate::wallet_store::pndr_recovery::{
            Original, audit_pending_nam_archive, audit_retired_pending_nam_archive,
            audit_settled_pending_nam_archive,
        };
        let sender = Self::fee_sender(stage)?;
        let config = self.config(sender, target, true)?;
        let mut owner = self.published(sender, &config)?;
        let original = Original(ck(
            read(
                Path::new(
                    config["services"]["original"]["path"]
                        .as_str()
                        .ok_or("FEE_ARCHIVE_ORIGINAL")?,
                ),
                160,
            )?
            .try_into(),
            "FEE_ARCHIVE_ORIGINAL",
        )?);
        let approval = self.fee_original(stage)?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(approval["command"].as_str().ok_or("FEE_ARCHIVE_COMMAND")?),
                "FEE_ARCHIVE_COMMAND",
            )?
            .try_into(),
            "FEE_ARCHIVE_COMMAND",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "FEE_ARCHIVE_WORKFLOW",
        )?
        .ok_or("FEE_ARCHIVE_WORKFLOW")?;
        let root = self.root.join(format!("pending-{stage}-archive"));
        let audit = if !terminal {
            need(!root.exists(), "FEE_FRESH_ARCHIVE")?;
            new_dir(&root)?;
            ck(
                audit_pending_nam_archive(
                    &mut owner.wallet.store,
                    &original,
                    &operation.native_command,
                    &command,
                    &root,
                    &self.genesis,
                    &self.role("helper")?.path,
                    &self.engine,
                    Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    phase_deadline()?,
                ),
                "FEE_PENDING_ARCHIVE",
            )?
        } else if stage == "l" {
            ck(
                audit_retired_pending_nam_archive(
                    &original,
                    &operation.native_command,
                    &root,
                    &mut owner.view,
                ),
                "FEE_RETIRED_PENDING_ARCHIVE",
            )?
        } else {
            ck(
                audit_settled_pending_nam_archive(
                    &original,
                    &operation.native_command,
                    &root,
                    &mut owner.view,
                ),
                "FEE_SETTLED_PENDING_ARCHIVE",
            )?
        };
        save(
            &self.root.join(format!(
                "pending-{stage}-archive-{}-result.json",
                if terminal { "terminal" } else { "pending" }
            )),
            &audit,
        )
    }
    fn fee_target_group(&self, stage: &str) -> Check {
        let (target, reserve) = target_record(&self.root, stage)?;
        let group = cec_core::conditional::FeeGroup {
            target,
            reserve,
            publish: None,
            additions: vec![],
        };
        save(
            &self.root.join(format!("fee-{stage}-group.json")),
            &json!({"group_b64":cec_api::encode(&ck(group.encode(),"FEE_GROUP_ENCODE")?)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires retained S10 public target captures; read-only, no proof or signing"]
    fn retained_target_captures_bind_the_original_reserve() {
        let root = PathBuf::from(
            std::env::var_os("CEC_NAM_S10_TARGET_RECORD_ROOT").expect("explicit retained root"),
        );
        let (target, reserve) = target_record(&root, "t").unwrap();
        let evidence: Value =
            serde_json::from_slice(&read(&root.join("fee-t-reserved.json"), 262144).unwrap())
                .unwrap();
        let snapshot: Value = serde_json::from_slice(
            &read(&root.join("fee-t-continued-snapshot.json"), 1048576).unwrap(),
        )
        .unwrap();
        assert!(
            checked_target_record("t", &evidence, &[snapshot.clone()]).unwrap()
                == (target.clone(), reserve.clone())
        );
        let mut foreign = evidence.clone();
        foreign["evidence"]["transaction_id_hex"] = json!("00".repeat(32));
        assert!(checked_target_record("t", &foreign, &[snapshot.clone()]).is_err());
        let mut foreign = snapshot;
        foreign["observation"]["transaction"] = json!("00".repeat(32));
        assert!(checked_target_record("t", &evidence, &[foreign]).is_err());
        let group = cec_core::conditional::FeeGroup {
            target,
            reserve,
            publish: None,
            additions: vec![],
        };
        assert!(group.encode().is_ok());
    }
}

impl Run {
    fn fee_preproof_funding(&self, stage: &str, target: u64) -> Check {
        if self.s12_journey() {
            return self.s12_preproof_funding(stage, target);
        }
        if !matches!(stage, "g" | "i" | "r") {
            return Ok(());
        }
        let marker = self.root.join(format!("fee-{stage}-preproof-funding.json"));
        let sender = Self::fee_sender(stage)?;
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let (amount, fee, source) = match stage {
            "g" => (899, 1, "t"),
            "i" => (898, 2, "g"),
            _ => (30, 0, "l"),
        };
        let source_snapshot: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!(
                    "fee-{source}-{}-snapshot.json",
                    if source == "l" {
                        "reserved"
                    } else {
                        "terminal"
                    }
                )),
                1048576,
            )?),
            "FEE_PREPROOF_SOURCE",
        )?;
        let mut expected = Vec::new();
        for note in ck(
            owner.wallet.store.nam_notes(None, 128),
            "FEE_PREPROOF_NOTES",
        )? {
            let opening = ck(note.opening(), "FEE_PREPROOF_OPENING")?;
            let desired = if stage == "r" {
                source_snapshot["observation"]["inputs"]
                    .as_array()
                    .is_some_and(|inputs| {
                        inputs
                            .iter()
                            .any(|input| input["nullifier"] == hex::encode(note.nullifier))
                    })
            } else {
                note.origin
                    == hash(
                        source_snapshot["observation"]["transaction"]
                            .as_str()
                            .ok_or("FEE_PREPROOF_SOURCE_ID")?,
                    )?
            };
            if desired && opening.asset == cec_nam::note::NATIVE && opening.amount == amount {
                need(
                    ck(owner.view.spend(&note.nullifier), "FEE_PREPROOF_UNSPENT")?.is_none()
                        && ck(
                            owner.wallet.store.lock_data(&note.nullifier),
                            "FEE_PREPROOF_UNLOCKED",
                        )?
                        .is_none(),
                    "FEE_PREPROOF_ELIGIBLE",
                )?;
                expected.push(note.nullifier);
            }
        }
        need(expected.len() == 1, "FEE_PREPROOF_EXACT_SOURCE_NOTE")?;
        let legs = if stage == "r" {
            let owners: Value = ck(
                serde_json::from_slice(&read(&self.root.join("owners.json"), 65536)?),
                "FEE_PREPROOF_PUBLIC_RECIPIENT",
            )?;
            vec![crate::NamPaymentLeg {
                asset: cec_nam::note::NATIVE,
                receiver: ck(
                    cec_nam::note::FieldBytes::new(hash(
                        owners["bob"]
                            .as_str()
                            .ok_or("FEE_PREPROOF_PUBLIC_RECIPIENT")?,
                    )?),
                    "FEE_PREPROOF_PUBLIC_RECIPIENT",
                )?,
                amount: 10,
            }]
        } else {
            vec![]
        };
        let request = crate::NamPaymentRequest {
            admission: None,
            network: owner.view.context().network,
            legs,
            fee,
        };
        let (selected, _, changes) = ck(
            owner
                .wallet
                .pndr_select_nam_debit(&mut owner.view, [0x71; 32], &request, None),
            "FEE_PREPROOF_MAINTAINED_SELECTOR",
        )?;
        need(
            selected.inputs == expected,
            "FEE_PREPROOF_SELECTED_EXACT_FUNDING",
        )?;
        let change = if stage == "r" { 20 } else { amount - fee };
        need(
            changes == vec![(cec_nam::note::NATIVE, change)],
            "FEE_PREPROOF_EXACT_CHANGE",
        )?;
        save(
            &marker,
            &json!({"source_stage":source,"source_transaction":source_snapshot["observation"]["transaction"],
            "selected_nullifiers":expected.iter().map(hex::encode).collect::<Vec<_>>(),"funding_atoms":amount,"fee":fee,"change_atoms":change,
            "scope":"actual maintained selector before approval/proof; no intent reservation or dispatch"}),
        )
    }
}

impl Run {
    pub(super) fn fee_capacity_record(&self) -> Check<Value> {
        if !self.root.join("fee-private-capacity.json").exists() {
            self.fee_capacity()?;
        }
        ck(
            serde_json::from_slice(&read(&self.root.join("fee-private-capacity.json"), 262144)?),
            "FEE_CAPACITY_RECORD",
        )
    }
    fn fee_capacity(&self) -> Check {
        use cec_core::pndr_publication::S28Local as L;
        let mut owners = Vec::new();
        for (owner, commands) in if self.root == Path::new(FEE_PREFLIGHT_ROOT) {
            [("alice", 1u64), ("bob", 0), ("carol", 1)]
        } else {
            if self.s12_journey() {
                [("alice", 2u64), ("bob", 1), ("carol", 1)]
            } else {
                [("alice", 3u64), ("bob", 1), ("carol", 3)]
            }
        } {
            let generations = 96 + commands * L::MAX_SEND_GENERATIONS;
            let publications = 64
                + usize::try_from(commands).map_err(|_| "FEE_CAPACITY_COMMANDS")?
                    * L::MAX_SEND_PUBLICATIONS;
            let budget = ck(
                crate::pndr_owner_services::workflow_capacity_budget(
                    cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
                    publications,
                ),
                "FEE_EXISTING_PRIVATE_CAPACITY",
            )?;
            let ciphertext = L::INITIAL_CIPHERTEXT_BYTES + generations * L::GENERATION_GROWTH_BYTES;
            let objects =
                L::INITIAL_CIPHERTEXT_OBJECTS + generations * L::GENERATION_GROWTH_OBJECTS;
            need(
                generations < L::MAX_PRIVATE_GENERATIONS as u64
                    && publications <= L::MAX_PUBLICATIONS
                    && ciphertext <= L::CIPHERTEXT_ANCESTRY_BYTES
                    && objects <= L::MAX_EXPORT_MARKS as u64
                    && budget.sender_members_upper <= L::MAX_MEMBERS
                    && budget.sender_sets_upper <= L::MAX_SETS
                    && budget.sender_bytes_upper <= L::PROTECTED_BYTES,
                "FEE_PROSPECTIVE_PRIVATE_CAPACITY",
            )?;
            owners.push(json!({"owner":owner,"original_commands":commands,"private_generation_upper":generations,
                "publication_upper":publications,"ciphertext_ancestry_upper":ciphertext,"ciphertext_objects_upper":objects,
                "catalog_members_upper":budget.sender_members_upper,"catalog_sets_upper":budget.sender_sets_upper,
                "sender_protected_bytes_upper":budget.sender_bytes_upper.to_string(),"setup_import_history_allowance_generations":96,"base_publications":64}));
        }
        let roster = ck(
            self.genesis.ledger().cec_roster_at(1),
            "FEE_CURRENT_INITIAL_AUTHORITY",
        )?;
        let certificate = ck(
            cec_core::certificate::Certificate::max_size(&roster),
            "FEE_CURRENT_CERTIFICATE_BOUND",
        )?;
        save(
            &self.root.join("fee-private-capacity.json"),
            &json!({"status":"PASS_PROSPECTIVE_BOUNDS", "before_owner_service_enrollment":!self.root.join("setup-result.json").exists(),
            "per_owner":owners,"maximum_target_slots":cec_nam::fees::MAX_CONTRIBUTIONS,"conditional_binding_bytes":cec_core::conditional::ConditionalBinding::SIZE,
            "current_full_authority_certificate_bytes":certificate,"private_capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "raw_archive_bytes":L::RAW_ARCHIVE_BYTES,"sealed_archive_bytes":L::SEALED_ARCHIVE_BYTES,"archive_chunk_bytes":L::ARCHIVE_CHUNK_BYTES,
            "ciphertext_generation_capacity":L::MAX_PRIVATE_GENERATIONS,"publication_capacity":L::MAX_PUBLICATIONS,
            "native_height_capacity":if self.s12_journey() { cec_core::pndr_s28_capacity::NamS12Local::MAX_NATIVE_HEIGHT } else { cec_core::pndr_s28_capacity::NamS10Local::MAX_NATIVE_HEIGHT },"funded_seconds":L::FUNDED_SECONDS,
            "monetary_operations":if self.s12_journey() {4} else {6},"real_outputs":if self.s12_journey() {13} else {14},"consumed_inputs":if self.s12_journey() {7} else {8},"approved_total_fee":if self.s12_journey() {12} else {15},
            "native_capacity_id_hex":hex::encode(if self.s12_journey() { cec_core::pndr_s28_capacity::NamS12Local::identity() } else { cec_core::pndr_s28_capacity::NamS10Local::identity() }),
            "per_command_reserves":"existing complete send/archive/publication reservation, including eventual completion; no grant is widened"}),
        )
    }
}

impl Run {
    /// Read the real ordinary selector before approving an S12 operation. No
    /// reservation, proof, signature or candidate is created by this observation.
    fn s12_preproof_funding(&self, stage: &str, target: u64) -> Check {
        need(
            self.root.join("recovery-kit-check.json").is_file(),
            "S12_KIT_BEFORE_FINANCIAL_APPROVAL",
        )?;
        if stage == "c" {
            return Ok(()); // The ordinary contribution approval selects C's exact own100.
        }
        need(matches!(stage, "i" | "t" | "o"), "S12_FUNDING_STAGE")?;
        let sender = Self::fee_sender(stage)?;
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 65536)?),
            "S12_PUBLIC_OWNERS",
        )?;
        let receiver = ck(
            cec_nam::note::FieldBytes::new(hash(
                owners[if stage == "o" { "alice" } else { "bob" }]
                    .as_str()
                    .ok_or("S12_PUBLIC_OWNER")?,
            )?),
            "S12_PUBLIC_OWNER",
        )?;
        let leg = |asset, amount| crate::NamPaymentLeg {
            asset,
            receiver,
            amount,
        };
        let (fee, legs, expected_amounts, expected_changes) = match stage {
            "i" => (
                2,
                vec![],
                vec![(cec_nam::note::NATIVE, 1000)],
                vec![(cec_nam::note::NATIVE, 998)],
            ),
            "t" => (
                1,
                vec![leg(cec_nam::note::NATIVE, 100), leg([1; 32], 200)],
                vec![(cec_nam::note::NATIVE, 998), ([1; 32], 700)],
                vec![(cec_nam::note::NATIVE, 897), ([1; 32], 500)],
            ),
            "o" => (
                0,
                vec![
                    leg(cec_nam::note::NATIVE, 40),
                    leg([1; 32], 60),
                    leg([2; 32], 30),
                ],
                vec![(cec_nam::note::NATIVE, 100), ([1; 32], 200), ([2; 32], 80)],
                vec![(cec_nam::note::NATIVE, 60), ([1; 32], 140), ([2; 32], 50)],
            ),
            _ => return Err("S12_FUNDING_STAGE".into()),
        };
        let request = crate::NamPaymentRequest {
            admission: None,
            network: owner.view.context().network,
            legs,
            fee,
        };
        let (selection, _, changes) = ck(
            owner
                .wallet
                .pndr_select_nam_debit(&mut owner.view, [0x71; 32], &request, None),
            "S12_MAINTAINED_SELECTOR",
        )?;
        let mut actual = Vec::new();
        let notes = ck(
            owner.wallet.store.nam_notes(None, 128),
            "S12_SELECTION_NOTES",
        )?;
        for nf in &selection.inputs {
            let note = notes
                .iter()
                .find(|n| n.nullifier == *nf)
                .ok_or("S12_SELECTED_NOTE")?;
            let opening = ck(note.opening(), "S12_SELECTED_OPENING")?;
            need(
                ck(owner.view.spend(nf), "S12_SELECTED_SPEND")?.is_none()
                    && ck(owner.wallet.store.lock_data(nf), "S12_SELECTED_LOCK")?.is_none(),
                "S12_SELECTION_ELIGIBLE",
            )?;
            if stage == "t" && opening.asset == cec_nam::note::NATIVE {
                let minted = self.fee_original_snapshot("i", "terminal")?;
                need(
                    hex::encode(note.origin) == minted["observation"]["transaction"],
                    "S12_T_USES_ACTUAL_I_CHANGE",
                )?;
            }
            if stage == "o" {
                let incoming = self.fee_original_snapshot(
                    if opening.asset == [2; 32] { "i" } else { "t" },
                    "terminal",
                )?;
                need(
                    hex::encode(note.origin) == incoming["observation"]["transaction"],
                    "S12_O_USES_ACTUAL_RECOVERED_RECEIPTS",
                )?;
            }
            actual.push((opening.asset, opening.amount));
        }
        actual.sort();
        let mut expected = expected_amounts;
        expected.sort();
        let mut actual_changes = changes;
        actual_changes.sort();
        let mut wanted_changes = expected_changes;
        wanted_changes.sort();
        need(
            actual == expected && actual_changes == wanted_changes,
            "S12_EXACT_INPUTS_AND_CHANGE",
        )?;
        save(
            &self.root.join(format!("fee-{stage}-preproof-funding.json")),
            &json!({"selected_nullifiers":selection.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"selected_amounts":actual.iter().map(|(a,n)|json!({"asset":hex::encode(a),"amount":n.to_string()})).collect::<Vec<_>>(),"changes":actual_changes.iter().map(|(a,n)|json!({"asset":hex::encode(a),"amount":n.to_string()})).collect::<Vec<_>>(),"fee":fee,"scope":"actual ordinary selector before approval; no reservation or proof dispatch"}),
        )
    }

    fn fee_original_snapshot(&self, stage: &str, suffix: &str) -> Check<Value> {
        ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join(format!("fee-{stage}-{suffix}-snapshot.json")),
                1048576,
            )?),
            "S12_FINANCIAL_SNAPSHOT",
        )
    }

    fn s12_accounting(&self, target: u64) -> Check {
        let mut snapshots = Vec::new();
        for n in 0..3 {
            self.snapshot(n, target, &format!("final-{n}"))?;
            snapshots.push(ck(
                serde_json::from_slice::<Value>(&read(
                    &self.root.join(format!("final-{n}-snapshot.json")),
                    1048576,
                )?),
                "S12_FINAL_OWNER",
            )?);
        }
        for row in &snapshots {
            for key in [
                "height",
                "state_hash",
                "tree_root",
                "tree_size",
                "payment_count",
                "fee_holding",
                "supplies",
            ] {
                need(
                    row[key] == snapshots[0][key],
                    "S12_COMMON_AUTHENTICATED_CUT",
                )?;
            }
        }
        for (row, amounts) in snapshots
            .iter()
            .zip([[937u64, 560, 930], [60, 140, 50], [91, 0, 0]])
        {
            for (asset, amount) in [
                (cec_nam::note::NATIVE, amounts[0]),
                ([1; 32], amounts[1]),
                ([2; 32], amounts[2]),
            ] {
                let actual = row["balances"][hex::encode(asset)].as_str().unwrap_or("0");
                need(actual == amount.to_string(), "S12_EXACT_FINAL_BALANCES")?;
            }
            need(
                row["notes"]
                    .as_array()
                    .ok_or("S12_NOTES")?
                    .iter()
                    .all(|note| note["locked"] == false),
                "S12_FINAL_NO_STALE_LOCK",
            )?;
        }
        need(
            snapshots[0]["fee_holding"] == "0",
            "S12_FEES_CONSUMED_BY_EXISTING_POOLS",
        )?;
        let initial: Value = ck(
            serde_json::from_slice(&read(&self.root.join("initial-0-snapshot.json"), 1048576)?),
            "S12_INITIAL_OWNER",
        )?;
        need(
            snapshots[0]["tree_size"].as_u64()
                == initial["tree_size"]
                    .as_u64()
                    .and_then(|n| n.checked_add(13))
                && snapshots[0]["payment_count"].as_u64()
                    == initial["payment_count"]
                        .as_u64()
                        .and_then(|n| n.checked_add(4)),
            "S12_FOUR_OPERATIONS_THIRTEEN_APPENDS",
        )?;
        let mut associations = Vec::new();
        let mut inputs = std::collections::BTreeSet::new();
        let mut transactions = std::collections::BTreeSet::new();
        let mut fee_total = 0u64;
        for (stage, expected_fee, outputs, spends) in [
            ("i", 2, 2, 1),
            ("t", 1, 4, 2),
            ("c", 9, 1, 1),
            ("o", 0, 6, 3),
        ] {
            let retained = self.fee_original_snapshot(stage, "terminal")?;
            let transaction = retained["observation"]["transaction"]
                .as_str()
                .ok_or("S12_TX")?;
            need(
                transactions.insert(transaction.to_owned()),
                "S12_DISTINCT_FOUR_CANDIDATES",
            )?;
            let raw = ck(
                cec_api::decode(
                    retained["candidate_b64"].as_str().ok_or("S12_CANDIDATE")?,
                    cec_nam::operation::MAX_CANDIDATE,
                ),
                "S12_CANDIDATE",
            )?;
            let candidate = ck(cec_nam::operation::Candidate::decode(&raw), "S12_CANDIDATE")?;
            need(
                ck(candidate.identity(), "S12_CANDIDATE_ID")? == hash(transaction)?
                    && candidate.body.fee == expected_fee
                    && candidate.body.nullifiers.len() == spends
                    && !candidate.proof.is_empty(),
                "S12_REAL_CANDIDATE_COUNTS",
            )?;
            fee_total += candidate.body.fee;
            for nf in &candidate.body.nullifiers {
                need(inputs.insert(nf.bytes()), "S12_DISTINCT_SPENDS")?;
                let matching = snapshots
                    .iter()
                    .flat_map(|row| row["notes"].as_array().into_iter().flatten())
                    .filter(|note| note["nullifier"] == hex::encode(nf.bytes()))
                    .collect::<Vec<_>>();
                need(
                    matching.len() == 1
                        && matching[0]["spent"] == true
                        && matching[0]["locked"] == false,
                    "S12_ACTUAL_CONSUMED_INPUT",
                )?;
            }
            let output_rows = retained["outputs"].as_array().ok_or("S12_OUTPUTS")?;
            need(output_rows.len() == outputs, "S12_REAL_OUTPUT_COUNT")?;
            for output in output_rows {
                let mut matching = Vec::new();
                for (owner, row) in ["alice", "bob", "carol"].into_iter().zip(&snapshots) {
                    for note in row["notes"].as_array().ok_or("S12_OWNER_NOTES")? {
                        if note["origin"] == transaction && note["index"] == output["index"] {
                            matching.push((owner, note));
                        }
                    }
                }
                need(matching.len() == 1, "S12_OUTPUT_EXACTLY_ONE_OWNER")?;
                let (owner, note) = matching[0];
                for key in ["commitment", "asset", "amount"] {
                    need(note[key] == output[key], "S12_AUTHENTICATED_OUTPUT_BINDING")?;
                }
                need(
                    note["spent"] == true || note["eligible"] == true,
                    "S12_FINAL_OUTPUT_SPENDABLE_OR_SPENT",
                )?;
                associations.push(json!({"stage":stage,"transaction":transaction,"index":output["index"],"owner":owner,"position":note["position"],"asset":note["asset"],"amount":note["amount"],"spent":note["spent"],"eligible":note["eligible"]}));
            }
        }
        need(
            fee_total == 12 && inputs.len() == 7 && associations.len() == 13,
            "S12_EXACT_FINANCIAL_TOTALS",
        )?;
        let tokens = snapshots[0]["supplies"]["tokens"]
            .as_array()
            .ok_or("S12_FINAL_REGISTRY")?;
        let before = initial["supplies"]["tokens"]
            .as_array()
            .ok_or("S12_INITIAL_REGISTRY")?;
        for asset in ["01".repeat(32), "02".repeat(32)] {
            let old = before
                .iter()
                .find(|row| row["asset"] == asset)
                .ok_or("S12_INITIAL_TOKEN")?;
            let now = tokens
                .iter()
                .find(|row| row["asset"] == asset)
                .ok_or("S12_FINAL_TOKEN")?;
            if asset == "01".repeat(32) {
                need(now == old, "S12_A_REGISTRY_UNCHANGED")?;
            } else {
                for key in [
                    "asset",
                    "precision",
                    "issuer",
                    "policy",
                    "lifetime_cap",
                    "burned",
                ] {
                    need(old[key] == now[key], "S12_B_AUTHORITY_UNCHANGED")?;
                }
                for (key, delta) in [
                    ("lifetime_issued", 80u128),
                    ("outstanding", 80),
                    ("authority_nonce", 1),
                ] {
                    let amount = |row: &Value| -> Check<u128> {
                        row[key]
                            .as_str()
                            .ok_or("S12_REGISTRY_DECIMAL")?
                            .parse()
                            .map_err(|_| "S12_REGISTRY_DECIMAL".into())
                    };
                    need(
                        amount(now)?
                            == amount(old)?
                                .checked_add(delta)
                                .ok_or("S12_REGISTRY_OVERFLOW")?,
                        "S12_B_EXACT_MINT_COUNTERS",
                    )?;
                }
            }
        }
        save(
            &self.root.join("fee-accounting.json"),
            &json!({"status":"PASS","scope":"S12 current native four monetary operations and original-kit same-pair recovery","height":target,"state_hash":snapshots[0]["state_hash"],"tree_root":snapshots[0]["tree_root"],"tree_size":snapshots[0]["tree_size"],"monetary_operations":4,"real_outputs":13,"consumed_inputs":7,"fees":12,"fee_holding":snapshots[0]["fee_holding"],"balances":{"alice":snapshots[0]["balances"],"bob":snapshots[1]["balances"],"carol":snapshots[2]["balances"]},"supplies":snapshots[0]["supplies"],"output_associations":associations,"activation":false}),
        )
    }
}

impl Run {
    pub(super) fn s12_provision(&self) -> Check {
        need(self.s12_journey(), "S12_ISSUER_SCOPE")?;
        let mut owner = self.published(0, &self.config(0, 1, false)?)?;
        let seed = authority_seed(&self.root, "issuer_k0")?;
        let expected = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let registry = ck(owner.view.nam_registry(), "S12_CURRENT_B_ISSUER")?;
        need(
            registry
                .tokens()
                .get(&[2; 32])
                .is_some_and(|token| token.issuer == expected),
            "S12_PRESELECTED_B_ISSUER",
        )?;
        let public = ck(
            owner
                .wallet
                .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, *seed),
            "S12_PROVISION_B_ISSUER",
        )?;
        need(public == expected, "S12_ISSUER_EXACT")?;
        save(
            &self.root.join("supply-provisioned.json"),
            &json!({"status":"PASS","owner":"p","issuer":hex::encode(public),"asset":"02".repeat(32),"encrypted_private_authorities":1,"ordinary_holder_authorities":0}),
        )
    }
}
