//! Exact S09/S18 finite native-owner adapter. The normal protected coordinator owns
//! custody, IPC command approval and durable originals; files only schedule it.
use super::*;
use crate::{
    interactive_authority::Session,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::{
        ExternalChain, NativeSwapQuoteContext, NativeSwapRuntime, NativeWallet, PreFundSwapPolicy,
        SwapQuoteReview,
    },
    native_swap_quote::{FixedQuoteExpectation, SwapQuotePolicy},
    native_swap_quote_source::SwapQuoteSelector,
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner},
    runtime_client::{OperatorResult, RetainedCommand},
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_swap_core::{
    nam_offer::{Acceptance, BitcoinFamily, PublicExternal, SignedAdvertisement},
    nam_terms::{ExpectedTerms, External, Role, Terms},
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0x99; 16];
pub(super) fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
pub(super) fn protected_name(n: usize) -> &'static str {
    if n == 3 { "validator3" } else { NAMES[n] }
}
fn random() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}
pub(super) fn vault(root: &Path, n: usize) -> PathBuf {
    root.join("w").join(protected_name(n))
}
fn fixture_inputs(root: &Path, n: usize) -> PathBuf {
    root.join("fixture-inputs").join(protected_name(n))
}
pub(super) fn meta(root: &Path, n: usize) -> Check<Value> {
    ck(
        serde_json::from_slice(&read(&fixture_inputs(root, n).join("fixture.json"), 16384)?),
        "S09_PROTECTED_METADATA",
    )
}
pub(super) fn password(root: &Path, n: usize) -> Check<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(read(&fixture_inputs(root, n).join("fixture-password"), 32)?);
    need(bytes.len() == 32, "S09_PROTECTED_PASSWORD")?;
    Ok(bytes)
}

struct W21SwapWallet {
    wallet: NativeWallet,
    session: Session,
    network: NativeNetwork,
    account: AccountRoute,
}

struct W21SwapSelection {
    terms: Terms,
    role: Role,
    policy: cec_swap_btc::nam::SelectedLocalPolicy,
    pin: PinnedFile,
}

struct W21ResidentSwap {
    runtime: NativeSwapRuntime,
    network: NativeNetwork,
    account: AccountRoute,
    selected: W21SwapSelection,
    quote: NativeSwapQuoteContext,
}

impl W21ResidentSwap {
    fn read_fixed_quote(
        &mut self,
        root: &Path,
        wallet: &NativeWallet,
        requested: &crate::swap_owner::Command,
    ) -> Check<SwapQuoteReview> {
        let ad = read(
            &root.join("public-offers/market-ad.json"),
            cec_swap_core::nam_offer::MAX_PUBLIC_ENVELOPE,
        )?;
        let signed = ck(
            SignedAdvertisement::from_json(&ad),
            "W21_S09_INDEPENDENT_SIGNED_AD",
        )?;
        let accepted: Value = ck(
            serde_json::from_slice(&read(&root.join("w21-s09-accepted-quote.json"), 131072)?),
            "W21_S09_RETAINED_BILATERAL_QUOTE",
        )?;
        need(
            accepted["schema"] == "cec-wallet-w21-s09-accepted-quote-v1",
            "W21_S09_ACCEPTED_QUOTE_SCHEMA",
        )?;
        let acceptance = ck(
            cec_api::decode(
                accepted["acceptance_b64"]
                    .as_str()
                    .ok_or("W21_S09_ACCEPTANCE_BYTES")?,
                cec_swap_core::nam_offer::MAX_PRIVATE_ENVELOPE,
            ),
            "W21_S09_ACCEPTANCE_CODEC",
        )?;
        let terms = &self.selected.terms;
        let External::Bitcoin { genesis, .. } = terms.external else {
            return Err("W21_S09_SELECTED_BITCOIN_ONLY".into());
        };
        let role = self.selected.role;
        let (own, pay_atoms) = match role {
            Role::NativeContributor => (terms.native_identity, terms.native_atoms.to_string()),
            Role::ExternalContributor => {
                (terms.external_identity, terms.external_atoms.to_string())
            }
        };
        if let crate::swap_owner::Command::Approve {
            agreement_b64,
            expected_b64,
            role: requested_role,
            identity_hex,
        } = requested
        {
            let agreement = ck(
                Acceptance::from_json(&acceptance),
                "W21_S09_CANONICAL_ACCEPTANCE",
            )?
            .agreement;
            let expected = ck(
                ExpectedTerms::new(terms, role, own),
                "W21_S09_INDEPENDENT_APPROVAL_EXPECTATION",
            )?;
            need(
                *requested_role == role
                    && identity_hex == &hex::encode(own)
                    && expected_b64 == &cec_api::encode(&expected.encode_private())
                    && agreement_b64
                        == &cec_api::encode(&ck(
                            agreement.canonical(),
                            "W21_S09_CANONICAL_AGREEMENT",
                        )?),
                "W21_S09_SELECTED_APPROVAL_MATCHES_ORIGINAL",
            )?;
        }
        let external = PublicExternal::Bitcoin {
            genesis,
            protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
        };
        let expectation = ck(
            FixedQuoteExpectation::new(
                terms,
                role,
                own,
                PreFundSwapPolicy::Bitcoin(self.selected.policy.clone()),
            ),
            "W21_S09_INDEPENDENT_FIXED_EXPECTATION",
        )?;
        let policy = ck(
            SwapQuotePolicy::new(
                terms.context.clone(),
                terms.native_asset,
                external.clone(),
                role,
                ck(signed.digest(), "W21_S09_EXACT_AD_DIGEST")?,
                Some(expectation),
            ),
            "W21_S09_EXACT_QUOTE_POLICY",
        )?;
        let selector = SwapQuoteSelector {
            native: terms.context.clone(),
            native_asset: terms.native_asset,
            external,
            role,
            pay_atoms,
        };
        if signed.advertisement.issuer != own {
            ck(
                self.quote.preview_direct(
                    wallet,
                    &self.network,
                    &self.account,
                    &selector,
                    &policy,
                    &ad,
                    Some(&acceptance),
                    None,
                ),
                "W21_S09_S08_COUNTERPARTY_QUOTE",
            )
        } else {
            ck(
                self.quote.preview_own_direct(
                    wallet,
                    &self.network,
                    &self.account,
                    &selector,
                    &policy,
                    &ad,
                    &acceptance,
                ),
                "W21_S09_OWN_TERMS_REVIEW",
            )
        }
    }
}

impl Run {
    pub(super) fn is_w21_swap_fixture(&self) -> bool {
        [
            cec_core::pndr_swaps_s09_binding::W21_S09_ROOT,
            cec_core::pndr_swaps_s09_binding::GUI_S09_ROOT,
        ]
        .iter()
        .any(|root| self.root.as_os_str() == Path::new(root).as_os_str())
            && self.swaps_s09_journey()
    }

    fn w21_swap_selection(&self, n: usize) -> Check<Option<W21SwapSelection>> {
        let selection = self.root.join("trade.json");
        if !self.is_w21_swap_fixture() || !matches!(n, 1 | 2) || !selection.exists() {
            return Ok(None);
        }
        let selected: Value = ck(
            serde_json::from_slice(&read(&selection, 131072)?),
            "W21_S09_TRADE_SELECTION",
        )?;
        let terms = ck(
            serde_json::from_value::<Terms>(selected["terms"].clone()),
            "W21_S09_REVIEWED_TERMS",
        )?;
        let pin: PinnedFile = ck(
            serde_json::from_value(selected["w21_s09_bitcoin_policy"].clone()),
            "W21_S09_BITCOIN_POLICY_PIN",
        )?;
        let native = ck(
            crate::swap_owner::native_context_for_descriptor(self.genesis.ledger().descriptor()),
            "W21_S09_INSTALLED_NATIVE_CONTEXT",
        )?;
        need(
            pin.path == self.root.join("w21-s09-bitcoin-policy.json")
                && terms.context == native
                && selected["terms_digest"]
                    == hex::encode(ck(terms.digest(), "W21_S09_REVIEWED_TERMS_DIGEST")?)
                && selected["terms_b64"]
                    == cec_api::encode(&ck(terms.canonical(), "W21_S09_CANONICAL_REVIEWED_TERMS")?),
            "W21_S09_EXACT_REVIEWED_TRADE_SELECTION",
        )?;
        let policy = ck(
            serde_json::from_slice::<crate::native_session::swap_custody::SelectedBitcoinPolicy>(
                &ck(pin.private_bytes(32768), "W21_S09_PINNED_BITCOIN_POLICY")?,
            ),
            "W21_S09_BITCOIN_POLICY_CODEC",
        )?
        .policy;
        ck(policy.check(&terms), "W21_S09_TERMS_POLICY")?;
        let role = if n == 1 {
            Role::ExternalContributor
        } else {
            Role::NativeContributor
        };
        Ok(Some(W21SwapSelection {
            terms,
            role,
            policy,
            pin,
        }))
    }

    fn w21_open_swap_wallet(&self, n: usize, password: &[u8]) -> Check<W21SwapWallet> {
        need(
            self.is_w21_swap_fixture() && matches!(n, 1 | 2),
            "W21_S09_PARTICIPANT_SCOPE",
        )?;
        let directory = vault(&self.root, n);
        let id = ck(
            serde_json::from_value(meta(&self.root, n)?["id"].clone()),
            "S09_VAULT_ID",
        )?;
        self.s09_with_environment(|env| {
            let binding = self.s09_binding(n, env)?;
            let context = binding.context;
            let installed = ck(
                NetworkConfiguration::new(
                    vec![InstalledNetwork {
                        id: context.network,
                        label: "W21 S09 isolated CEC".into(),
                        kind: NetworkKind::Testnet,
                        context,
                        enabled: true,
                        release_qualified: true,
                    }],
                    ReleaseDefault::PublicTestnet {
                        testnet: context.network,
                    },
                ),
                "W21_S09_INSTALLED_NATIVE_SELECTION",
            )?;
            let mut custody = ck(
                ProtectedSetup::open(&directory, id, credential(password)),
                "W21_S09_PROTECTED_CUSTODY",
            )?;
            let mut network = ck(
                NativeNetwork::open(&mut custody, credential(password), installed),
                "W21_S09_NATIVE_NETWORK",
            )?;
            let account = ck(
                AccountRoute::authenticate(&custody, &binding),
                "W21_S09_DERIVED_ACCOUNT",
            )?;
            drop(custody);
            let opening = ck(
                NativeWallet::begin_open(&directory, id),
                "W21_S09_NATIVE_OPENING",
            )?;
            let (wallet, session) = ck(
                opening.open(credential(password), &binding, &self.request(n), env),
                "W21_S09_NATIVE_CURRENT_FACTOR",
            )?;
            ck(
                network.attach_native(&wallet, &session),
                "W21_S09_NATIVE_NETWORK_SESSION",
            )?;
            Ok(W21SwapWallet {
                wallet,
                session,
                network,
                account,
            })
        })
    }

    fn is_gui_swap_fixture(&self) -> bool {
        self.root.as_os_str()
            == Path::new(cec_core::pndr_swaps_s09_binding::GUI_S09_ROOT).as_os_str()
            && self.swaps_s09_journey()
    }

    fn w21_enroll_external_accounts(&self) -> Check {
        need(
            self.is_w21_swap_fixture(),
            "W21_S09_EXTERNAL_ENROLLMENT_SCOPE",
        )?;
        let native = ck(
            crate::swap_owner::native_context_for_descriptor(self.genesis.ledger().descriptor()),
            "W21_S09_NATIVE_CONTEXT",
        )?;
        let bitcoin = ExternalChain::bitcoin_regtest();
        // S07 enrolls an independent key pair. This inert local identity only
        // fills the EVM custody slot and does not select a network service.
        let (genesis, escrow_code_hash) = if self.is_gui_swap_fixture() {
            // The independently replayed S07 diagnostic-10 setup-only identity
            // selected by S08's local ETH fixed quote. This selects no RPC.
            (
                hash("c1767e17811d88d7b2e9174dd188d46f9e0e67c390ec5c9fe38a05e65c805391")?,
                hash("f8031e007df6580a0bae2a04626349f52d41a1b2ded95b428cb4b6bfae1cd07d")?,
            )
        } else {
            (
                Sha256::digest(b"CEC-W21-S09-inactive-EVM-fixture").into(),
                cec_swap_base::code_hash(&[0x60, 0, 0x60, 0, 0xfd]),
            )
        };
        let evm = ExternalChain::EvmLocal {
            identity: cec_swap_base::native_eth::Identity {
                chain: cec_swap_base::native_eth::LOCAL_CHAIN,
                genesis,
                escrow: [0x82; 20],
                escrow_code_hash,
                local_fixture: true,
            },
        };
        let mut actors = serde_json::Map::new();
        for (n, name) in [(1, "bob"), (2, "carol")] {
            let pass = password(&self.root, n)?;
            let W21SwapWallet {
                mut wallet,
                session,
                network,
                account,
            } = self.w21_open_swap_wallet(n, &pass)?;
            let enrolled = ck(
                wallet.external_swap_accounts(&session, &network, &account, credential(&pass)),
                "W21_S09_EXISTING_EXTERNAL_CUSTODY",
            )?;
            if let Some(enrolled) = enrolled {
                need(
                    enrolled.bitcoin.chain == bitcoin && enrolled.evm.chain == evm,
                    "W21_S09_EXTERNAL_CUSTODY_EXACT_PAIR",
                )?;
            } else {
                let preview = ck(
                    wallet.prepare_external_swap_enrollment(
                        &session,
                        &network,
                        &account,
                        random(),
                        bitcoin.clone(),
                        evm.clone(),
                    ),
                    "W21_S09_EXTERNAL_ENROLLMENT_PREVIEW",
                )?;
                ck(
                    wallet.enroll_external_swap_accounts(
                        &session,
                        &network,
                        &account,
                        &preview,
                        credential(&pass),
                    ),
                    "W21_S09_EXTERNAL_ENROLLMENT_FACTOR",
                )?;
            }
            ck(wallet.close(), "W21_S09_STOPPED_ENROLLMENT_CLOSE")?;
            let W21SwapWallet {
                wallet,
                session,
                network,
                account,
            } = self.w21_open_swap_wallet(n, &pass)?;
            let quote_context = ck(
                wallet.open_swap_quote_context(
                    &session,
                    &network,
                    &account,
                    &native,
                    credential(&pass),
                ),
                "W21_S09_SAME_CUSTODY_READBACK",
            )?;
            let public_key = ck(
                quote_context.selected_bitcoin_public_key(&wallet, &network, &account),
                "W21_S09_SELECTED_BITCOIN_PUBLIC_KEY",
            )?;
            let mut actor = json!({"pubkey":public_key.to_string()});
            if self.is_gui_swap_fixture() {
                let account = ck(
                    wallet.external_swap_accounts(&session, &network, &account, credential(&pass)),
                    "GUI_S09_PUBLIC_EXTERNAL_ACCOUNTS",
                )?
                .ok_or("GUI_S09_EXTERNAL_ACCOUNT_MISSING")?;
                let crate::native_session::ExternalAddress::Evm { address } = account.evm.address
                else {
                    return Err("GUI_S09_EVM_ADDRESS".into());
                };
                actor["owner"] = json!(account.owner);
                actor["evm_address"] = json!(address);
            }
            actors.insert(name.into(), actor);
            ck(wallet.close(), "W21_S09_STOPPED_READBACK_CLOSE")?;
        }
        need(
            actors["bob"] != actors["carol"],
            "W21_S09_INDEPENDENT_EXTERNAL_KEYS",
        )?;
        save(
            &self.root.join("s09-external-accounts.json"),
            &json!({
                "schema":"cec-wallet-w21-s09-selected-bitcoin-accounts-v1", "actors":actors,
            }),
        )
    }

    /// Publish immutable, owner-only launch inputs. No factor, signing material,
    /// user approval, managed writer, or quote result crosses this boundary.
    fn gui_s09_desktop_inputs(&self, target: u64) -> Check {
        need(self.is_gui_swap_fixture(), "GUI_S09_EXACT_INPUTS_SCOPE")?;
        let directory = self.root.join("desktop");
        let public = read(
            &self.root.join("public-offers/market-ad.json"),
            cec_swap_core::nam_offer::MAX_PUBLIC_ENVELOPE,
        )?;
        let advertisement = ck(SignedAdvertisement::from_json(&public), "GUI_S09_SIGNED_AD")?;
        let acceptance = self.root.join("w21-s09-accepted-quote.json");
        let value: Value = ck(
            serde_json::from_slice(&read(&acceptance, 131072)?),
            "GUI_S09_ACCEPTANCE_RECORD",
        )?;
        need(
            value["schema"] == "cec-wallet-w21-s09-accepted-quote-v1",
            "GUI_S09_ACCEPTANCE_SCHEMA",
        )?;
        let bytes = ck(
            cec_api::decode(
                value["acceptance_b64"]
                    .as_str()
                    .ok_or("GUI_S09_ACCEPTANCE")?,
                cec_swap_core::nam_offer::MAX_PRIVATE_ENVELOPE,
            ),
            "GUI_S09_ACCEPTANCE_BYTES",
        )?;
        let acceptance = ck(Acceptance::from_json(&bytes), "GUI_S09_ACCEPTANCE")?;
        let selected = self
            .w21_swap_selection(1)?
            .ok_or("GUI_S09_TRADE_SELECTION")?;
        let terms = &selected.terms;
        need(
            acceptance.proposal.ad == advertisement
                && acceptance.agreement.offer.terms == *terms
                && terms.native_identity == advertisement.advertisement.issuer,
            "GUI_S09_EXPECTED_TERMS_AND_PEER",
        )?;
        let ad = directory.join("btc-external-advertisement.json");
        let acceptance = directory.join("btc-external-acceptance.json");
        let terms_path = directory.join("btc-external-terms.json");
        ck(setup::write_new(&ad, &public), "GUI_S09_AD_PIN")?;
        ck(
            setup::write_new(&acceptance, &bytes),
            "GUI_S09_ACCEPTANCE_PIN",
        )?;
        save(&terms_path, terms)?;

        let mut runtime = self.config(1, target, false)?;
        runtime["history_target"] = Value::Null;
        let runtime_path = directory.join("runtime.json");
        save(&runtime_path, &runtime)?;
        let m = meta(&self.root, 1)?;
        let id: Id = ck(serde_json::from_value(m["id"].clone()), "GUI_S09_VAULT_ID")?;
        let backend: Id = ck(
            serde_json::from_value(m["backend_id"].clone()),
            "GUI_S09_BACKEND_ID",
        )?;
        let opening = directory.join("opening.json");
        save(
            &opening,
            &json!({
                "vault_id_hex": hex::encode(id), "backend_id_hex": hex::encode(backend),
                "setup_command_id_hex": hex::encode(self.request(1).command_id),
                "password_slot_hex": hex::encode(SLOT),
            }),
        )?;
        save(
            &directory.join("native-selection.json"),
            &json!({
                "authorization": pin(&self.native.join("pndr-local-authorization.json"))?,
                "runtime": pin(&runtime_path)?, "opening": pin(&opening)?,
                "bitcoin_policy": selected.pin,
                "btc_route": {
                    "id":"btc_external", "terms":pin(&terms_path)?, "advertisement":pin(&ad)?,
                    "acceptance":pin(&acceptance)?, "cancellation":Value::Null,
                    "own_identity_hex":hex::encode(terms.external_identity),
                    "advertisement_digest_hex":hex::encode(ck(advertisement.digest(), "GUI_S09_AD_DIGEST")?),
                    "eth_policy":Value::Null,
                },
            }),
        )
    }
}
/// Called before genesis. Financial and negotiation keys stay in protected
/// custody. Independent fixture factors stay outside the managed vault paths;
/// generic private readers must continue to refuse managed account contents.
pub(super) fn identity(root: &Path) -> Check {
    need(
        cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
            || cec_core::pndr_swaps_s18_binding::is_fixture_root(root),
        "S09_EXACT_PROTECTED_ROOT",
    )?;
    new_dir(&root.join("w"))?;
    new_dir(&root.join("fixture-inputs"))?;
    let mut owners = serde_json::Map::new();
    let names: &[&str] = if cec_core::pndr_swaps_s18_binding::is_fixture_root(root) {
        &["alice", "bob", "carol", "validator3"]
    } else {
        &["alice", "bob", "carol"]
    };
    for (n, name) in names.iter().copied().enumerate() {
        let directory = vault(root, n);
        let inputs = fixture_inputs(root, n);
        need(
            !directory.exists() && !inputs.exists(),
            "S09_PROTECTED_IDENTITY_ALREADY_EXISTS",
        )?;
        new_dir(&inputs)?;
        let secret = Zeroizing::new(random());
        let id = random();
        let setup = ck(
            ProtectedSetup::create(
                &directory,
                id,
                Protection::Password {
                    slot: SLOT,
                    password: &*secret,
                },
                random(),
                random(),
                &format!(
                    "{} {name} independent protected owner",
                    if cec_core::pndr_swaps_s18_binding::is_fixture_root(root) {
                        "S18"
                    } else {
                        "S09"
                    }
                ),
            ),
            "S09_PROTECTED_CREATE",
        )?;
        let owner = ck(setup.public_owner(), "S09_PROTECTED_PUBLIC_OWNER")?;
        ck(
            setup::write_new(&inputs.join("fixture-password"), &*secret),
            "S09_PRIVATE_FACTOR_RETAIN",
        )?;
        save(
            &inputs.join("fixture.json"),
            &json!({"schema":if cec_core::pndr_swaps_s18_binding::is_fixture_root(root) {"cec-swaps-s18-protected-owner-v1"} else {"cec-swaps-s09-protected-owner-v1"},"id":id,"backend_id":random(),"owner_hex":hex::encode(owner)}),
        )?;
        owners.insert(name.into(), json!(hex::encode(owner)));
        if n == 3 {
            ck(
                setup::write_new(&inputs.join("operator-seed"), &random()),
                "S18_INDEPENDENT_OPERATOR_SEED",
            )?;
        }
    }
    save(
        &root.join("protected-owner-keys.json"),
        &json!({"schema":if cec_core::pndr_swaps_s18_binding::is_fixture_root(root) {"cec-swaps-s18-protected-owner-keys-v1"} else {"cec-swaps-s09-protected-owner-keys-v1"},"owners":owners}),
    )
}

impl Run {
    pub(super) fn s09_with_environment<T>(
        &self,
        f: impl FnOnce(&SetupEnvironment<'_>) -> Check<T>,
    ) -> Check<T> {
        let helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        f(&env)
    }
    pub(super) fn s09_binding(
        &self,
        n: usize,
        env: &SetupEnvironment<'_>,
    ) -> Check<AccountBinding> {
        let m = meta(&self.root, n)?;
        let opaque_id: Id = ck(
            serde_json::from_value(m["backend_id"].clone()),
            "S09_BACKEND_BINDING",
        )?;
        let c = self.genesis.ledger().context();
        Ok(AccountBinding {
            context: AccountContext::from_setup(env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id,
                version: 1,
                genesis: self.genesis.ledger().genesis_hash(),
                configuration: c.config,
                profile: c.profile,
            },
        })
    }
    pub(super) fn s09_with_selected<T>(
        &self,
        n: usize,
        f: impl FnOnce(&SelectedOwner, &SetupEnvironment<'_>) -> Check<T>,
    ) -> Check<T> {
        need(
            self.protected_swaps_journey() && n < self.protected_owner_count(),
            "S09_SELECTED_OWNER_SCOPE",
        )?;
        need(
            !(self.swaps_s18_journey()
                && n == 1
                && self.root.join("original-owner-offline.json").exists()),
            "S18_SOURCE_OWNER_UNAVAILABLE_NO_FALLBACK",
        )?;
        self.s09_with_environment(|env| {
            let pass = password(&self.root, n)?;
            let m = meta(&self.root, n)?;
            let id: Id = ck(serde_json::from_value(m["id"].clone()), "S09_VAULT_ID")?;
            let setup = ck(
                ProtectedSetup::open(&vault(&self.root, n), id, credential(&pass)),
                "S09_PROTECTED_OPEN",
            )?;
            let selected = ck(
                setup.selected_owner(
                    credential(&pass),
                    &self.s09_binding(n, env)?,
                    &self.request(n),
                    env,
                ),
                "S09_SELECTED_OWNER",
            )?;
            f(&selected, env)
        })
    }
    pub(super) fn s09_create_owner(&self, n: usize) -> Check {
        self.s09_create_owner_inner(n, false)
    }
    /// Resume only the authenticated S18 owner-zero failure before the archive
    /// backend was enrolled. The custody API rejects every other saved phase.
    pub(super) fn s18_continue_create(&self) -> Check {
        need(self.swaps_s18_journey(), "S18_CONTINUE_CREATE_EXACT_SCOPE")?;
        self.s09_create_owner_inner(0, true)?;
        for n in 1..self.protected_owner_count() {
            self.s09_create_owner(n)?;
        }
        save(
            &self.root.join("create-result.json"),
            &json!({"status":"PASS","owners":self.protected_owner_count(),"authenticated_genesis":true}),
        )
    }
    fn s09_create_owner_inner(&self, n: usize, resume_pre_enrollment: bool) -> Check {
        need(
            !resume_pre_enrollment || (self.swaps_s18_journey() && n == 0),
            "S18_CONTINUE_CREATE_OWNER_ZERO_ONLY",
        )?;
        self.s09_with_environment(|env| {
            let pass = password(&self.root, n)?;
            let m = meta(&self.root, n)?;
            let id: Id = ck(serde_json::from_value(m["id"].clone()), "S09_VAULT_ID")?;
            let mut setup = ck(
                ProtectedSetup::open(&vault(&self.root, n), id, credential(&pass)),
                "S09_PROTECTED_OPEN",
            )?;
            let binding = if resume_pre_enrollment {
                ck(
                    setup
                        .resume_pre_enrollment_binding(&self.request(n), env)
                        .inspect_err(|error| {
                            eprintln!(
                                "S18_PROTECTED_RESUME_PRE_ENROLLMENT owner={n} class={error}"
                            );
                        }),
                    "S18_PROTECTED_RESUME_PRE_ENROLLMENT",
                )?
            } else {
                self.s09_binding(n, env)?
            };
            let authenticated_owner = ck(setup.public_owner(), "S09_AUTHENTICATED_SETUP_OWNER")?;
            let mut wrong_owner = authenticated_owner;
            wrong_owner[0] ^= 1;
            need(
                matches!(
                    setup::protected_request_bytes_for_owner(&self.request(n), env, wrong_owner),
                    Err(crate::WalletError::Network)
                ),
                "S09_WRONG_PROTECTED_OWNER_MUST_REFUSE",
            )?;
            if !resume_pre_enrollment {
                ck(
                    setup
                        .initialize(credential(&pass), &binding, &self.request(n), env)
                        .inspect_err(|error| {
                            // WalletError displays closed error codes only. Keep
                            // custody, request bytes and credentials out of logs.
                            eprintln!("S09_PROTECTED_INITIALIZE owner={n} class={error}");
                        }),
                    "S09_PROTECTED_INITIALIZE",
                )?;
            }
            let selected = ck(
                setup
                    .enroll(credential(&pass), &binding, &self.request(n), env)
                    .inspect_err(|error| {
                        // Only the owner ordinal and closed WalletError class;
                        // no custody, credential or request contents escape.
                        eprintln!("S09_PROTECTED_ENROLL owner={n} class={error}");
                    }),
                "S09_PROTECTED_ENROLL",
            )?;
            need(
                hex::encode(ck(
                    crate::nam_owner_from_seed(
                        selected.secrets()[..32]
                            .try_into()
                            .map_err(|_| "S09_SELECTED_SEED_LENGTH")?,
                    ),
                    "S09_SELECTED_OWNER_ID",
                )?) == m["owner_hex"],
                "S09_GENESIS_SELECTED_IDENTITY",
            )
        })
    }
    /// Export only the existing service bootstrap on a private tmpfs. The
    /// independent protected financial store remains at its original location.
    pub(super) fn s09_service_bootstrap(&self) -> Check {
        let staging = self.root.join("service-inputs");
        new_dir(&staging)?;
        ck(
            crate::protected_worker::require_tmpfs(&staging),
            "S09_SERVICE_BOOTSTRAP_TMPFS",
        )?;
        new_dir(&staging.join("w"))?;
        new_dir(&self.root.join("public-contacts"))?;
        for n in 0..self.protected_owner_count() {
            self.s09_with_selected(n, |selected, _| {
                let directory = staging.join("w").join(protected_name(n));
                new_dir(&directory)?;
                ck(
                    selected.with_service_bootstrap(|original, backend, receive, change, _| {
                        for (name, bytes) in [
                            ("original", original.as_slice()),
                            ("recovery-backend", backend.as_slice()),
                            ("receive-key.cipher", receive),
                            ("change-key.cipher", change),
                        ] {
                            let path = directory.join(name);
                            if path.exists() {
                                if setup::read(&path, 65536)?.as_slice() != bytes {
                                    return Err(crate::WalletError::RecoveryGuarded);
                                }
                            } else {
                                setup::write_new(&path, bytes)?;
                            }
                        }
                        Ok(())
                    }),
                    "S09_SELECTED_SERVICE_BOOTSTRAP",
                )?;
                let public = self.root.join("public-contacts").join(protected_name(n));
                new_dir(&public)?;
                for name in [
                    "receive-bundle",
                    "change-bundle",
                    "receive-key.cipher",
                    "change-key.cipher",
                ] {
                    let path = selected.directory().join(name);
                    // Signed bundles are created by actual service protection,
                    // after this first bootstrap. Key ciphertexts already exist.
                    if name.ends_with("-bundle")
                        && !ck(selected.has_record(&path), "S09_RECEIVING_BUNDLE_STATE")?
                    {
                        continue;
                    }
                    let maximum = if name.ends_with("-bundle") {
                        cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
                    } else {
                        65536
                    };
                    let bytes = ck(
                        selected.read(&path, maximum),
                        "S09_SELECTED_PUBLIC_RECEIVING_DATA",
                    )?
                    .to_vec();
                    let dest = public.join(name);
                    if dest.exists() {
                        need(
                            read(&dest, 65536)? == bytes,
                            "S09_PUBLIC_RECEIVING_IMMUTABLE",
                        )?
                    } else {
                        ck(
                            setup::write_new(&dest, &bytes),
                            "S09_PUBLIC_RECEIVING_EXPORT",
                        )?;
                    }
                }
                Ok(())
            })?;
        }
        // Reexport may recreate only the same selected bootstrap after a
        // stopped disposable lifetime. save() compares an existing marker
        // byte-for-byte and never rewrites it.
        save(
            &self.root.join("service-bootstrap-result.json"),
            &json!({"schema":if self.swaps_s18_journey(){"cec-swaps-s18-service-bootstrap-v1"}else{"cec-swaps-s09-service-bootstrap-v1"},"owners":self.protected_owner_count(),"staging":staging,"scope":"PRIVATE_TMPFS_ORIGINAL_SERVICE_PROVISIONING"}),
        )
    }
    pub(super) fn s09_settings_value(
        &self,
        n: usize,
        change: bool,
        setup_mode: bool,
    ) -> Check<Value> {
        self.s09_with_selected(n,|selected,_| {
            let owner=self.owner(n); let endpoint=self.endpoint(n);
            let mut recipients=serde_json::Map::new();
            for recipient in 0..self.protected_owner_count() {
                let key=self.root.join("public-contacts").join(protected_name(recipient)).join("receive-key.cipher");
                let locator=hex::encode(Sha256::digest(read(&key,65536)?));
                recipients.insert(locator.clone(),json!({"enrollment":pin(&endpoint.join("routes").join(&locator).join("enrollment"))?,"key_cipher":pin(&key)?}));
            }
            let selected_pin=|name:&str,max:usize|->Check<PinnedFile> {
                let path=owner.join(name); let bytes=ck(selected.read(&path,max),"S09_SELECTED_PIN")?;
                Ok(PinnedFile{path,sha256_hex:hex::encode(Sha256::digest(&*bytes))})
            };
            let mut settings=json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":pin(&self.root.join("provider-setup-plan"))?,"endpoint_root":endpoint,
                "enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&endpoint.join("own-receive-enrollment"))?,"writer_context":pin(&endpoint.join("writer-context"))?,
                "original":selected_pin("original",160)?,"recovery_backend":selected_pin("recovery-backend",234)?,"clock":self.root.join("clock"),"recipients":recipients,
                "sender_key_cipher":selected_pin("change-key.cipher",65536)?,"discovery_original":pin(&endpoint.join(if change{"sender-original"}else{"own-receive-original"}))?,
                "discovery_key_cipher":selected_pin(if change{"change-key.cipher"}else{"receive-key.cipher"},65536)?,
                "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":self.until()?});
            if !setup_mode&&!change {
                if let Some(current)=self.input.get("current_discovery").filter(|v|!v.is_null()) {settings["current_discovery_worker"]=current.clone();}
            }
            Ok(settings)
        })
    }
    pub(super) fn s09_protect_owner(&self, n: usize) -> Check {
        // Finish this selected-settings read before acquiring the same vault
        // for protection; the owning protection path rechecks its exact pins.
        let settings: ServiceSettings = ck(
            serde_json::from_value(self.s09_settings_value(n, false, true)?),
            "S09_SETUP_SETTINGS",
        )?;
        self.s09_with_selected(n,|selected,env| {
            let trust=self.owner(n).join("history-trust");
            // The source is independently authenticated by the existing current
            // history format; pin it under the selected account's record key.
            let c=self.genesis.initialization_trust();
            let authorization=read(&self.native.join("pndr-local-authorization.json"),262144)?;
            let manifest:Value=ck(serde_json::from_slice(&authorization),"S09_HISTORY_LOCAL_BINDING")?;
            let helper=self.role("helper")?;
            let value=json!({"schema":if self.swaps_s18_journey(){crate::pndr_owner_restore::SWAPS_S18_HISTORY_SOURCE_SCHEMA}else{crate::pndr_owner_restore::SWAPS_S09_HISTORY_SOURCE_SCHEMA},
                "history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,"profile":if self.swaps_s18_journey(){"swaps-s18-local-v1"}else{"swaps-s09-local-v1"},
                "source":{"schema":crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA,"engine_genesis_sha256_hex":hex::encode(self.genesis.engine_sha256()),"address":self.input["history_address"]},
                "genesis_artifact_hex":hex::encode(c.genesis.artifact),"proof_hex":hex::encode(c.genesis.proof),"policy_hex":hex::encode(c.genesis.policy),"descriptor_hex":hex::encode(c.descriptor),
                "local_authorization_b64":cec_api::encode(&authorization)},
                "history_helper_path":helper.path,"history_helper_sha256_hex":helper.sha256_hex,"binding":manifest["pndr_binding"]});
            let raw=ck(serde_json::to_vec(&value),"S09_HISTORY_ENCODING")?;
            ck(selected.retain(&trust,&raw,262144),"S09_SELECTED_HISTORY_SOURCE")?;
            let enrollment=ck(selected.protect(&self.request(n),env,settings,trust).inspect_err(|error| {
                // Closed WalletError code only; the phase stderr stays private.
                eprintln!("S09_PROTECTED_RECEIVING owner={n} class={error}");
            }),"S09_PROTECTED_RECEIVING")?;
            let saved=self.owner(n).join("saved");new_dir(&saved)?;
            let report=ck(selected.save_recovery(&enrollment,&saved.join("original-kit.cec"),&saved.join("original-card.cec")),"S09_SAVE_PROTECTED_RECOVERY")?;
            need(report.report.read_back_authenticated,"S09_PROTECTED_RECOVERY_READBACK")?;
            let public=self.root.join("public-contacts").join(protected_name(n));
            new_dir(&public)?;
            for name in ["receive-bundle","change-bundle"] {
                let bytes=ck(selected.read(&self.owner(n).join(name),cec_crypto::pndr_contacts::BUNDLE_BODY_LEN+64),"S09_PROTECTED_RECEIVING_BUNDLE")?;
                let destination=public.join(name);
                if destination.exists() {need(read(&destination,16384)?==*bytes,"S09_PUBLIC_BUNDLE_IMMUTABLE")?;}
                else {ck(setup::write_new(&destination,&bytes),"S09_PUBLIC_BUNDLE_EXPORT")?;}
            }
            // The authenticated saved card and exported signed bundles already
            // serve S09. Preserve any old duplicate JSON as evidence without
            // reading or rewriting a managed path through generic file APIs.
            Ok(())
        })
    }
    pub(super) fn s09_published(
        &self,
        n: usize,
        config: &Value,
        parent: Option<Instant>,
    ) -> Check<Owner> {
        self.s09_with_selected(n, |selected, env| {
            let settings: ServiceSettings = ck(
                serde_json::from_value(config["services"].clone()),
                "S09_OPEN_SETTINGS",
            )?;
            let current = ck(
                selected.open_current(
                    &self.request(n),
                    env,
                    &settings,
                    parent.unwrap_or(fees::phase_deadline()?),
                ),
                "S09_SELECTED_CURRENT_OPEN",
            )?;
            Ok(Owner {
                wallet: current.wallet,
                view: current.view,
                root: self.owner(n),
            })
        })
    }
}
impl Run {
    pub(super) fn s09_retain_private(
        &self,
        n: usize,
        name: &str,
        bytes: &[u8],
        max: usize,
    ) -> Check<PinnedFile> {
        need(
            matches!(
                name,
                "swap-external-key" | "swap-secret" | "swap-external-selection.json"
            ),
            "S09_PRIVATE_SELECTION_NAME",
        )?;
        self.s09_with_selected(n, |selected, _| {
            let path = self.owner(n).join(name);
            ck(
                selected.retain(&path, bytes, max),
                "S09_PRIVATE_SELECTION_RETAIN",
            )?;
            Ok(PinnedFile {
                path,
                sha256_hex: hex::encode(Sha256::digest(bytes)),
            })
        })
    }
    pub(super) fn s09_card(&self, n: usize, change: bool) -> Check<(String, Vec<u8>)> {
        need(
            self.protected_swaps_journey() && n < self.protected_owner_count(),
            "S09_PUBLIC_CARD_SCOPE",
        )?;
        let name = if change {
            "change-bundle"
        } else {
            "receive-bundle"
        };
        // Protection exports these exact immutable signed public bytes from
        // selected custody. Active frontends need no peer or self vault access;
        // the owner VerifyContact boundary independently checks the bundle.
        let raw = read(
            &self
                .root
                .join("public-contacts")
                .join(protected_name(n))
                .join(name),
            16384,
        )?;
        need(
            raw.starts_with(b"PNDRS08B\x02") && raw.len() >= 43,
            "S09_RECEIVING_BUNDLE",
        )?;
        Ok((hex::encode(&raw[11..43]), raw))
    }
    pub(super) fn s09_adjust_config(&self, n: usize, value: &mut Value) -> Check {
        value["owner_root"] = json!(self.owner(n));
        value["socket"] = json!(self.owner(n).join("owner.sock"));
        let path = self.owner(n).join("swap-external-selection.json");
        if path.exists() {
            value["swap_external"] = self.s09_with_selected(n, |selected, _| {
                let raw = ck(selected.read(&path, 32768), "S09_SELECTED_EXTERNAL_POLICY")?;
                Ok(json!(PinnedFile {
                    path: path.clone(),
                    sha256_hex: hex::encode(Sha256::digest(&*raw))
                }))
            })?;
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) schema: String,
    pub(super) sequence: u64,
    pub(super) label: String,
    pub(super) action: String,
    #[serde(default)]
    pub(super) operation: Option<crate::swap_owner::Command>,
    #[serde(default)]
    pub(super) original_label: Option<String>,
    #[serde(default)]
    pub(super) recipient: Option<usize>,
    #[serde(default)]
    pub(super) amount: Option<u64>,
    #[serde(default)]
    pub(super) fee: Option<u64>,
    #[serde(default)]
    pub(super) transaction: Option<String>,
    #[serde(default)]
    pub(super) contact: Option<usize>,
    #[serde(default)]
    pub(super) approve: Option<bool>,
    #[serde(default)]
    lose_reply: Option<bool>,
    #[serde(default)]
    pub(super) selector: Option<crate::pndr_disclosure::DisclosureSelector>,
    #[serde(default)]
    pub(super) preview_digest_hex: Option<String>,
}
pub(super) fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || v == b'-')
}
pub(super) fn original(
    client: &RuntimeClient,
    directory: &Path,
    label: &str,
) -> Check<RetainedCommand> {
    need(valid_label(label), "S09_ORIGINAL_LABEL")?;
    let id = String::from_utf8(read(&directory.join(format!("{label}.retained")), 64)?)
        .map_err(|_| "S09_RETAINED_ID")?;
    ck(client.load(&id), "S09_LOAD_EXACT_ORIGINAL")
}
fn deliver(
    wallet: &impl ResidentWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    retained: &RetainedCommand,
) -> Check<RuntimeResponse> {
    use crate::interactive_authority::{ActionClass, classify};
    if matches!(classify(retained.command()), ActionClass::Read) {
        return ck(client.deliver_once(retained), "S09_READ_ONCE");
    }
    let preview = ck(
        wallet.preview_command(session, retained.command()),
        "S09_EXACT_COMMAND_PREVIEW",
    )?;
    let approval = ck(
        wallet.approve(session, &preview),
        "S09_ONE_USE_OWNER_APPROVAL",
    )?;
    ck(
        client.deliver_once_authorized(retained, &approval),
        "S09_DELIVER_EXACT_APPROVED_COMMAND",
    )
}
fn retain_and_deliver(
    wallet: &impl ResidentWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    requests: &Path,
    label: &str,
    command: TypedRuntimeCommand,
) -> Check<(RetainedCommand, RuntimeResponse)> {
    let path = requests.join(format!("{label}.retained"));
    if path.exists() {
        let retained = original(client, requests, label)?;
        need(
            ck(
                serde_json::to_vec(retained.command()),
                "S09_ORIGINAL_ENCODING",
            )? == ck(serde_json::to_vec(&command), "S09_COMMAND_ENCODING")?,
            "S09_IMMUTABLE_ORIGINAL_COMMAND",
        )?;
        let response = ck(client.query_original(&retained), "S09_QUERY_ORIGINAL_ONLY")?;
        return Ok((retained, response));
    }
    let retained = ck(client.retain(command), "S09_RETAIN_BEFORE_DELIVERY")?;
    ck(
        setup::write_new(&path, retained.local_request_id().as_bytes()),
        "S09_RETAINED_ID_DURABLE",
    )?;
    let response = deliver(wallet, session, client, &retained)?;
    Ok((retained, response))
}
impl Run {
    fn s09_resident(&self, n: usize, target: u64) -> Check {
        need(
            self.protected_swaps_journey() && n < self.protected_owner_count(),
            "S09_RESIDENT_EXACT_SCOPE",
        )?;
        need(
            !(self.is_gui_swap_fixture()
                && n == 1
                && self.root.join("desktop/selection.json").exists()),
            "GUI_S09_DESKTOP_IS_SOLE_BOB_CONSUMER",
        )?;
        need(
            !(self.swaps_s18_journey()
                && n == 1
                && self.root.join("original-owner-offline.json").exists()),
            "S18_SOURCE_OWNER_UNAVAILABLE_NO_FALLBACK",
        )?;
        let deadline = fees::phase_deadline()?;
        let pass = password(&self.root, n)?;
        let m = meta(&self.root, n)?;
        let id: Id = ck(serde_json::from_value(m["id"].clone()), "S09_VAULT_ID")?;
        // Read settings before opening the resident's selected custody. Start
        // still authenticates the exact selected configuration and fresh pins.
        let mut config = self.config(n, target, false)?;
        // A resident follows successive committed heads. Finite observation
        // openings keep their exact target through s09_with_managed.
        config["history_target"] = Value::Null;
        let configuration: OwnerRuntimeConfig =
            ck(serde_json::from_value(config), "S09_RESIDENT_CONFIG")?;
        let opened = Instant::now();
        let (mut wallet, session, mut w21) = if let Some(selected) = self.w21_swap_selection(n)? {
            let W21SwapWallet {
                mut wallet,
                session,
                network,
                account,
            } = self.w21_open_swap_wallet(n, &pass)?;
            let quote = ck(
                wallet.open_swap_quote_context(
                    &session,
                    &network,
                    &account,
                    &selected.terms.context,
                    credential(&pass),
                ),
                "W21_S09_SELECTED_QUOTE_CONTEXT",
            )?;
            let (parent, ready) = match native_ready_handoff()? {
                Some((parent, hook)) => {
                    need(parent <= deadline, "W21_S09_ORIGINAL_NATIVE_PARENT")?;
                    (parent, Some(hook))
                }
                None => (deadline, None),
            };
            let runtime = ck(
                wallet
                    .start_native_bitcoin_swaps_inner(
                        &session,
                        configuration,
                        parent,
                        &network,
                        &account,
                        &selected.terms.context,
                        selected.role,
                        &selected.pin,
                        credential(&pass),
                        ready,
                    )
                    .inspect_err(|error| {
                        eprintln!("W21_S09_RESIDENT_START owner={n} class={error}")
                    }),
                "W21_S09_TYPED_RESIDENT_START",
            )?;
            (
                wallet,
                session,
                Some(W21ResidentSwap {
                    runtime,
                    network,
                    account,
                    selected,
                    quote,
                }),
            )
        } else {
            let (mut wallet, session) = self.s09_with_environment(|env| {
                ck(
                    NativeWallet::open(
                        &vault(&self.root, n),
                        id,
                        credential(&pass),
                        &self.s09_binding(n, env)?,
                        &self.request(n),
                        env,
                    ),
                    "S09_NATIVE_CURRENT_AUTHENTICATION",
                )
            })?;
            let started = if let Some((parent, hook)) = native_ready_handoff()? {
                need(parent <= deadline, "S09_ORIGINAL_NATIVE_PARENT")?;
                wallet.start_with_native_ready(&session, configuration, parent, hook)
            } else {
                wallet.start(&session, configuration, deadline)
            };
            ck(
                started.inspect_err(|error| {
                    // WalletError Display is a closed code, never factor material.
                    eprintln!("S09_PROTECTED_RESIDENT_START owner={n} class={error}");
                }),
                "S09_PROTECTED_RESIDENT_START",
            )?;
            (wallet, session, None)
        };
        eprintln!(
            "S09_TIMING stage=PROTECTED_OWNER_OPEN owner={n} elapsed_ms={} scope=authenticated_vault_selected_owner_runtime_locked_audits",
            opened.elapsed().as_millis()
        );
        let result = (|| {
            let directory = self.root.join(format!("resident-{n}"));
            new_dir(&directory)?;
            let inbox = directory.join("inbox");
            new_dir(&inbox)?;
            let results = directory.join("results");
            new_dir(&results)?;
            let requests = directory.join("requests");
            new_dir(&requests)?;
            let clients = self.owner(n).join("client");
            new_dir(&clients)?;
            let client = ck(
                wallet.runtime_client(&session, &self.owner(n).join("owner.sock"), &clients),
                "S09_NATIVE_MANAGED_CLIENT",
            )?;
            // A new opening keeps the exact old client/originals. Its queue is
            // continued after the last complete response; never reset on reopen.
            let mut sequence = 1u64;
            while results.join(format!("{sequence:06}.json")).exists() {
                sequence = sequence.checked_add(1).ok_or("S09_QUEUE_LIMIT")?;
            }
            let ready = directory.join(format!("ready-{sequence:06}.json"));
            save(
                &ready,
                &json!({"schema":if self.swaps_s18_journey() {"cec-swaps-s18-resident-ready-v1"} else {"cec-swaps-s09-resident-ready-v1"},"owner":n,"next_sequence":sequence,"managed_one_use_authority":true,"socket":self.owner(n).join("owner.sock")}),
            )?;
            loop {
                need(Instant::now() < deadline, "S09_RESIDENT_ORIGINAL_PARENT")?;
                let path = inbox.join(format!("{sequence:06}.json"));
                if !path.exists() {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                let raw = read(&path, 262144)?;
                let request: Request =
                    ck(serde_json::from_slice(&raw), "S09_RESIDENT_REQUEST_CODEC")?;
                need(
                    request.schema
                        == (if self.swaps_s18_journey() {
                            "cec-swaps-s18-resident-request-v1"
                        } else {
                            "cec-swaps-s09-resident-request-v1"
                        })
                        && request.sequence == sequence
                        && valid_label(&request.label)
                        && (self.swaps_s18_journey() || self.is_w21_swap_fixture()
                            || request.approve.is_none()
                                && request.selector.is_none()
                                && request.preview_digest_hex.is_none())
                        && (self.is_w21_swap_fixture() || request.lose_reply.is_none()),
                    "S09_RESIDENT_REQUEST_SCOPE",
                )?;
                let mut stop = false;
                let command_started = Instant::now();
                let outcome = match request.action.as_str() {
                    "swap" | "bitcoin_claim_sign" | "timeline" | "continue_swap" | "query"
                    | "inspect_bitcoin_claim_retry" | "retry_bitcoin_claim_sign"
                        if w21.is_some() =>
                    {
                        self.w21_resident_swap(
                            n,
                            &pass,
                            &wallet,
                            &session,
                            &client,
                            &requests,
                            &request,
                            w21.as_mut().ok_or("W21_S09_SELECTED_RUNTIME")?,
                        )
                    }
                    "swap" | "bitcoin_claim_sign"
                        if self.is_w21_swap_fixture()
                            && !matches!(
                                request.operation.as_ref(),
                                Some(crate::swap_owner::Command::Offer {
                                    operation: crate::swap_offer::Command::Identity { .. }
                                        | crate::swap_offer::Command::Publish { .. }
                                        | crate::swap_offer::Command::Preview { .. }
                                        | crate::swap_offer::Command::Status { .. }
                                        | crate::swap_offer::Command::Query { .. },
                                })
                            ) =>
                    {
                        Err("W21_S09_TYPED_RESIDENT_REQUIRED".into())
                    }
                    _ => self.s09_resident_command(
                        n, &wallet, &session, &client, &requests, &request, &mut stop,
                    ),
                };
                let response = match outcome {
                    Ok(value) => json!({"ok":true,"result":value}),
                    Err(class) => json!({"ok":false,"error_class":class}),
                };
                save(
                    &results.join(format!("{sequence:06}.json")),
                    &json!({"schema":if self.swaps_s18_journey() {"cec-swaps-s18-resident-result-v1"} else {"cec-swaps-s09-resident-result-v1"},"owner":n,"sequence":sequence,"label":request.label,"request_sha256":hex::encode(Sha256::digest(&raw)),"elapsed_ms":command_started.elapsed().as_millis(),"outcome":response}),
                )?;
                if stop {
                    return Ok(());
                }
                sequence = sequence.checked_add(1).ok_or("S09_QUEUE_LIMIT")?;
            }
        })();
        let report =
            ck(wallet.lock(), "S09_NATIVE_RESIDENT_LOCK")?.ok_or("S09_RESIDENT_STOP_REPORT")?;
        let path = self
            .root
            .join(self.unused_label(&format!("s09-resident-{n}-stop"))?);
        save(&path.with_extension("json"), &report)?;
        need(
            report.terminal_error.is_none() && report.unfinished_workers == 0,
            "S09_RESIDENT_STOP_UNHEALTHY",
        )?;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn w21_resident_swap(
        &self,
        n: usize,
        pass: &[u8],
        wallet: &NativeWallet,
        session: &Session,
        client: &RuntimeClient,
        requests: &Path,
        request: &Request,
        lane: &mut W21ResidentSwap,
    ) -> Check<Value> {
        use crate::swap_owner::{Command as Swap, ExternalCommand};
        let label = &request.label;
        let lose_reply = request.lose_reply == Some(true);
        if matches!(
            request.action.as_str(),
            "inspect_bitcoin_claim_retry" | "retry_bitcoin_claim_sign"
        ) {
            let retry = request.action == "retry_bitcoin_claim_sign";
            need(
                n == 2
                    && request.original_label.as_deref() == Some("external-claim-sign")
                    && request.approve == retry.then_some(true)
                    && request.operation.is_none()
                    && request.lose_reply.is_none()
                    && label != "external-claim-sign",
                "W21_S09_EXACT_REFUSED_BITCOIN_CLAIM_SIGN",
            )?;
            let retained = original(client, requests, "external-claim-sign")?;
            let prior_path = self
                .swap_result_directory(n)
                .join("external-claim-sign.json");
            let prior: OperatorResult = ck(
                serde_json::from_slice(&read(&prior_path, 262144)?),
                "W21_S09_ORIGINAL_REFUSAL_EVIDENCE",
            )?;
            let expected = ck(
                OperatorResult::before_delivery(client, &retained),
                "W21_S09_ORIGINAL_CLAIM_SIGN_IDENTITY",
            )?;
            need(
                prior.schema == expected.schema
                    && prior.local_request_id == expected.local_request_id
                    && prior.retained_request_file == expected.retained_request_file
                    && prior.original_command_id == expected.original_command_id,
                "W21_S09_ORIGINAL_REFUSAL_RETAINED_IDENTITY",
            )?;
            let original_reply_sha256: Id = Sha256::digest(ck(
                serde_json::to_vec(&prior.response),
                "W21_S09_ORIGINAL_REFUSAL_BYTES",
            )?)
            .into();
            let marker = requests.join(format!(
                "{}.bitcoin-claim-sign-after-fresh-history-v1.json",
                retained.local_request_id()
            ));
            if retry {
                need(
                    !marker.exists(),
                    "W21_S09_SIGN_RETRY_REQUIRES_ORIGINAL_RECONCILIATION",
                )?;
            }
            let actions = ck(
                lane.runtime.actions(wallet, &lane.network, &lane.account),
                "W21_S09_SELECTED_ACTIONS",
            )?;
            let maximum_cec_age = lane.selected.terms.timing.max_observation_age;
            let mut evidence = None;
            let response = if retry {
                let response = ck(
                    actions.retry_fixture_bitcoin_claim_sign(
                        &retained,
                        maximum_cec_age,
                        credential(pass),
                        |witness| {
                            if witness.original_reply_sha256 != original_reply_sha256 {
                                return Err(crate::WalletError::RecoveryGuarded);
                            }
                            let record = serde_json::to_vec(&json!({
                                "schema":"cec-wallet-w21-s09-bitcoin-claim-sign-retry-v1",
                                "local_request_id":retained.local_request_id(),
                                "command_request_sha256":retained.request_sha256_hex(),
                                "before_sign":witness,
                            }))
                            .map_err(|_| crate::WalletError::Artifact)?;
                            setup::write_new(&marker, &record)?;
                            evidence = Some(
                                serde_json::to_value(witness)
                                    .map_err(|_| crate::WalletError::Artifact)?,
                            );
                            Ok(())
                        },
                    ),
                    "W21_S09_SAME_ORIGINAL_BITCOIN_CLAIM_SIGN",
                )?;
                let mut output = expected;
                output.response = response.clone();
                save(
                    &self.swap_result_directory(n).join(format!("{label}.json")),
                    &output,
                )?;
                Some(response)
            } else {
                let witness = ck(
                    actions.inspect_fixture_bitcoin_claim_retry(&retained, maximum_cec_age),
                    "W21_S09_UNSIGNED_ORIGINAL_BITCOIN_CLAIM",
                )?;
                need(
                    witness.original_reply_sha256 == original_reply_sha256,
                    "W21_S09_ORIGINAL_REFUSAL_RESPONSE_MATCH",
                )?;
                evidence = Some(ck(
                    serde_json::to_value(witness),
                    "W21_S09_BITCOIN_RETRY_WITNESS_CODEC",
                )?);
                None
            };
            let evidence = evidence.ok_or("W21_S09_ORIGINAL_BITCOIN_ATTEMPT_WITNESS")?;
            return Ok(json!({"local_request_id":retained.local_request_id(),
                "command_request_sha256":retained.request_sha256_hex(),"attempt":evidence["attempt"],
                "before_sign":evidence,"response":response}));
        }
        if request.action == "query" {
            need(!lose_reply, "W21_S09_QUERY_IS_NOT_DELIVERY")?;
            let original_label = request
                .original_label
                .as_deref()
                .filter(|label| valid_label(label))
                .ok_or("W21_S09_ORIGINAL_LABEL")?;
            let retained = original(client, requests, original_label)?;
            let is_native_swap = matches!(
                retained.command(),
                TypedRuntimeCommand::Swap {
                    operation: Swap::Fund { .. }
                        | Swap::ProtectiveClaim { .. }
                        | Swap::Refund { .. },
                }
            );
            let response = if is_native_swap {
                let id = ck(
                    hex::decode(retained.command_id().ok_or("W21_S09_ORIGINAL_COMMAND")?),
                    "W21_S09_ORIGINAL_ID",
                )?;
                let actions = ck(
                    lane.runtime.actions(wallet, &lane.network, &lane.account),
                    "W21_S09_SELECTED_ACTIONS",
                )?;
                ck(
                    actions.query_original_fixture(ck(id.try_into(), "W21_S09_ORIGINAL_ID")?),
                    "W21_S09_TYPED_QUERY_ORIGINAL",
                )?
            } else {
                ck(
                    client.query_original(&retained),
                    "W21_S09_EXACT_RETAINED_QUERY",
                )?
            };
            let mut output = ck(
                OperatorResult::before_delivery(client, &retained),
                "W21_S09_QUERY_RESULT",
            )?;
            output.response = response;
            new_dir(&self.swap_result_directory(n))?;
            save(
                &self.swap_result_directory(n).join(format!("{label}.json")),
                &output,
            )?;
            return Ok(
                json!({"local_request_id":retained.local_request_id(),"command_id":retained.command_id(),"command_request_sha256":retained.request_sha256_hex(),"response":output.response}),
            );
        }
        if request.action == "timeline" {
            let Some(Swap::Status {
                trade_id_hex: Some(trade),
            }) = &request.operation
            else {
                return Err("W21_S09_TIMELINE_TRADE".into());
            };
            need(
                request.approve.is_none() && !lose_reply,
                "W21_S09_PASSIVE_TIMELINE_ONLY",
            )?;
            let actions = ck(
                lane.runtime.actions(wallet, &lane.network, &lane.account),
                "W21_S09_SELECTED_ACTIONS",
            )?;
            return Ok(
                json!({"timeline":ck(actions.timeline(hash(trade)?), "W21_S09_TYPED_PASSIVE_TIMELINE")?}),
            );
        }

        if request.action == "continue_swap" {
            need(
                request.approve == Some(true) && !lose_reply,
                "W21_S09_EXPLICIT_RECONCILIATION",
            )?;
            let label = request
                .original_label
                .as_deref()
                .filter(|label| valid_label(label))
                .ok_or("W21_S09_ORIGINAL_LABEL")?;
            let retained = original(client, requests, label)?;
            let id = ck(
                hex::decode(retained.command_id().ok_or("W21_S09_ORIGINAL_COMMAND")?),
                "W21_S09_ORIGINAL_ID",
            )?;
            let actions = ck(
                lane.runtime.actions(wallet, &lane.network, &lane.account),
                "W21_S09_SELECTED_ACTIONS",
            )?;
            let mut preview = ck(
                actions.preview_reconcile(ck(id.try_into(), "W21_S09_ORIGINAL_ID")?),
                "W21_S09_RECONCILIATE_ORIGINAL_FIRST",
            )?;
            ck(
                actions.publish_preview(&mut preview, |_| ()),
                "W21_S09_RECONCILIATION_REVIEW",
            )?;
            let approved = ck(
                actions.approve(preview, credential(pass)),
                "W21_S09_EXACT_RECONCILIATION_CONSENT",
            )?;
            let response = ck(
                actions.deliver_fixture(approved, false),
                "W21_S09_CONTINUE_EXACT_ORIGINAL",
            )?;
            return Ok(json!({"local_request_id":retained.local_request_id(),"response":response}));
        }

        let mut operation = request
            .operation
            .clone()
            .ok_or("W21_S09_SELECTED_SWAP_ACTION")?;
        if request.action == "bitcoin_claim_sign" {
            need(n == 2, "W21_S09_NATIVE_CONTRIBUTOR_SECRET_CUSTODY")?;
            let Swap::External {
                operation: ExternalCommand::SignBitcoin { preimage_hex, .. },
                ..
            } = &mut operation
            else {
                return Err("W21_S09_EXACT_BITCOIN_CLAIM_SIGN".into());
            };
            need(preimage_hex.is_none(), "W21_S09_PREIMAGE_WALLET_ONLY")?;
            let secret = ck(
                wallet.read_secret(session, &self.owner(n).join("swap-secret"), 32),
                "W21_S09_ORIGINAL_PREIMAGE",
            )?;
            need(secret.len() == 32, "W21_S09_EXACT_PREIMAGE_LENGTH")?;
            *preimage_hex = Some(hex::encode(&*secret));
        }
        if matches!(
            &operation,
            Swap::Status { .. }
                | Swap::Offer {
                    operation: crate::swap_offer::Command::Preview { .. }
                        | crate::swap_offer::Command::Status { .. }
                        | crate::swap_offer::Command::Query { .. }
                }
        ) {
            need(!lose_reply, "W21_S09_LOST_REPLY_ONLY_ON_CLAIM")?;
            let response = ck(
                client.managed_call(TypedRuntimeCommand::Swap { operation }, None),
                "W21_S09_EXPLICIT_OWNER_READ",
            )?;
            return Ok(json!({"response":response}));
        }
        need(
            operation.valid()
                && operation.admission().is_none()
                && (!lose_reply || matches!(&operation, Swap::ProtectiveClaim { .. }))
                && request.approve.is_some(),
            "W21_S09_EXACT_MANUAL_ACTION",
        )?;
        let original_label_path = requests.join(format!("{label}.retained"));
        if original_label_path.exists() {
            let retained = original(client, requests, label)?;
            if let Some(original_id) = retained.command_id() {
                match &mut operation {
                    Swap::Fund { command_id, .. }
                    | Swap::ProtectiveClaim { command_id, .. }
                    | Swap::Refund { command_id, .. } => *command_id = original_id.into(),
                    _ => (),
                }
            }
            let selected = Zeroizing::new(ck(
                serde_json::to_vec(&TypedRuntimeCommand::Swap { operation }),
                "W21_S09_SELECTED_COMMAND_ENCODING",
            )?);
            let saved = Zeroizing::new(ck(
                serde_json::to_vec(retained.command()),
                "W21_S09_RETAINED_COMMAND_ENCODING",
            )?);
            need(
                selected == saved,
                "W21_S09_EXACT_ORIGINAL_COMMAND_UNCHANGED",
            )?;
            let response = if retained.command_id().is_some() {
                ck(
                    client.query_original(&retained),
                    "W21_S09_READ_PREVIOUS_ORIGINAL",
                )?
            } else {
                ck(
                    client.recorded_response(&retained),
                    "W21_S09_RECORDED_ORIGINAL",
                )?
                .ok_or("W21_S09_UNKNOWN_ORIGINAL")?
            };
            return Ok(
                json!({"local_request_id":retained.local_request_id(),"command_id":retained.command_id(),"command_request_sha256":retained.request_sha256_hex(),"response":response}),
            );
        }
        let quote = if matches!(&operation, Swap::Approve { .. } | Swap::Fund { .. }) {
            Some(lane.read_fixed_quote(&self.root, wallet, &operation)?)
        } else {
            None
        };
        let actions = ck(
            lane.runtime.actions(wallet, &lane.network, &lane.account),
            "W21_S09_SELECTED_ACTIONS",
        )?;
        let mut preview = match operation {
            Swap::Approve { .. } => {
                actions.preview_terms(&lane.quote, quote.as_ref().ok_or("W21_S09_TERMS_QUOTE")?)
            }
            Swap::Fund {
                approval_id_hex,
                claimant_root_hex,
                fee,
                ..
            } => actions.preview_fund(
                &lane.quote,
                quote.as_ref().ok_or("W21_S09_FUND_QUOTE")?,
                hash(&approval_id_hex)?,
                hash(&claimant_root_hex)?,
                fee,
            ),
            Swap::ProtectiveClaim {
                trade_id_hex, fee, ..
            } => actions.preview_claim(hash(&trade_id_hex)?, fee),
            Swap::Refund {
                trade_id_hex, fee, ..
            } if self.is_gui_swap_fixture()
                && n == 2
                && label == "gui-peer-premature-native-refund" =>
            {
                need(
                    request.approve == Some(false) && fee == 1,
                    "GUI_S09_PREVIEW_ONLY_REFUND",
                );
                let trade = hash(&trade_id_hex)?;
                let before = ck(actions.timeline(trade), "GUI_S09_FUNDED_REFUND_TIMELINE")?;
                let refund_time = before.deadlines.cec_refund_at;
                let now = before
                    .cec
                    .cut
                    .consensus_seconds
                    .ok_or("GUI_S09_REFUND_SIGNED_CLOCK")?;
                need(
                    before.role == Role::NativeContributor
                        && before.cec.originals.iter().any(|row| {
                            row.action == crate::native_swap_timeline::CecSwapAction::Fund
                                && row.inclusion.as_ref().is_some_and(|cut| cut.successor.is_some())
                        })
                        && before.cec.resolution_transaction.is_none()
                        && !before.cec.action_guarded
                        && before.cec.refund_time_reached == Some(false)
                        && now < refund_time,
                    "GUI_S09_FUNDED_SAME_ROLE_REFUND_BEFORE_SIGNED_MATURITY",
                )?;
                need(
                    matches!(
                        actions.preview_refund(trade, fee),
                        Err(crate::native_session::NativeSwapActionError::Client(
                            crate::runtime_client::ClientError::RuntimeRefused
                        ))
                    ),
                    "GUI_S09_PREMATURE_REFUND_NEEDS_ACTUAL_OWNER_REFUSAL",
                )?;
                let after = ck(actions.timeline(trade), "GUI_S09_REFUND_UNCHANGED_TIMELINE")?;
                need(
                    ck(
                        serde_json::to_vec(&before.cec.originals),
                        "GUI_S09_REFUND_ORIGINALS",
                    )? == ck(
                        serde_json::to_vec(&after.cec.originals),
                        "GUI_S09_REFUND_ORIGINALS",
                    )? && after.cec.resolution_transaction.is_none(),
                    "GUI_S09_REFUND_PREVIEW_HAS_NO_NEW_ORIGINAL_OR_EFFECT",
                )?;
                return Ok(json!({"status":"PASS", "trade_id_hex":trade_id_hex,
                    "verified_height":before.cec.cut.height, "consensus_seconds":now,
                    "refund_at":refund_time, "fee":fee, "retained":false, "dispatched":false}));
            }
            Swap::Refund {
                trade_id_hex, fee, ..
            } => actions.preview_refund(hash(&trade_id_hex)?, fee),
            other => actions.preview_fixture_owner_command(other),
        }
        .map_err(|error| {
            eprintln!("W21_S09_ACTION_PREVIEW owner={n} class={error}");
            "W21_S09_ACTION_PREVIEW"
        })?;
        let reviewed = ck(
            ck(
                actions.publish_preview(&mut preview, |review| serde_json::to_value(review)),
                "W21_S09_NATIVE_ACTION_DISPLAY",
            )?,
            "W21_S09_ACTION_DISPLAY_CODEC",
        )?;
        if request.approve == Some(false) {
            return Ok(
                json!({"state":"OWNER_DENIED","approved":false,"retained":false,"dispatched":false,"review":reviewed}),
            );
        }
        let approved = ck(
            actions.approve(preview, credential(pass)),
            "W21_S09_CURRENT_FACTOR_EXACT_APPROVAL",
        )?;
        let id = approved.retained_id().to_owned();
        let retained = ck(client.load(&id), "W21_S09_OWNER_RETAINED_BYTES")?;
        ck(
            setup::write_new(&original_label_path, id.as_bytes()),
            "W21_S09_RETAINED_ORIGINAL_LABEL",
        )?;
        let response = ck(
            actions.deliver_fixture(approved, lose_reply),
            "W21_S09_DELIVER_ORIGINAL_ONCE",
        )?;
        if lose_reply {
            need(
                matches!(response.status, crate::runtime_ipc::ResponseStatus::Unknown),
                "W21_S09_REAL_CLAIM_REPLY_LOSS",
            )?;
        }
        let mut output = ck(
            OperatorResult::before_delivery(client, &retained),
            "W21_S09_ORIGINAL_RESULT",
        )?;
        output.response = response;
        new_dir(&self.swap_result_directory(n))?;
        save(
            &self.swap_result_directory(n).join(format!("{label}.json")),
            &output,
        )?;
        Ok(
            json!({"local_request_id":id,"command_id":retained.command_id(),"command_request_sha256":retained.request_sha256_hex(),"response":output.response,"review":reviewed}),
        )
    }

    pub(super) fn s09_resident_command(
        &self,
        n: usize,
        wallet: &impl ResidentWallet,
        session: &crate::interactive_authority::Session,
        client: &RuntimeClient,
        requests: &Path,
        request: &Request,
        stop: &mut bool,
    ) -> Check<Value> {
        use crate::swap_owner::{Command as Swap, ExternalCommand};
        new_dir(&self.swap_result_directory(n))?;
        let read_command = |command| {
            ck(
                client.managed_call(command, None).inspect_err(|error| {
                    // ClientError Display is a closed code, never IPC payloads.
                    eprintln!("S09_MANAGED_OBSERVATION owner={n} class={error}");
                }),
                "S09_MANAGED_OBSERVATION",
            )
        };
        let call = |command: TypedRuntimeCommand| -> Check<RuntimeResponse> {
            let preview = ck(
                wallet.preview_command(session, &command),
                "S09_EXACT_COMMAND_PREVIEW",
            )?;
            let authorization = ck(
                wallet.approve(session, &preview),
                "S09_ONE_USE_OWNER_APPROVAL",
            )?;
            ck(
                client.managed_call(command, Some(&authorization)),
                "S09_APPROVED_MANAGED_CALL",
            )
        };
        let original_label = || {
            request
                .original_label
                .as_deref()
                .filter(|s| valid_label(s))
                .ok_or_else(|| "S09_EXACT_ORIGINAL_LABEL_REQUIRED".to_owned())
        };
        match request.action.as_str() {
            "prepare_retention" => {
                need(
                    self.swaps_s18_journey() && n == 0 && request.approve == Some(true),
                    "S18_EXPLICIT_ALICE_RETENTION_APPROVAL",
                )?;
                wallet.prepare_retention(self, n, session)
            }
            "stop" => {
                *stop = true;
                Ok(json!({"state":"STOP_REQUESTED"}))
            }
            "status" => Ok(json!({"response":ck(client.status(),"S09_OWNER_STATUS")?})),
            "activity" => Ok(
                json!({"response":read_command(TypedRuntimeCommand::ContactPayment {operation:Command::Activity {after:None,limit:32}})?}),
            ),
            "spendability" => Ok(
                json!({"response":read_command(TypedRuntimeCommand::ReceivedSpendability {tx_id_hex:request.transaction.clone().ok_or("S09_RECEIVED_TRANSACTION")?})?}),
            ),
            "discover" => Ok(
                json!({"response":call(TypedRuntimeCommand::ContactPayment {operation:Command::Discover {limit:32}})?}),
            ),
            "sync" => {
                let (retained, response) = retain_and_deliver(
                    wallet,
                    session,
                    client,
                    requests,
                    &request.label,
                    TypedRuntimeCommand::Sync,
                )?;
                Ok(json!({"local_request_id":retained.local_request_id(),"response":response}))
            }
            "verify_contact" => {
                let peer = request
                    .contact
                    .filter(|v| *v < 3)
                    .ok_or("S09_SELECTED_CONTACT")?;
                let (root_hex, raw) = self.card(peer, false)?;
                let (retained, response) = retain_and_deliver(
                    wallet,
                    session,
                    client,
                    requests,
                    &request.label,
                    TypedRuntimeCommand::ContactPayment {
                        operation: Command::VerifyContact {
                            root_hex,
                            label: "enrolled current owner".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        },
                    },
                )?;
                Ok(json!({"local_request_id":retained.local_request_id(),"response":response}))
            }
            "swap" | "bitcoin_claim_sign" => {
                let mut operation = request.operation.clone().ok_or("S09_SWAP_OPERATION")?;
                if self.swaps_s18_journey() {
                    need(
                        s18_manual_operation(&operation),
                        "S18_MANUAL_ACTION_ONLY_NO_MONITOR",
                    )?;
                }
                if request.action == "bitcoin_claim_sign" {
                    need(n == 2, "S09_ONLY_CAROL_SECRET_CUSTODY")?;
                    let Swap::External {
                        operation: ExternalCommand::SignBitcoin { preimage_hex, .. },
                        ..
                    } = &mut operation
                    else {
                        return Err("S09_ONLY_ORIGINAL_BITCOIN_CLAIM_SIGN".into());
                    };
                    need(
                        preimage_hex.is_none(),
                        "S09_SECRET_NOT_ACCEPTED_FROM_FIXTURE",
                    )?;
                    let secret = ck(
                        wallet.read_secret(session, &self.owner(n).join("swap-secret"), 32),
                        "S09_CAROL_RETAINED_SECRET",
                    )?;
                    need(secret.len() == 32, "S09_CAROL_SECRET_LENGTH")?;
                    *preimage_hex = Some(hex::encode(&*secret));
                }
                need(
                    operation.valid()
                        && !matches!(&operation, Swap::Continue { .. } | Swap::Claim { .. }),
                    "S09_VALID_NORMAL_SWAP_COMMAND",
                )?;
                if self.swaps_s18_journey() {
                    let command = TypedRuntimeCommand::Swap {
                        operation: operation.clone(),
                    };
                    if request.approve == Some(false) {
                        // A current native preview is created but no approval,
                        // retained command, dispatch or financial effect follows.
                        let _ = ck(
                            wallet.preview_command(session, &command),
                            "S18_DENIED_CURRENT_PREVIEW",
                        )?;
                        return Ok(
                            json!({"state":"OWNER_DENIED","approved":false,"retained":false,"dispatched":false}),
                        );
                    }
                    need(
                        request.approve == Some(true),
                        "S18_EXPLICIT_CURRENT_ACTION_APPROVAL_REQUIRED",
                    )?;
                }
                let (retained, response) = retain_and_deliver(
                    wallet,
                    session,
                    client,
                    requests,
                    &request.label,
                    TypedRuntimeCommand::Swap { operation },
                )?;
                let mut output = ck(
                    OperatorResult::before_delivery(client, &retained),
                    "S09_OPERATOR_RESULT",
                )?;
                output.response = response;
                save(
                    &self
                        .swap_result_directory(n)
                        .join(format!("{}.json", request.label)),
                    &output,
                )?;
                Ok(
                    json!({"local_request_id":retained.local_request_id(),"command_request_sha256":retained.request_sha256_hex(),"response":output.response}),
                )
            }
            "query" => {
                let retained = original(client, requests, original_label()?)?;
                let response = ck(client.query_original(&retained), "S09_EXACT_RETAINED_QUERY")?;
                let mut output = ck(
                    OperatorResult::before_delivery(client, &retained),
                    "S09_OPERATOR_QUERY_RESULT",
                )?;
                output.response = response;
                save(
                    &self
                        .swap_result_directory(n)
                        .join(format!("{}.json", request.label)),
                    &output,
                )?;
                Ok(
                    json!({"local_request_id":retained.local_request_id(),"command_request_sha256":retained.request_sha256_hex(),"response":output.response}),
                )
            }
            "continue_swap" => {
                let retained = original(client, requests, original_label()?)?;
                let command = TypedRuntimeCommand::Swap {
                    operation: Swap::Continue {
                        command_id: retained
                            .command_id()
                            .ok_or("S09_ORIGINAL_FINANCIAL_COMMAND_ID")?
                            .into(),
                    },
                };
                let preview = ck(
                    wallet.preview_command(session, &command),
                    "S09_EXACT_CONTINUE_PREVIEW",
                )?;
                let approval = ck(
                    wallet.approve(session, &preview),
                    "S09_ONE_USE_CONTINUE_APPROVAL",
                )?;
                let response = ck(
                    client.continue_original_swap_authorized(&retained, &approval),
                    "S09_CONTINUE_EXACT_ORIGINAL",
                )?;
                Ok(json!({"local_request_id":retained.local_request_id(),"response":response}))
            }
            "continue_transfer" => {
                let retained = original(client, requests, original_label()?)?;
                let original = ck(
                    client.validate_original_contact_attempt(&retained),
                    "S09_ORIGINAL_TRANSFER_ATTEMPT",
                )?;
                need(
                    matches!(original, Command::Confirm { .. }),
                    "S09_CONTINUE_ONLY_ORIGINAL_CONFIRM",
                )?;
                let _ = ck(
                    client.query_original(&retained),
                    "S09_QUERY_BEFORE_ORIGINAL_CONTINUE",
                )?;
                let response = call(TypedRuntimeCommand::ContactPayment {
                    operation: Command::Continue {
                        command_id: retained.command_id().ok_or("S09_TRANSFER_ID")?.into(),
                    },
                })?;
                Ok(json!({"local_request_id":retained.local_request_id(),"response":response}))
            }
            "transfer_quote" => {
                let recipient = request
                    .recipient
                    .filter(|v| *v < 3)
                    .ok_or("S09_TRANSFER_RECIPIENT")?;
                let amount = request.amount.ok_or("S09_TRANSFER_AMOUNT")?;
                let fee = request.fee.ok_or("S09_TRANSFER_FEE")?;
                need(
                    (if self.swaps_s18_journey() {
                        n == 1 && recipient == 0 && amount == 39
                    } else {
                        n == 2 && recipient == 1 && amount == 2
                            || n == 1 && recipient == 0 && amount == 39
                    }) && fee == 1,
                    "S09_ONLY_SELECTED_BOOTSTRAP_OR_ONWARD",
                )?;
                let operation = Command::Quote {
                    legs: vec![api::PaymentLeg {
                        root_hex: self.card(recipient, false)?.0,
                        asset_hex: hex::encode(cec_nam::note::NATIVE),
                        amount,
                    }],
                    fee,
                    memo: if n == 2 {
                        "Explicit non-atomic Carol fee advance: 2 plus fee 1"
                    } else {
                        "Exact original whole 40 payout onward: 39 plus fee 1"
                    }
                    .into(),
                    request_id: None,
                };
                let (retained, response) = retain_and_deliver(
                    wallet,
                    session,
                    client,
                    requests,
                    &request.label,
                    TypedRuntimeCommand::ContactPayment { operation },
                )?;
                let mut output = ck(
                    OperatorResult::before_delivery(client, &retained),
                    "S09_QUOTE_PRIVATE_RESULT",
                )?;
                output.response = response;
                save(
                    &requests.join(format!("{}-quote.json", request.label)),
                    &output,
                )?;
                Ok(
                    json!({"local_request_id":retained.local_request_id(),"response":output.response}),
                )
            }
            "transfer_confirm" => {
                if self.swaps_s18_journey() {
                    need(
                        request.approve == Some(true),
                        "S18_EXPLICIT_TRANSFER_APPROVAL_REQUIRED",
                    )?;
                }
                let label = original_label()?;
                let quote_original = original(client, requests, label)?;
                let observed = ck(
                    client.query_original(&quote_original),
                    "S09_RETAINED_QUOTE_RESULT",
                )?;
                let Some(Response::Quote { quote }) = observed.contact_payment else {
                    return Err("S09_EXACT_QUOTE_REQUIRED".into());
                };
                let confirmation = requests.join(format!("{}.retained", request.label));
                let (retained, response) = if confirmation.exists() {
                    let retained = original(client, requests, &request.label)?;
                    need(
                        matches!(retained.command(),TypedRuntimeCommand::ContactPayment {operation:Command::Confirm {quote:old,..}} if old==&quote),
                        "S09_CONFIRM_ORIGINAL_QUOTE",
                    )?;
                    let response = ck(
                        client.query_original(&retained),
                        "S09_QUERY_RETAINED_CONFIRM",
                    )?;
                    (retained, response)
                } else {
                    let id = ck(client.new_contact_command_id(), "S09_CONFIRM_ID")?;
                    retain_and_deliver(
                        wallet,
                        session,
                        client,
                        requests,
                        &request.label,
                        TypedRuntimeCommand::ContactPayment {
                            operation: Command::Confirm {
                                command_id: id,
                                quote,
                            },
                        },
                    )?
                };
                Ok(
                    json!({"local_request_id":retained.local_request_id(),"command_id":retained.command_id(),"response":response}),
                )
            }
            "transfer_result" => {
                let label = original_label()?;
                let retained = original(client, requests, label)?;
                let TypedRuntimeCommand::ContactPayment {
                    operation: Command::Confirm { quote, .. },
                } = retained.command()
                else {
                    return Err("S09_ORIGINAL_CONFIRM_RESULT".into());
                };
                let observed = ck(
                    client.query_original(&retained),
                    "S09_CURRENT_TRANSFER_RESULT",
                )?;
                let Some(Response::Operation { operation }) = &observed.contact_payment else {
                    return Err("S09_ORIGINAL_TRANSFER_OPERATION".into());
                };
                need(
                    operation.command_id.as_deref() == retained.command_id()
                        && operation.legs == quote.payments()
                        && operation.fee == Some(quote.fee),
                    "S09_RESULT_EXACT_TRANSFER",
                )?;
                let transaction = operation
                    .transaction_id_hex
                    .as_deref()
                    .ok_or("S09_TRANSFER_TRANSACTION")?;
                let address = ck(
                    self.manifest["validators"][n]["api_address"]
                        .as_str()
                        .ok_or("S09_NATIVE_API")?
                        .parse(),
                    "S09_NATIVE_API",
                )?;
                let row = ck(
                    ck(
                        cec_api::http::post_blocking(
                            address,
                            &cec_api::Request::GetPaymentStatus {
                                tx_id_hex: transaction.into(),
                            },
                            65536,
                            Duration::from_secs(3),
                        ),
                        "S09_TRANSFER_NATIVE_STATUS",
                    )?
                    .into_result(),
                    "S09_TRANSFER_NATIVE_STATUS",
                )?;
                need(
                    row["status"] == "CHECKPOINTED",
                    "S09_TRANSFER_NOT_CHECKPOINTED",
                )?;
                need(quote.payments().len() == 1, "S09_SELECTED_SINGLE_TRANSFER")?;
                let value = json!({"schema":"cec-swaps-s09-transfer-result-v1","transaction":transaction,"command":retained.command_id(),"asset_hex":quote.payments()[0].asset_hex,"amount":quote.payments()[0].amount,"fee":quote.fee});
                save(
                    &self
                        .swap_result_directory(n)
                        .join(format!("{}.json", request.label)),
                    &value,
                )?;
                Ok(value)
            }
            "receipt_preview" | "receipt_export" => {
                wallet.receipt(self, n, session, client, request)
            }
            "export_public" => {
                let label = original_label()?;
                let input = self.swap_result_directory(n).join(format!("{label}.json"));
                let directory = self.root.join("public-offers");
                new_dir(&directory)?;
                let output = directory.join(format!("{}.json", request.label));
                ck(
                    crate::runtime_client::export_swap_advertisement(&input, &output),
                    "S09_EXPLICIT_PUBLIC_AD_EXPORT",
                )?;
                Ok(json!({"public_advertisement_file":output}))
            }
            _ => Err("S09_UNKNOWN_RESIDENT_ACTION".into()),
        }
    }
}

pub(super) fn dispatch(run: &Run, phase: &str, target: u64) -> Check {
    match phase {
        "gui-desktop-inputs" => run.gui_s09_desktop_inputs(target),
        "external-enrollment" if run.is_w21_swap_fixture() => run.w21_enroll_external_accounts(),
        "service-bootstrap" => run.s09_service_bootstrap(),
        "retain-services" => run.s09_retain_services(),
        "restore-services" => run.s09_restore_services(),
        "resident-alice" => run.s09_resident(0, target),
        "resident-bob" => run.s09_resident(1, target),
        "resident-carol" => run.s09_resident(2, target),
        "resident-validator3" if run.swaps_s18_journey() => run.s09_resident(3, target),
        _ => Err("S09_UNKNOWN_NATIVE_PHASE".into()),
    }
}
impl Run {
    pub(super) fn s09_with_managed<T>(
        &self,
        n: usize,
        target: u64,
        action: impl FnOnce(
            &NativeWallet,
            &crate::interactive_authority::Session,
            &RuntimeClient,
        ) -> Check<T>,
    ) -> Check<T> {
        need(
            !(self.swaps_s18_journey()
                && n == 1
                && self.root.join("original-owner-offline.json").exists()),
            "S18_SOURCE_OWNER_UNAVAILABLE_NO_FALLBACK",
        )?;
        let pass = password(&self.root, n)?;
        let m = meta(&self.root, n)?;
        let id: Id = ck(serde_json::from_value(m["id"].clone()), "S09_VAULT_ID")?;
        let config: OwnerRuntimeConfig = ck(
            serde_json::from_value(self.config(n, target, false)?),
            "S09_MANAGED_CONFIG",
        )?;
        let (mut wallet, session) = self.s09_with_environment(|env| {
            ck(
                NativeWallet::open(
                    &vault(&self.root, n),
                    id,
                    credential(&pass),
                    &self.s09_binding(n, env)?,
                    &self.request(n),
                    env,
                ),
                "S09_CURRENT_PROTECTED_AUTHENTICATION",
            )
        })?;

        let deadline = fees::phase_deadline()?;
        let started = if self.swaps_s18_journey() {
            if let Some((parent, hook)) = native_ready_handoff()? {
                need(parent <= deadline, "S18_MANAGED_ORIGINAL_NATIVE_PARENT")?;
                wallet.start_with_native_ready(&session, config, parent, hook)
            } else {
                wallet.start(&session, config, deadline)
            }
        } else {
            wallet.start(&session, config, deadline)
        };
        ck(started, "S09_MANAGED_START")?;
        let clients = self.owner(n).join("client");
        new_dir(&clients)?;
        let client = ck(
            wallet.runtime_client(&session, &self.owner(n).join("owner.sock"), &clients),
            "S09_MANAGED_CLIENT",
        )?;
        let result = action(&wallet, &session, &client);
        let report = ck(wallet.lock(), "S09_MANAGED_LOCK")?.ok_or("S09_MANAGED_STOP_REPORT")?;
        let path = self.root.join(format!(
            "{}.json",
            self.unused_label(&format!("s09-managed-owner-{n}-stop"))?
        ));
        save(&path, &report)?;
        need(
            report.terminal_error.is_none() && report.unfinished_workers == 0,
            "S09_MANAGED_STOP_UNHEALTHY",
        )?;
        result
    }
    pub(super) fn s09_observe_actor(&self, n: usize, target: u64, _label: &str) -> Check {
        let end = fees::phase_deadline()?;
        self.s09_with_managed(n, target, |wallet, session, client| {
            Self::s09_authenticated_intake(wallet, session, client, n, target, end)
        })
    }
    pub(super) fn s09_authenticated_intake(
        wallet: &impl ResidentWallet,
        session: &crate::interactive_authority::Session,
        client: &RuntimeClient,
        n: usize,
        target: u64,
        end: Instant,
    ) -> Check {
        // Every formatted value below is a closed status/error class, height,
        // boolean or owner ordinal. Never format a response body or identifier.
        fn trace(last: &mut Option<(String, Instant)>, owner: usize, stage: &str, state: String) {
            if last
                .as_ref()
                .is_none_or(|(old, at)| old != &state || at.elapsed() >= Duration::from_secs(30))
            {
                eprintln!("S09_OBSERVE owner={owner} stage={stage} {state}");
                *last = Some((state, Instant::now()));
            }
        }
        fn response_state(response: &RuntimeResponse) -> String {
            format!(
                "status={} error_code={}",
                crate::runtime_ipc::reply_status(response.status),
                json!(response.error_code)
            )
        }
        fn terminal(response: &RuntimeResponse, stage: &str) -> Check {
            match response.status {
                ResponseStatus::Refused => Err(format!("S09_INTAKE_{stage}_REFUSED")),
                ResponseStatus::Stopped => Err(format!("S09_INTAKE_{stage}_STOPPED")),
                _ => Ok(()),
            }
        }
        eprintln!("S09_OBSERVE owner={n} stage=BEGIN target={target}");
        let command = TypedRuntimeCommand::Sync;
        let retained = ck(
            client.retain(command).inspect_err(|error| {
                eprintln!("S09_OBSERVE owner={n} stage=SYNC_RETAIN client_error={error}");
            }),
            "S09_INTAKE_SYNC_RETAIN",
        )?;
        let preview = ck(
            wallet.preview_command(session, retained.command()),
            "S09_EXACT_COMMAND_PREVIEW",
        )?;
        let approval = ck(
            wallet.approve(session, &preview),
            "S09_ONE_USE_OWNER_APPROVAL",
        )?;
        let mut sync_trace = None;
        match client.deliver_once_authorized(&retained, &approval) {
            Ok(response) => {
                trace(&mut sync_trace, n, "SYNC", response_state(&response));
                terminal(&response, "SYNC")?;
            }
            Err(error) => {
                trace(&mut sync_trace, n, "SYNC", format!("client_error={error}"));
                return Err("S09_INTAKE_SYNC_CLIENT_ERROR".into());
            }
        }
        let mut discovered = false;
        let mut discovery_trace = None;
        let mut status_trace = None;
        loop {
            need(
                Instant::now() < end && wallet.interaction_active(),
                "S09_AUTHENTICATED_INTAKE_PARENT",
            )?;
            if !discovered {
                let command = TypedRuntimeCommand::ContactPayment {
                    operation: Command::Discover {
                        limit: api::MAX_ACTIVITY,
                    },
                };
                let preview = ck(
                    wallet.preview_command(session, &command),
                    "S09_INTAKE_DISCOVERY_PREVIEW",
                )?;
                let approval = ck(
                    wallet.approve(session, &preview),
                    "S09_INTAKE_DISCOVERY_APPROVAL",
                )?;
                match client.managed_call(command, Some(&approval)) {
                    Ok(response) => {
                        let completed = response.status == ResponseStatus::Observed
                            && matches!(response.contact_payment, Some(Response::Discovery { .. }));
                        trace(
                            &mut discovery_trace,
                            n,
                            "DISCOVERY",
                            format!("{} typed_completion={completed}", response_state(&response)),
                        );
                        terminal(&response, "DISCOVERY")?;
                        discovered = completed;
                    }
                    Err(error) => trace(
                        &mut discovery_trace,
                        n,
                        "DISCOVERY",
                        format!("client_error={error}"),
                    ),
                }
            }
            if discovered {
                // Keep the same StatusDetails validation, while retaining
                // the outer closed response status for terminal refusals.
                match client.status() {
                    Ok(response) => {
                        let payload = response.payload.as_ref();
                        trace(
                            &mut status_trace,
                            n,
                            "STATUS",
                            format!(
                                "{} payload_valid={} verified_height={} requested_height={} seed_guard={} contradiction_guard={}",
                                response_state(&response),
                                payload.is_some_and(|value| value.valid()),
                                json!(payload.map(|value| value.verified_height)),
                                json!(payload.and_then(|value| value.requested_target_height)),
                                json!(payload.map(|value| value.seed_only_guard)),
                                json!(payload.map(|value| value.contradiction_guard))
                            ),
                        );
                        terminal(&response, "STATUS")?;
                        if response.status == ResponseStatus::Observed {
                            if let Some(status) = response.payload.filter(|value| value.valid()) {
                                need(
                                    !status.seed_only_guard && !status.contradiction_guard,
                                    "S09_INTAKE_OWNER_GUARDS",
                                )?;
                                if status.verified_height == target {
                                    return Ok(());
                                }
                            }
                        }
                    }
                    Err(error) => trace(
                        &mut status_trace,
                        n,
                        "STATUS",
                        format!("client_error={error}"),
                    ),
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    pub(super) fn s09_contacts(&self) -> Check {
        for n in 0..self.protected_owner_count() {
            self.s09_with_managed(n, 1, |wallet, session, client| {
                for (peer, change) in (0..self.protected_owner_count())
                    .map(|n| (n, false))
                    .chain(std::iter::once((n, true)))
                {
                    let (root_hex, raw) = self.card(peer, change)?;
                    if self.is_w21_swap_fixture() {
                        accept_w21_contact(wallet, session, client, root_hex, &raw)?;
                        continue;
                    }
                    let command = TypedRuntimeCommand::ContactPayment {
                        operation: Command::VerifyContact {
                            root_hex: root_hex.clone(),
                            label: "enrolled current owner".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        },
                    };
                    let retained = ck(client.retain(command), "S09_CONTACT_RETAIN")?;
                    let reply = deliver(wallet, session, client, &retained)?;
                    need(
                        !matches!(
                            reply.status,
                            ResponseStatus::Refused | ResponseStatus::Stopped
                        ),
                        "S09_CONTACT_CURRENT_TRUST_REFUSED",
                    )?;
                    // Trust mutation is issued once. A missing/late reply is
                    // reconciled by the read-only Contact, never reverified.
                    let end = Instant::now() + Duration::from_secs(60);
                    loop {
                        if let Ok(Response::Contact { contact }) =
                            client.contact_payment(Command::Contact {
                                root_hex: root_hex.clone(),
                            })
                        {
                            need(
                                contact.label == "enrolled current owner",
                                "S09_CONTACT_EXPLICIT_LABEL",
                            )?;
                            break;
                        }
                        need(Instant::now() < end, "S09_CONTACT_OBSERVATION_PENDING")?;
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
                Ok(())
            })?;
        }
        save(
            &self.root.join("contacts-result.json"),
            &json!({"status":"PASS","owners":self.protected_owner_count(),"trusted_current_contacts_per_owner":self.protected_owner_count()+1,"managed_one_use_authority":true}),
        )
    }
}

fn accept_w21_contact(
    wallet: &NativeWallet,
    session: &Session,
    client: &RuntimeClient,
    root_hex: String,
    raw: &[u8],
) -> Check {
    use crate::pndr_api::ContactAcceptanceState;

    let label = "enrolled current owner";
    let history_b64 = vec![cec_api::encode(raw)];
    let lookup = Command::Contact {
        root_hex: root_hex.clone(),
    };
    let existing = ck(
        client.contact_payment(lookup.clone()),
        "W21_S09_CONTACT_ORIGINAL_LOOKUP",
    )?;
    let Response::ContactPreview { review, acceptance } = ck(
        client.contact_payment(Command::PreviewContact {
            root_hex: root_hex.clone(),
            label: label.into(),
            history_b64: history_b64.clone(),
        }),
        "W21_S09_AUTHENTICATE_CURRENT_CONTACT_OFFER",
    )? else {
        return Err("W21_S09_EXACT_CONTACT_PREVIEW_REQUIRED".into());
    };
    let matches_review = |contact: &crate::pndr_api::ContactView| {
        contact.root_hex == review.root_hex
            && contact.label == label
            && contact.bundle_id_hex == review.bundle_id_hex
            && contact.policy_commitment_hex == review.policy_commitment_hex
            && contact.bundle_generation == review.bundle_generation
            && contact.valid_until == review.valid_until
    };
    match (existing, acceptance) {
        (Response::Contact { contact }, ContactAcceptanceState::CurrentAccepted) => {
            return need(matches_review(&contact), "W21_S09_EXISTING_CONTACT_MATCHES_EXACT_OFFER");
        }
        (Response::ContactAbsent { .. }, ContactAcceptanceState::Unaccepted) => (),
        _ => return Err("W21_S09_EXISTING_CONTACT_REQUIRES_INDEPENDENT_REVIEW".into()),
    }

    // The stable semantic acceptance identity is scoped to this exact owner,
    // contact history, selected destination, validity, and visible label.
    let reviewed_bytes = ck(serde_json::to_vec(&review), "W21_S09_CONTACT_REVIEW_BYTES")?;
    let acceptance_id_hex = hex::encode(cec_nam::digest(
        b"CEC/W21-S09/fixture-contact-acceptance/v1",
        &[&reviewed_bytes, label.as_bytes()],
    ));
    let operation = Command::AcceptContact {
        acceptance_id_hex,
        review: review.clone(),
        label: label.into(),
        history_b64,
    };
    let retained = ck(
        client.retain(TypedRuntimeCommand::ContactPayment {
            operation: operation.clone(),
        }),
        "W21_S09_EXACT_CONTACT_ACCEPTANCE_RETAIN",
    )?;
    let result = deliver(wallet, session, client, &retained)?;
    need(
        matches!(result.status, ResponseStatus::Unknown)
            || (result.status == ResponseStatus::Observed
                && result.contact_payment.is_some_and(|observed| observed.valid_for(&operation))),
        "W21_S09_EXACT_CONTACT_ACCEPTANCE_REFUSED",
    )?;

    // A reply gap retains the original. Only the independent owner lookup can
    // establish the accepted policy now selected for delivery.
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(Response::Contact { contact }) = client.contact_payment(lookup.clone()) {
            return need(matches_review(&contact), "W21_S09_ACCEPTED_CONTACT_MATCHES_REVIEW");
        }
        need(Instant::now() < end, "W21_S09_CONTACT_ACCEPTANCE_OBSERVATION_PENDING")?;
        std::thread::sleep(Duration::from_millis(200));
    }
}

// One stopped-fixture preservation, not a restore or portable-wallet format.
pub(super) const SERVICE_RETENTION_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const SERVICE_RETENTION_ENTRIES: usize = 100_000;

struct ServiceArchiveWriter {
    file: std::fs::File,
    digest: Sha256,
    bytes: u64,
    deadline: Option<Instant>,
}
impl Write for ServiceArchiveWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::other(
                "S18_SERVICE_RETENTION_ORIGINAL_DEADLINE",
            ));
        }
        if self.bytes.saturating_add(bytes.len() as u64) > SERVICE_RETENTION_BYTES {
            return Err(std::io::Error::other("S09_SERVICE_RETENTION_LIMIT"));
        }
        let written = self.file.write(bytes)?;
        self.digest.update(&bytes[..written]);
        self.bytes += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}
struct ServiceTar(std::process::Child);
impl Drop for ServiceTar {
    fn drop(&mut self) {
        // A failed writer cannot leave tar blocked on a full plaintext pipe.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
pub(super) fn service_inventory(root: &Path, sources: &[PathBuf; 3]) -> Check<Value> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut pending = sources
        .iter()
        .rev()
        .map(|path| (path.clone(), 0usize))
        .collect::<Vec<_>>();
    let mut entries = Vec::new();
    let mut bytes = 0u64;
    while let Some((path, depth)) = pending.pop() {
        need(
            depth <= 64 && entries.len() < SERVICE_RETENTION_ENTRIES,
            "S09_SERVICE_INVENTORY_LIMIT",
        )?;
        let metadata = ck(std::fs::symlink_metadata(&path), "S09_SERVICE_METADATA")?;
        need(
            metadata.uid() == unsafe { libc::geteuid() }
                && path.canonicalize().ok().as_deref() == Some(path.as_path()),
            "S09_SERVICE_CANONICAL_OWNERSHIP",
        )?;
        let kind = metadata.file_type();
        let class = if kind.is_dir() {
            "directory"
        } else if kind.is_file() {
            need(metadata.nlink() == 1, "S09_SERVICE_FILE_NOT_SHARED")?;
            bytes = bytes
                .checked_add(metadata.len())
                .ok_or("S09_SERVICE_RETENTION_LIMIT")?;
            need(
                bytes <= SERVICE_RETENTION_BYTES,
                "S09_SERVICE_RETENTION_LIMIT",
            )?;
            "file"
        } else if kind.is_socket() {
            need(
                UnixStream::connect(&path).is_err(),
                "S09_SERVICE_PROCESS_STILL_LISTENING",
            )?;
            "stopped_socket_not_archived"
        } else {
            return Err("S09_SERVICE_UNSUPPORTED_FILE_TYPE".into());
        };
        entries.push(json!({
            "path":path.strip_prefix(root).map_err(|_|"S09_SERVICE_SCOPE")?,
            "kind":class,"device":metadata.dev(),"inode":metadata.ino(),
            "bytes":metadata.len(),"mode":metadata.mode(),"uid":metadata.uid(),
            "gid":metadata.gid(),"links":metadata.nlink(),
            "mtime":metadata.mtime(),"mtime_ns":metadata.mtime_nsec(),
            "ctime":metadata.ctime(),"ctime_ns":metadata.ctime_nsec()
        }));
        if kind.is_dir() {
            let mut children = ck(std::fs::read_dir(&path), "S09_SERVICE_DIRECTORY")?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(|_| "S09_SERVICE_DIRECTORY".to_owned())?;
            children.sort();
            pending.extend(children.into_iter().rev().map(|path| (path, depth + 1)));
        }
    }
    Ok(json!({"regular_file_bytes":bytes,"entries":entries}))
}
fn selected_service_retention_id() -> Check<Option<(String, u128)>> {
    let Some(raw) = std::env::var_os("CEC_SWAPS_S09_RETENTION_ID") else {
        return Ok(None);
    };
    let id = raw.to_str().ok_or("S09_SERVICE_RETENTION_ID")?;
    let number = canonical_service_retention_id(id)?;
    Ok(Some((id.to_owned(), number)))
}
fn canonical_service_retention_id(id: &str) -> Check<u128> {
    need(
        !id.is_empty()
            && id.len() <= 20
            && !id.starts_with('0')
            && id.bytes().all(|byte| byte.is_ascii_digit()),
        "S09_SERVICE_RETENTION_ID",
    )?;
    id.parse::<u128>()
        .map_err(|_| "S09_SERVICE_RETENTION_ID".to_owned())
}
fn latest_service_retention_id(root: &Path) -> Check<Option<u128>> {
    let mut latest = None;
    // Names alone cover completed and partial issued attempts. Do not reread
    // old service data, archives, keys or inventories to select an exact ID.
    for directory in
        std::iter::once(root.to_path_buf()).chain((0..3).map(|n| vault(root, n).join("account")))
    {
        for entry in ck(std::fs::read_dir(directory), "S09_SERVICE_RETENTION_NAMES")? {
            let entry = ck(entry, "S09_SERVICE_RETENTION_NAMES")?;
            let name = entry.file_name();
            let name = name.to_str().ok_or("S09_SERVICE_RETENTION_NAME")?;
            let prior = name
                .strip_prefix("retained-services-")
                .and_then(|name| name.strip_suffix(".json"))
                .or_else(|| {
                    name.strip_prefix("service-retention-receipt-")
                        .and_then(|name| name.strip_suffix(".json"))
                })
                .or_else(|| {
                    name.strip_prefix("service-retention-")
                        .and_then(|name| name.strip_suffix(".age"))
                })
                .or_else(|| {
                    name.strip_prefix("service-retention-key-").map(|name| {
                        name.strip_suffix(".authority-lock")
                            .or_else(|| name.strip_suffix(".authority-stage"))
                            .unwrap_or(name)
                    })
                });
            if let Some(prior) = prior {
                let previous = canonical_service_retention_id(prior)?;
                latest = Some(latest.map_or(previous, |old: u128| old.max(previous)));
            }
        }
    }
    Ok(latest)
}
fn service_retention_suffix(root: &Path) -> Check<String> {
    let Some((id, next)) = selected_service_retention_id()? else {
        return Ok(String::new());
    };
    need(
        latest_service_retention_id(root)?.is_none_or(|previous| next > previous),
        "S09_SERVICE_RETENTION_ID_NOT_MONOTONIC",
    )?;
    Ok(format!("-{id}"))
}

impl Run {
    fn s09_retain_services(&self) -> Check {
        use age::secrecy::ExposeSecret;
        need(
            self.protected_swaps_journey(),
            "S09_SERVICE_RETENTION_EXACT_ROOT",
        )?;
        ck(
            setup::private_directory(&self.root),
            "S09_SERVICE_RETENTION_ROOT",
        )?;
        let suffix = service_retention_suffix(&self.root)?;
        let receipt = self.root.join(format!("retained-services{suffix}.json"));
        need(!receipt.exists(), "S09_SERVICE_RETENTION_ALREADY_COMPLETED")?;
        let mut owners = Vec::new();
        for n in 0..3 {
            let row = self.s09_with_selected(n, |selected, _| {
                need(
                    selected.directory() == self.owner(n)
                        && UnixStream::connect(self.owner(n).join("owner.sock")).is_err(),
                    "S09_SERVICE_RETENTION_OWNER_NOT_STOPPED",
                )?;
                let sources = [
                    self.endpoint(n),
                    self.root.join("service-inputs/w").join(protected_name(n)),
                    self.root.join("public-contacts").join(protected_name(n)),
                ];
                for path in &sources {
                    ck(setup::private_directory(path), "S09_SERVICE_RETENTION_SOURCE")?;
                }
                let inventory = service_inventory(&self.root, &sources)?;
                let key_path = self.owner(n).join(format!("service-retention-key{suffix}"));
                let output = self.owner(n).join(format!("service-retention{suffix}.age"));
                let owner_receipt = self.owner(n).join(format!("service-retention-receipt{suffix}.json"));
                need(
                    !output.exists() && !owner_receipt.exists() && !selected.has_record(&key_path).map_err(|_|"S09_SERVICE_RETENTION_KEY_STATE")?,
                    "S09_SERVICE_RETENTION_NO_OVERWRITE",
                )?;
                let identity = age::x25519::Identity::generate();
                // The only durable copy of this independent archive identity is
                // encrypted by this owner's existing selected record custody.
                ck(
                    selected.retain(&key_path, identity.to_string().expose_secret().as_bytes(), 256),
                    "S09_SERVICE_RETENTION_KEY_DURABLE",
                )?;
                let archive = archive_service_data(&self.root, &sources, &inventory, &identity.to_public(), &output, None)?;
                let row = json!({"owner":NAMES[n],"sources":sources,"inventory":inventory,
                    "archive":output,"key_record":key_path,"plaintext_tar_bytes":archive["plaintext_tar_bytes"],
                    "archive_bytes":archive["archive_bytes"],"archive_sha256":archive["archive_sha256"],
                    "scope":"STOPPED_FIXTURE_SERVICE_PRESERVATION_ONLY_RESTORE_NOT_DEMONSTRATED"});
                save(&owner_receipt,&row)?;
                Ok(row)
            })?;
            owners.push(row);
        }
        save(
            &receipt,
            &json!({"schema":"cec-swaps-s09-retained-services-v1","owners":owners,
            "source_and_archive_budget_bytes_per_owner":SERVICE_RETENTION_BYTES,
            "scope":"STOPPED_PRIVATE_FIXTURE_SERVICE_DATA_ONLY_NO_RESTORE_CLAIM"}),
        )
    }
}

struct ServiceArchiveReader {
    file: std::fs::File,
    digest: Arc<Mutex<(Sha256, u64)>>,
    deadline: Option<Instant>,
}
impl Read for ServiceArchiveReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::other(
                "S18_SERVICE_RETENTION_ORIGINAL_DEADLINE",
            ));
        }
        let count = self.file.read(bytes)?;
        let mut state = self
            .digest
            .lock()
            .map_err(|_| std::io::Error::other("S09_SERVICE_RESTORE_DIGEST"))?;
        if state.1.saturating_add(count as u64) > SERVICE_RETENTION_BYTES {
            return Err(std::io::Error::other("S09_SERVICE_RETENTION_LIMIT"));
        }
        state.0.update(&bytes[..count]);
        state.1 += count as u64;
        Ok(count)
    }
}
fn service_restored_projection(inventory: &Value) -> Check<Value> {
    let entries = inventory["entries"]
        .as_array()
        .ok_or("S09_SERVICE_RESTORE_INVENTORY")?;
    let mut projection = Vec::new();
    for entry in entries {
        match entry["kind"].as_str() {
            Some("file" | "directory") => projection.push(json!({
                "path":entry["path"],"kind":entry["kind"],"mode":entry["mode"],
                "bytes":if entry["kind"]=="file" {entry["bytes"].clone()} else {Value::Null}
            })),
            Some("stopped_socket_not_archived") => (),
            _ => return Err("S09_SERVICE_RESTORE_INVENTORY_KIND".into()),
        }
    }
    Ok(json!(projection))
}
impl Run {
    fn s09_restore_services(&self) -> Check {
        use std::{
            fs::OpenOptions,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
            process::{Command as ProcessCommand, Stdio},
        };
        need(
            self.protected_swaps_journey(),
            "S09_SERVICE_RESTORE_EXACT_ROOT",
        )?;
        ck(
            setup::private_directory(&self.root),
            "S09_SERVICE_RESTORE_ROOT",
        )?;
        let first_receipt = std::env::var("CEC_W21_S09_FIRST_RETENTION_SHA256").ok();
        let (id, suffix) = match (selected_service_retention_id()?, first_receipt.as_deref()) {
            (Some((id, selected_id)), None) => {
                need(
                    latest_service_retention_id(&self.root)? == Some(selected_id),
                    "S09_SERVICE_RESTORE_LATER_STATE_EXISTS",
                )?;
                let suffix = format!("-{id}");
                (id, suffix)
            }
            (None, Some(expected)) if self.is_w21_swap_fixture() => {
                need(
                    crate::pndr_api::hex_id(expected, 64)
                        && latest_service_retention_id(&self.root)?.is_none(),
                    "W21_S09_SERVICE_RESTORE_ONLY_FIRST_COMPLETE_GENERATION",
                )?;
                ("first".to_owned(), String::new())
            }
            _ => return Err("S09_SERVICE_RESTORE_EXPLICIT_ID".into()),
        };
        let receipt_path = self.root.join(format!("retained-services{suffix}.json"));
        let receipt_bytes = read(&receipt_path, 512 * 1024 * 1024)?;
        if let Some(expected) = first_receipt {
            need(
                hex::encode(Sha256::digest(&receipt_bytes)) == expected,
                "W21_S09_SERVICE_RESTORE_FIRST_RECEIPT_PIN",
            )?;
        }
        let receipt: Value = ck(
            serde_json::from_slice(&receipt_bytes),
            "S09_SERVICE_RESTORE_COMPLETE_RECEIPT",
        )?;
        need(
            receipt["schema"] == "cec-swaps-s09-retained-services-v1"
                && receipt["owners"].as_array().is_some_and(|v| v.len() == 3),
            "S09_SERVICE_RESTORE_COMPLETE_RECEIPT",
        )?;
        let restored_path = self.root.join(format!("restored-services{suffix}.json"));
        need(
            !restored_path.exists(),
            "S09_SERVICE_RESTORE_ALREADY_RECORDED",
        )?;
        let mut restored = Vec::new();
        for n in 0..3 {
            let row = self.s09_with_selected(n, |selected, _| {
                need(UnixStream::connect(self.owner(n).join("owner.sock")).is_err(), "S09_SERVICE_RESTORE_OWNER_NOT_STOPPED")?;
                let original = &receipt["owners"][n];
                let sources = [self.endpoint(n),self.root.join("service-inputs/w").join(protected_name(n)),self.root.join("public-contacts").join(protected_name(n))];
                let archive = self.owner(n).join(format!("service-retention{suffix}.age"));
                let key_path = self.owner(n).join(format!("service-retention-key{suffix}"));
                need(original["owner"]==NAMES[n] && original["sources"]==json!(sources)
                    && original["archive"]==json!(archive) && original["key_record"]==json!(key_path), "S09_SERVICE_RESTORE_EXACT_OWNER_SELECTION")?;
                for source in &sources {
                    new_dir(source)?;
                    ck(crate::protected_worker::require_tmpfs(source), "S09_SERVICE_RESTORE_TMPFS")?;
                    need(ck(std::fs::read_dir(source), "S09_SERVICE_RESTORE_EMPTY_DIRECTORY")?.next().is_none(), "S09_SERVICE_RESTORE_REFUSES_EXISTING_DATA")?;
                }
                let file = ck(OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&archive), "S09_SERVICE_RESTORE_ARCHIVE")?;
                let before = ck(file.metadata(), "S09_SERVICE_RESTORE_ARCHIVE_METADATA")?;
                need(before.is_file() && before.uid()==unsafe{libc::geteuid()} && before.mode()&0o7777==0o600 && before.nlink()==1
                    && before.len()<=SERVICE_RETENTION_BYTES && original["archive_bytes"]==before.len(), "S09_SERVICE_RESTORE_ARCHIVE_IDENTITY")?;
                let archive_check = ck(file.try_clone(), "S09_SERVICE_RESTORE_METADATA_HANDLE")?;
                let secret = ck(selected.read(&key_path,256), "S09_SERVICE_RESTORE_SELECTED_KEY")?;
                let identity: age::x25519::Identity = ck(std::str::from_utf8(&secret).map_err(|_|()).and_then(|s|s.parse().map_err(|_|())), "S09_SERVICE_RESTORE_KEY_FORMAT")?;
                let digest = Arc::new(Mutex::new((Sha256::new(),0u64)));
                let decryptor = ck(age::Decryptor::new(ServiceArchiveReader{file,digest:digest.clone(),deadline:None}), "S09_SERVICE_RESTORE_AGE_HEADER")?;
                let mut plaintext = ck(decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)), "S09_SERVICE_RESTORE_AGE_IDENTITY")?;
                let mut command = ProcessCommand::new("/usr/bin/bwrap");
                command.args(["--ro-bind","/","/","--unshare-user","--unshare-pid","--unshare-net","--die-with-parent","--new-session","--cap-drop","ALL"]);
                for source in &sources { command.arg("--bind").arg(source).arg(source); }
                command.args(["--","/usr/bin/tar","--extract","--file=-","--keep-old-files","--no-same-owner","--same-permissions","--delay-directory-restore","--directory"])
                    .arg(&self.root).env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C")
                    // The supervisor captures this phase stderr privately.
                    // Tar receives only the authenticated archive pipe, never a
                    // factor/key argument or plaintext temporary filename.
                    .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::inherit());
                let mut tar = ServiceTar(ck(command.spawn(), "S09_SERVICE_RESTORE_TAR_START")?);
                let mut input = tar.0.stdin.take().ok_or("S09_SERVICE_RESTORE_TAR_PIPE")?;
                let copied = std::io::copy(&mut plaintext.by_ref().take(SERVICE_RETENTION_BYTES+1), &mut input);
                if let Err(error) = &copied {
                    // ErrorKind is a closed OS/IO class, not an error message
                    // carrying request bodies, archive payloads or key bytes.
                    eprintln!("S09_SERVICE_RESTORE_COPY owner={n} error_kind={:?}", error.kind());
                }
                let plaintext_bytes = ck(copied, "S09_SERVICE_RESTORE_AUTHENTICATED_STREAM")?;
                drop(input);
                need(plaintext_bytes<=SERVICE_RETENTION_BYTES && original["plaintext_tar_bytes"]==plaintext_bytes, "S09_SERVICE_RESTORE_PLAINTEXT_SIZE")?;
                drop(plaintext);
                let state = ck(digest.lock(), "S09_SERVICE_RESTORE_DIGEST")?;
                let archive_sha256 = hex::encode(state.0.clone().finalize());
                need(state.1==before.len() && original["archive_sha256"]==archive_sha256, "S09_SERVICE_RESTORE_ARCHIVE_SHA256")?;
                drop(state);
                let after = ck(archive_check.metadata(), "S09_SERVICE_RESTORE_ARCHIVE_METADATA")?;
                need((before.dev(),before.ino(),before.len(),before.mtime(),before.mtime_nsec(),before.ctime(),before.ctime_nsec())
                    ==(after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec()), "S09_SERVICE_RESTORE_ARCHIVE_CHANGED")?;
                need(ck(tar.0.wait(),"S09_SERVICE_RESTORE_TAR_WAIT")?.success(), "S09_SERVICE_RESTORE_TAR_FAILED")?;
                let inventory = service_inventory(&self.root,&sources)?;
                need(service_restored_projection(&inventory)? == service_restored_projection(&original["inventory"])?
                    && inventory["regular_file_bytes"]==original["inventory"]["regular_file_bytes"], "S09_SERVICE_RESTORE_INVENTORY_MISMATCH")?;
                Ok(json!({"owner":NAMES[n],"archive":archive,"archive_sha256":archive_sha256,"sources":sources,"inventory":inventory,
                    "scope":"EXACT_STOPPED_FIXTURE_FILES_RESTORED_PRIVATE_READERS_STILL_OWN_JOURNAL_AUTHENTICATION"}))
            })?;
            restored.push(row);
        }
        save(
            &restored_path,
            &json!({"schema":"cec-swaps-s09-restored-services-v1","retention_id":id,"original_receipt":receipt_path,"owners":restored,
            "scope":"EXACT_ORIGINAL_SERVICE_FILES_ONLY_NO_NEW_DOMAIN_KEY_CLOCK_OR_FINANCIAL_AUTHORITY"}),
        )
    }
}

pub(super) fn s18_manual_operation(operation: &crate::swap_owner::Command) -> bool {
    use crate::swap_owner::Command as Swap;
    !matches!(
        operation,
        Swap::MonitorEnroll { .. }
            | Swap::MonitorSucceed { .. }
            | Swap::MonitorPublicKnowledge { .. }
            | Swap::MonitorComplete { .. }
            | Swap::MonitorRecoveryCheck { .. }
            | Swap::MonitorSet { .. }
            | Swap::MonitorTick { .. }
            | Swap::MonitorStatus { .. }
    )
}

#[test]
fn s18_manual_host_refuses_financial_monitor_but_accepts_new_protective_claim() {
    use crate::swap_owner::Command as Swap;
    let trade = "11".repeat(32);
    assert!(s18_manual_operation(&Swap::ProtectiveClaim {
        admission: None,
        command_id: "22".repeat(16),
        trade_id_hex: trade.clone(),
        fee: 1,
    }));
    assert!(!s18_manual_operation(&Swap::MonitorTick {
        trade_id_hex: trade.clone()
    }));
    assert!(!s18_manual_operation(&Swap::MonitorStatus {
        trade_id_hex: trade
    }));
}

pub(super) trait ResidentWallet {
    fn interaction_active(&self) -> bool;
    fn preview_command(
        &self,
        session: &crate::interactive_authority::Session,
        command: &TypedRuntimeCommand,
    ) -> crate::Result<crate::interactive_authority::ActionPreview>;
    fn approve(
        &self,
        session: &crate::interactive_authority::Session,
        preview: &crate::interactive_authority::ActionPreview,
    ) -> crate::Result<crate::interactive_authority::WireAuthorization>;
    fn read_secret(
        &self,
        _session: &crate::interactive_authority::Session,
        _path: &Path,
        _max: usize,
    ) -> crate::Result<Zeroizing<Vec<u8>>> {
        Err(crate::WalletError::RecoveryGuarded)
    }
    fn prepare_retention(
        &self,
        _run: &Run,
        _n: usize,
        _session: &crate::interactive_authority::Session,
    ) -> Check<Value> {
        Err("S18_ALICE_RETENTION_CUSTODY_REQUIRED".into())
    }
    fn receipt(
        &self,
        run: &Run,
        n: usize,
        session: &crate::interactive_authority::Session,
        client: &RuntimeClient,
        request: &Request,
    ) -> Check<Value>;
}
impl ResidentWallet for NativeWallet {
    fn interaction_active(&self) -> bool {
        self.interaction_status().active
    }
    fn preview_command(
        &self,
        session: &crate::interactive_authority::Session,
        command: &TypedRuntimeCommand,
    ) -> crate::Result<crate::interactive_authority::ActionPreview> {
        NativeWallet::preview_command(self, session, command)
    }
    fn approve(
        &self,
        session: &crate::interactive_authority::Session,
        preview: &crate::interactive_authority::ActionPreview,
    ) -> crate::Result<crate::interactive_authority::WireAuthorization> {
        NativeWallet::approve(self, session, preview)
    }
    fn read_secret(
        &self,
        session: &crate::interactive_authority::Session,
        path: &Path,
        max: usize,
    ) -> crate::Result<Zeroizing<Vec<u8>>> {
        self.selected(session)?.read(path, max)
    }
    fn prepare_retention(
        &self,
        run: &Run,
        n: usize,
        session: &crate::interactive_authority::Session,
    ) -> Check<Value> {
        super::swaps_s18_retention::prepare(run, n, self, session)
    }
    fn receipt(
        &self,
        run: &Run,
        n: usize,
        session: &crate::interactive_authority::Session,
        client: &RuntimeClient,
        request: &Request,
    ) -> Check<Value> {
        native_receipt(self, run, n, session, client, request)
    }
}
fn native_receipt(
    wallet: &NativeWallet,
    run: &Run,
    n: usize,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    request: &Request,
) -> Check<Value> {
    need(run.swaps_s18_journey(), "S18_SELECTED_RECEIPT_SCOPE")?;
    let selector = request.selector.clone().ok_or("S18_RECEIPT_SELECTOR")?;
    need(
        selector.valid() && !selector.include_change(),
        "S18_SELECTED_PAYOUT_ONLY",
    )?;
    let exports = run.root.join("receipt-exports");
    new_dir(&exports)?;
    let destination = exports.join(format!("{}.bin", request.label));
    let action = ck(
        wallet.disclosure_preview(session, client, selector, &destination),
        "S18_NATIVE_RECEIPT_PREVIEW",
    )?;
    let preview = ck(
        wallet.disclosure_display(session, &action),
        "S18_NATIVE_RECEIPT_DISPLAY",
    )?;
    if request.action == "receipt_preview" {
        return Ok(json!({"preview":preview,"exported":false}));
    }
    let digest = hash(
        request
            .preview_digest_hex
            .as_deref()
            .ok_or("S18_REVIEWED_RECEIPT_DIGEST")?,
    )?;
    need(
        digest == preview.preview_digest,
        "S18_FRESH_RECEIPT_PREVIEW_DIGEST",
    )?;
    if request.approve == Some(false) {
        return Ok(json!({"state":"OWNER_DENIED","preview":preview,"exported":false}));
    }
    need(
        request.approve == Some(true),
        "S18_EXPLICIT_RECEIPT_CONSENT_REQUIRED",
    )?;
    let pass = password(&run.root, n)?;
    let authorization = ck(
        wallet.authorize_sensitive(session, action.authorization_preview(), credential(&pass)),
        "S18_CURRENT_FACTOR_RECEIPT_APPROVAL",
    )?;
    let role = run.role("wallet_cli")?;
    let compiled_cli = ck(
        crate::disclosure_cli::CompiledDisclosureCli::pin(&role.path, hash(&role.sha256_hex)?),
        "S18_COMPILED_RECEIPT_CLI_PIN",
    )?;
    ck(
        wallet.disclosure_export_with_cli(
            session,
            client,
            action,
            &authorization,
            &compiled_cli,
            fees::phase_deadline()?,
        ),
        "S18_APPROVED_COMPILED_RECEIPT_EXPORT",
    )?;
    Ok(
        json!({"preview":preview,"explicit_private_export":destination,"compiled_wallet_cli":role.sha256_hex,"exported":true}),
    )
}

/// S18's restored Bob uses its own native session, current recovered master and
/// sensitive receipt consent. No source wallet or protected-record read fallback.
#[allow(clippy::too_many_arguments)]
pub(super) fn recovered_receipt(
    run: &Run,
    wallet: &crate::native_session_recovered_master::NativeRecoveredWallet,
    master: &crate::protected_master_recovery::ProtectedMasterRecovery,
    password: &[u8],
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    request: &Request,
) -> Check<Value> {
    need(
        run.swaps_s18_journey()
            && matches!(
                request.action.as_str(),
                "receipt_preview" | "receipt_export"
            ),
        "S18_RECOVERED_SELECTED_RECEIPT_SCOPE",
    )?;
    let selector = request.selector.clone().ok_or("S18_RECEIPT_SELECTOR")?;
    let exports = run.root.join("receipt-exports");
    new_dir(&exports)?;
    let destination = exports.join(format!("{}.bin", request.label));
    let action = ck(
        wallet.s18_disclosure_preview(session, client, selector, &destination),
        "S18_RECOVERED_NATIVE_RECEIPT_PREVIEW",
    )?;
    let preview = ck(
        wallet.s18_disclosure_display(session, &action),
        "S18_RECOVERED_NATIVE_RECEIPT_DISPLAY",
    )?;
    need(
        ck(
            wallet.s18_disclosure_destination(session, &action),
            "S18_RECOVERED_NATIVE_RECEIPT_DESTINATION",
        )? == destination,
        "S18_RECOVERED_EXACT_RECEIPT_DESTINATION",
    )?;
    if request.action == "receipt_preview" {
        return Ok(json!({"preview":preview,"exported":false,"restored_owner":true}));
    }
    let digest = hash(
        request
            .preview_digest_hex
            .as_deref()
            .ok_or("S18_REVIEWED_RECEIPT_DIGEST")?,
    )?;
    need(
        digest == preview.preview_digest,
        "S18_FRESH_RECEIPT_PREVIEW_DIGEST",
    )?;
    if request.approve == Some(false) {
        return Ok(
            json!({"state":"OWNER_DENIED","preview":preview,"exported":false,"restored_owner":true}),
        );
    }
    need(
        request.approve == Some(true),
        "S18_EXPLICIT_RECEIPT_CONSENT_REQUIRED",
    )?;
    let role = run.role("wallet_cli")?;
    let compiled_cli = ck(
        crate::disclosure_cli::CompiledDisclosureCli::pin(&role.path, hash(&role.sha256_hex)?),
        "S18_COMPILED_RECEIPT_CLI_PIN",
    )?;
    let authorization = ck(
        // The recovered master authenticates its destination factor; original
        // S09 wallet custody has a different password slot.
        wallet.s18_disclosure_authorize(
            master,
            super::swaps_s18_master::credential(password),
            session,
            &action,
        ),
        "S18_RECOVERED_CURRENT_FACTOR_RECEIPT_APPROVAL",
    )?;
    ck(
        wallet.s18_disclosure_export_with_cli(
            session,
            client,
            action,
            &authorization,
            &compiled_cli,
            fees::phase_deadline()?,
        ),
        "S18_RECOVERED_APPROVED_COMPILED_RECEIPT_EXPORT",
    )?;
    Ok(
        json!({"preview":preview,"explicit_private_export":destination,
        "compiled_wallet_cli":role.sha256_hex,"exported":true,"restored_owner":true}),
    )
}

#[test]
fn recovered_receipt_factor_authenticates_destination_and_refuses_original_slot() {
    use crate::local_vault::{self as vault, Vault};
    let root = crate::tests::scratch();
    let directory = root.join("master");
    let password = b"disposable destination receipt factor";
    let master = Vault::create(
        &directory,
        [0x51; 32],
        b"disposable current master payload",
        vault::Protection::Password {
            slot: [0x18; 16],
            password,
        },
    )
    .unwrap();
    let authenticate = |current| {
        let Credential::Password { slot, password } = current else {
            panic!("password fixture");
        };
        // This is the owning fresh CURRENT authentication used by
        // ProtectedMasterRecovery::authenticate, with genuine password crypto.
        master.authenticate_current(vault::Unlock::Password { slot, password })
    };
    authenticate(super::swaps_s18_master::credential(password)).unwrap();
    assert!(matches!(
        authenticate(credential(password)),
        Err(vault::Error::Authentication)
    ));
    assert!(matches!(
        authenticate(super::swaps_s18_master::credential(b"wrong password")),
        Err(vault::Error::Authentication)
    ));
    authenticate(super::swaps_s18_master::credential(password)).unwrap();
    drop(master);
    std::fs::remove_dir_all(root).unwrap();
}

pub(super) fn archive_service_data(
    root: &Path,
    sources: &[PathBuf; 3],
    inventory: &Value,
    recipient: &age::x25519::Recipient,
    output: &Path,
    deadline: Option<Instant>,
) -> Check<Value> {
    use std::{
        fs::OpenOptions,
        os::unix::fs::OpenOptionsExt,
        process::{Command as ProcessCommand, Stdio},
    };
    let file = ck(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&output),
        "S09_SERVICE_RETENTION_NEW_OUTPUT",
    )?;
    ck(file.sync_all(), "S09_SERVICE_RETENTION_OUTPUT_DURABLE")?;
    ck(
        std::fs::File::open(
            output
                .parent()
                .ok_or("S09_SERVICE_RETENTION_OUTPUT_PARENT")?,
        )
        .and_then(|dir| dir.sync_all()),
        "S09_SERVICE_RETENTION_DIRECTORY_DURABLE",
    )?;
    let encryptor = ck(
        age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient)),
        "S09_SERVICE_RETENTION_ENCRYPTOR",
    )?;
    let mut encrypted = ck(
        encryptor.wrap_output(ServiceArchiveWriter {
            file,
            digest: Sha256::new(),
            bytes: 0,
            deadline,
        }),
        "S09_SERVICE_RETENTION_STREAM",
    )?;
    let mut command = ProcessCommand::new("/usr/bin/tar");
    command
        .args([
            "--create",
            "--file=-",
            "--format=posix",
            "--numeric-owner",
            "--sort=name",
            "--one-file-system",
            "--",
        ])
        .args(
            sources
                .iter()
                .map(|path| path.strip_prefix(root))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "S09_SERVICE_RETENTION_SCOPE")?,
        )
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut tar = ServiceTar(ck(command.spawn(), "S09_SERVICE_RETENTION_TAR_START")?);
    let stdout = tar
        .0
        .stdout
        .take()
        .ok_or("S09_SERVICE_RETENTION_TAR_PIPE")?;
    let plaintext_bytes = ck(
        std::io::copy(
            &mut stdout.take(SERVICE_RETENTION_BYTES + 1),
            &mut encrypted,
        ),
        "S09_SERVICE_RETENTION_COPY",
    )?;
    need(
        plaintext_bytes <= SERVICE_RETENTION_BYTES,
        "S09_SERVICE_RETENTION_LIMIT",
    )?;
    let status = ck(tar.0.wait(), "S09_SERVICE_RETENTION_TAR_WAIT")?;
    need(status.success(), "S09_SERVICE_RETENTION_TAR_FAILED")?;
    let archive = ck(encrypted.finish(), "S09_SERVICE_RETENTION_FINISH")?;
    ck(archive.file.sync_all(), "S09_SERVICE_RETENTION_SYNC")?;
    need(
        &service_inventory(root, sources)? == inventory,
        "S09_SERVICE_DATA_CHANGED_DURING_RETENTION",
    )?;

    Ok(
        json!({"plaintext_tar_bytes":plaintext_bytes,"archive_bytes":archive.bytes,"archive_sha256":hex::encode(archive.digest.finalize())}),
    )
}

/// Validate the encrypted stream through authenticated EOF and parse its tar
/// structure without extracting any source plaintext into another directory.
pub(super) fn verify_service_archive(
    root: &Path,
    output: &Path,
    receipt: &Value,
    identity: &age::x25519::Identity,
    deadline: Instant,
) -> Check<Value> {
    use std::{
        fs::OpenOptions,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        process::{Command as ProcessCommand, Stdio},
    };
    let file = ck(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(output),
        "S18_SERVICE_ARCHIVE_OPEN",
    )?;
    let before = ck(file.metadata(), "S18_SERVICE_ARCHIVE_METADATA")?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o600
            && before.nlink() == 1
            && before.len() <= SERVICE_RETENTION_BYTES
            && receipt["archive_bytes"] == before.len(),
        "S18_SERVICE_ARCHIVE_IDENTITY",
    )?;
    let metadata_handle = ck(file.try_clone(), "S18_SERVICE_ARCHIVE_HANDLE")?;
    let digest = Arc::new(Mutex::new((Sha256::new(), 0u64)));
    let decryptor = ck(
        age::Decryptor::new(ServiceArchiveReader {
            file,
            digest: digest.clone(),
            deadline: Some(deadline),
        }),
        "S18_SERVICE_ARCHIVE_HEADER",
    )?;
    let mut plaintext = ck(
        decryptor.decrypt(std::iter::once(identity as &dyn age::Identity)),
        "S18_SERVICE_ARCHIVE_STORED_IDENTITY",
    )?;
    let mut command = ProcessCommand::new("/usr/bin/tar");
    command
        .args(["--list", "--ignore-zeros", "--file=-"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut tar = ServiceTar(ck(command.spawn(), "S18_SERVICE_TAR_PARSE_START")?);
    let mut input = tar.0.stdin.take().ok_or("S18_SERVICE_TAR_PARSE_PIPE")?;
    let bytes = ck(
        std::io::copy(
            &mut plaintext.by_ref().take(SERVICE_RETENTION_BYTES + 1),
            &mut input,
        ),
        "S18_SERVICE_ARCHIVE_AUTHENTICATED_EOF",
    )?;
    drop(input);
    drop(plaintext);
    need(
        bytes <= SERVICE_RETENTION_BYTES && receipt["plaintext_tar_bytes"] == bytes,
        "S18_SERVICE_ARCHIVE_PLAINTEXT_SIZE",
    )?;
    need(
        ck(tar.0.wait(), "S18_SERVICE_TAR_PARSE_WAIT")?.success(),
        "S18_SERVICE_TAR_STRUCTURE",
    )?;
    let state = ck(digest.lock(), "S18_SERVICE_ARCHIVE_DIGEST")?;
    let sha = hex::encode(state.0.clone().finalize());
    need(
        state.1 == before.len() && receipt["archive_sha256"] == sha,
        "S18_SERVICE_ARCHIVE_CIPHERTEXT_SHA256",
    )?;
    let after = ck(metadata_handle.metadata(), "S18_SERVICE_ARCHIVE_METADATA")?;
    need(
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) == (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ),
        "S18_SERVICE_ARCHIVE_CHANGED_DURING_VERIFY",
    )?;
    Ok(
        json!({"authenticated_eof":true,"tar_structure_valid":true,"archive_sha256":sha,"archive_bytes":state.1,"plaintext_tar_bytes":bytes,"extracted":false}),
    )
}
