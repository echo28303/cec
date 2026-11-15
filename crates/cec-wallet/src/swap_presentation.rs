//! Owner-private read projection, shared by the CLI and future presentation.
//! These serializable observations carry no approval or spending authority.
use crate::{Result, WalletError};
use cec_swap_core::{
    nam_offer::{Advertisement, PublicExternal},
    nam_terms::{
        Beneficiaries, EvmAsset, External, Fees, NativeContext, Role, Terms, Timing,
        TokenImplementation,
    },
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const SCHEMA: &str = "cec-swap-review-v1";
pub const MAX_TEXT: usize = 32768;

/// Closed read selection for `runtime-command --format text`. Validate before
/// delivery so a display option can never send an effectful request.
pub fn supports(command: &crate::runtime_ipc::TypedRuntimeCommand) -> bool {
    matches!(
        command,
        crate::runtime_ipc::TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Offer {
                operation: crate::swap_offer::Command::Preview { .. }
                    | crate::swap_offer::Command::Status {
                        offer_id_hex: Some(_)
                    }
            }
        }
    )
}

pub fn render_response(
    command: &crate::runtime_ipc::TypedRuntimeCommand,
    response: &crate::runtime_ipc::RuntimeResponse,
) -> Result<String> {
    use crate::{
        runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
        swap_offer::Command,
    };
    if !supports(command) {
        return Err(WalletError::Request);
    }
    if response.schema != crate::runtime_ipc::SCHEMA {
        return Err(WalletError::Request);
    }
    if response.status != ResponseStatus::Observed || response.error_code.is_some() {
        return Ok("PRIVATE SWAP REVIEW UNAVAILABLE: UNKNOWN / PENDING / REFUSED. No current spendability established; retain exact original requests and locks.\n".into());
    }
    if let crate::runtime_ipc::TypedRuntimeCommand::Swap {
        operation:
            crate::swap_owner::Command::Offer {
                operation:
                    Command::Status {
                        offer_id_hex: Some(id),
                    },
            },
    } = command
        && let Some(value) = &response.swap
        && value["state"] == "S09_HISTORY_INCOMPLETE"
    {
        if value["offer_id_hex"].as_str() != Some(id.as_str())
            || value["new_exposure_refused"] != true
            || value["protective_resolution"] != "USE_ORIGINAL_RETAINED_SWAP"
        {
            return Err(WalletError::History);
        }
        return Ok("PRIVATE SWAP REVIEW: S09_HISTORY_INCOMPLETE. New exposure REFUSED. Settlement and current spendability UNKNOWN; retain original requests, reservations and signing history. Existing funded obligations remain: use the original retained swap protective-resolution path with its existing explicit authority; this read cannot resume, refund, repair or release anything.\n".into());
    }
    let value = response
        .swap
        .as_ref()
        .and_then(|s| s.get("review"))
        .ok_or(WalletError::History)?;
    let review: Review =
        serde_json::from_slice(&serde_json::to_vec(value).map_err(|_| WalletError::Request)?)
            .map_err(|_| WalletError::Request)?;
    let TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::Offer { operation },
    } = command
    else {
        return Err(WalletError::Request);
    };
    match operation {
        Command::Status {
            offer_id_hex: Some(id),
        } if *id == hex::encode(review.offer) && review.context_matches => {}
        Command::Preview { advertisement_b64 } => {
            let raw = cec_api::decode(
                advertisement_b64,
                cec_swap_core::nam_offer::MAX_PUBLIC_ENVELOPE,
            )
            .map_err(|_| WalletError::Request)?;
            let signed = cec_swap_core::nam_offer::SignedAdvertisement::from_json(&raw)
                .map_err(|_| WalletError::Request)?;
            let ad = &signed.advertisement;
            if review.offer != ad.offer_id
                || review.context != ad.context
                || review.native_asset != ad.native_asset
                || review.native_atoms != ad.native_atoms.to_string()
                || review.external != ad.external
                || review.external_atoms != ad.external_atoms.to_string()
                || review.issuer_role != ad.issuer_role
                || review.expires_at != ad.expires_at
                || review.private.is_some()
                || review.approval.is_some()
                || review.trade.is_some()
                || review.native.is_some()
            {
                return Err(WalletError::History);
            }
        }
        _ => return Err(WalletError::History),
    }
    render(&review)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub schema: String,
    pub offer: [u8; 32],
    pub context: NativeContext,
    pub context_matches: bool,
    pub expired: Option<bool>,
    pub expires_at: u64,
    pub state: String,
    pub native_asset: [u8; 32],
    pub native_atoms: String,
    pub external: PublicExternal,
    pub external_atoms: String,
    pub issuer_role: Role,
    pub private: Option<PrivateReview>,
    pub original: Option<OriginalRequest>,
    pub approval: Option<[u8; 32]>,
    pub trade: Option<[u8; 32]>,
    pub native: Option<NativeObservation>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateReview {
    pub role: Role,
    pub identity: [u8; 32],
    pub peer: [u8; 32],
    pub terms: [u8; 32],
    pub beneficiaries: Beneficiaries,
    pub external: External,
    pub fees: Fees,
    pub timing: Timing,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalRequest {
    pub command_id: String,
    pub request_digest_hex: String,
    pub state: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeObservation {
    pub height: u64,
    pub state_hash: [u8; 32],
    pub guarded: bool,
    pub resolution_transaction: Option<[u8; 32]>,
    pub commands_complete: bool,
    pub commands: Vec<NativeCommand>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCommand {
    pub command: [u8; 16],
    pub native_command: [u8; 32],
    pub branch: u8,
    pub selected_fee_atoms: String,
    pub transaction: Option<[u8; 32]>,
    pub included_height: Option<u64>,
    pub historical_protection: bool,
    /// All owned ordinary outputs of this transaction, possibly including change.
    pub receiving: Option<Receiving>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiving {
    pub height: u64,
    pub owned: u32,
    pub eligible_unlocked: u32,
}

impl Review {
    pub(crate) fn from_ad(ad: &Advertisement, state: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            offer: ad.offer_id,
            context: ad.context.clone(),
            context_matches: false,
            expired: None,
            expires_at: ad.expires_at,
            state: state.into(),
            native_asset: ad.native_asset,
            native_atoms: ad.native_atoms.to_string(),
            external: ad.external.clone(),
            external_atoms: ad.external_atoms.to_string(),
            issuer_role: ad.issuer_role,
            private: None,
            original: None,
            approval: None,
            trade: None,
            native: None,
        }
    }
}

impl PrivateReview {
    pub(crate) fn from_terms(terms: &Terms, role: Role) -> Result<Self> {
        let (identity, peer) = match role {
            Role::NativeContributor => (terms.native_identity, terms.external_identity),
            Role::ExternalContributor => (terms.external_identity, terms.native_identity),
        };
        Ok(Self {
            role,
            identity,
            peer,
            terms: terms.digest().map_err(|_| WalletError::History)?,
            beneficiaries: terms.beneficiaries.clone(),
            external: terms.external.clone(),
            fees: terms.fees.clone(),
            timing: terms.timing.clone(),
        })
    }
}

// Escape everything outside printable ASCII, including bidi and terminal controls.
// Bound participant-origin text before rendering; never fall back to Debug/JSON.
fn safe(value: &str) -> Result<String> {
    if value.len() > 128 {
        return Err(WalletError::Limit);
    }
    Ok(value.chars().flat_map(char::escape_default).collect())
}
fn amount(value: &str, native: bool) -> Result<&str> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
        || value.parse::<u128>().is_err()
        || (native && value.parse::<u64>().is_err())
    {
        return Err(WalletError::Request);
    }
    Ok(value)
}
fn role(value: Role) -> &'static str {
    match value {
        Role::NativeContributor => "native contributor",
        Role::ExternalContributor => "external contributor",
    }
}
fn asset(out: &mut String, value: &PublicExternal) {
    match value {
        PublicExternal::Bitcoin { genesis, .. } => {
            let _ = writeln!(
                out,
                "External: Bitcoin genesis {}\nFamily: p2wsh-sha256-timestamp-cltv-v1; unit satoshi",
                hex::encode(genesis)
            );
        }
        PublicExternal::Evm {
            chain_id,
            genesis,
            asset,
            escrow,
            escrow_code_hash,
            template,
        } => {
            let _ = writeln!(
                out,
                "External: EVM chain {chain_id}; genesis {}\nEscrow {} code {} template {}",
                hex::encode(genesis),
                hex::encode(escrow),
                hex::encode(escrow_code_hash),
                hex::encode(template)
            );
            match asset {
                EvmAsset::NativeCoin {} => {
                    let _ = writeln!(out, "Asset: external native coin; unit wei");
                }
                EvmAsset::Erc20 {
                    token,
                    code_hash,
                    implementation,
                } => {
                    let _ = writeln!(
                        out,
                        "Asset: token {} code {}; exact atoms (decimals unknown)",
                        hex::encode(token),
                        hex::encode(code_hash)
                    );
                    match implementation {
                        TokenImplementation::Direct {} => {
                            let _ = writeln!(out, "Implementation: direct");
                        }
                        TokenImplementation::Proxy { address, code_hash } => {
                            let _ = writeln!(
                                out,
                                "Implementation: proxy {} code {}",
                                hex::encode(address),
                                hex::encode(code_hash)
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Render a narrow projection from the owner response. This function cannot
/// dispatch a command, sign, refresh, approve, or open a wallet.
pub fn render(review: &Review) -> Result<String> {
    if review.schema != SCHEMA
        || review
            .native
            .as_ref()
            .is_some_and(|n| n.commands.len() > 32)
    {
        return Err(WalletError::Request);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "PRIVATE SWAP REVIEW — local experimental CLI/IPC\nOffer {}\nSignature: verified by owner (public advertisement); context match: {}\nAdvertisement expiry: {} seconds; expired: {}\nAvailability: UNCONFIRMED\nNegotiation: {}\nIssuer role: {}",
        hex::encode(review.offer),
        review.context_matches,
        review.expires_at,
        match review.expired {
            Some(true) => "yes",
            Some(false) => "no at owner observation time",
            None => "UNKNOWN (clock unavailable)",
        },
        safe(&review.state)?,
        role(review.issuer_role)
    );
    let c = &review.context;
    let _ = writeln!(
        out,
        "Native context: network {} config {} suite {} profile {} engine genesis {}\nNAM: bootstrap {} genesis {} proof {} policy {}",
        hex::encode(c.network),
        hex::encode(c.configuration),
        c.suite,
        hex::encode(c.profile),
        hex::encode(c.engine_genesis),
        hex::encode(c.nam.bootstrap),
        hex::encode(c.nam.genesis),
        hex::encode(c.nam.proof),
        hex::encode(c.nam.policy)
    );
    let _ = writeln!(
        out,
        "Native asset {}\nNative principal: {} exact atoms/test units (no production decimal scale asserted)\nExternal principal: {} exact atoms",
        hex::encode(review.native_asset),
        amount(&review.native_atoms, true)?,
        amount(&review.external_atoms, false)?
    );
    asset(&mut out, &review.external);
    if let Some(p) = &review.private {
        let _ = writeln!(
            out,
            "Local role: {}; identity {}; counterparty {}\nIndependently supplied local Terms digest {}\nLocal approval: {}",
            role(p.role),
            hex::encode(p.identity),
            hex::encode(p.peer),
            hex::encode(p.terms),
            if review.approval.is_some() {
                "COMPLETE (historical consent; no current action authority)"
            } else {
                "INCOMPLETE — explicit approval of exact Terms required"
            }
        );
        let b = &p.beneficiaries;
        let _ = writeln!(
            out,
            "Native claim owner {}; refund owner {}",
            hex::encode(b.native_claim),
            hex::encode(b.native_refund)
        );
        for (name, d) in [("claim", &b.external_claim), ("refund", &b.external_refund)] {
            use cec_swap_core::nam_terms::ExternalDestination;
            match d {
                ExternalDestination::BitcoinScript(bytes) if bytes.len() <= 512 => {
                    let _ = writeln!(out, "External {name} script {}", hex::encode(bytes));
                }
                ExternalDestination::EvmAddress(bytes) => {
                    let _ = writeln!(out, "External {name} address {}", hex::encode(bytes));
                }
                _ => return Err(WalletError::Limit),
            }
        }
        if let External::Bitcoin {
            script_template, ..
        } = &p.external
        {
            let _ = writeln!(
                out,
                "Private approved Bitcoin script hash {}",
                hex::encode(script_template)
            );
        }
        for (action, fee) in [
            ("Fund", &p.fees.native_funding),
            ("Claim", &p.fees.native_claim),
            ("Refund", &p.fees.native_refund),
        ] {
            let _ = writeln!(
                out,
                "{action}: {} pays CEC ceiling {} atoms",
                role(fee.payer),
                fee.ceiling
            );
        }
        let currency = if matches!(&review.external, PublicExternal::Bitcoin { .. }) {
            "BTC satoshi"
        } else {
            "external native coin wei"
        };
        for (action, fee) in [
            ("Fund", &p.fees.external_funding),
            ("Claim", &p.fees.external_claim),
            ("Refund", &p.fees.external_refund),
            (
                "Withdraw (only where supported)",
                &p.fees.external_withdrawal,
            ),
        ] {
            let _ = writeln!(
                out,
                "External {action}: {} pays {currency} ceiling {}",
                role(fee.payer),
                fee.ceiling
            );
        }
        let t = &p.timing;
        let _ = writeln!(
            out,
            "Terms deadlines (seconds): quote expiry {}; last NEW exposure {}; native refund >= {}; external refund threshold {}{}",
            t.quote_expiry,
            t.last_new_exposure,
            t.native_refund,
            t.external_refund,
            if matches!(&review.external, PublicExternal::Bitcoin { .. }) {
                " (previous-block MTP must be strictly greater)"
            } else {
                " (canonical time >=)"
            }
        );
    } else {
        out.push_str(
            "Local approval: INCOMPLETE; private fees, destinations and Terms unavailable\n",
        );
    }
    if let Some(r) = &review.original {
        let _ = writeln!(
            out,
            "Original negotiation request {}; digest {}; outcome {}",
            safe(&r.command_id)?,
            safe(&r.request_digest_hex)?,
            safe(&r.state)?
        );
    }
    if let Some(trade) = review.trade {
        let _ = writeln!(out, "Owned trade {}", hex::encode(trade));
    }
    if let Some(n) = &review.native {
        let _ = writeln!(
            out,
            "Native observation: owner-held authenticated cut H{} state {}; cached local view, no refresh\nCurrent action authority: {}\nNative resolution winner: {}\nCommand history page complete: {}",
            n.height,
            hex::encode(n.state_hash),
            if n.guarded {
                "GUARDED"
            } else {
                "not granted by this read"
            },
            n.resolution_transaction
                .map(hex::encode)
                .unwrap_or_else(|| "NOT OBSERVED at this cut".into()),
            n.commands_complete
        );
        for c in &n.commands {
            let action = match c.branch {
                1 => "Fund",
                2 => "Claim",
                3 => "Refund",
                _ => return Err(WalletError::Request),
            };
            let fee = amount(&c.selected_fee_atoms, true)?;
            let _ = writeln!(
                out,
                "{action} original {} (native {}) selected fee {fee} CEC atoms; transaction {}",
                hex::encode(c.command),
                hex::encode(c.native_command),
                c.transaction
                    .map(hex::encode)
                    .unwrap_or_else(|| "UNKNOWN (no retained signed candidate)".into())
            );
            if let Some(h) = c.included_height {
                let _ = writeln!(
                    out,
                    "Native inclusion H{h}; canonical charge {fee} CEC atoms at cut"
                );
            } else {
                out.push_str("Outcome UNKNOWN/PENDING; paid fee UNKNOWN; retain original request and reservations\n");
            }
            let _ = writeln!(
                out,
                "Historical two-copy protection: {}; current protection/retrieval UNKNOWN",
                c.historical_protection
            );
            match &c.receiving {
                Some(r) if !n.guarded && r.height == n.height && r.eligible_unlocked <= r.owned => {
                    let _ = writeln!(
                        out,
                        "Transaction ordinary outputs at H{}: {} owned, {} witness-verified eligible/unlocked (may include change; zero means spent/locked/absent)",
                        r.height, r.owned, r.eligible_unlocked
                    );
                }
                _ => out.push_str("Receiving eligibility: UNKNOWN / STALE / GUARDED\n"),
            }
        }
    } else {
        out.push_str("Native settlement/eligibility: UNAVAILABLE in this component observation\n");
    }
    out.push_str("Principal current spendability: UNKNOWN; Claim completion alone does not prove available payout\nExternal outcome, actual paid fees and unresolved reserves: UNKNOWN / NOT REFRESHED BY READ\nProposed ceilings/deadlines remain unapproved until bilateral signing and local approval complete. Signed ceilings are not paid fees or fee inputs; mutually exclusive branch caps are not summed. ACK is not settlement; a checkpoint is not recipient eligibility. ETH credit is not withdrawal/delivery.\n");
    out.push_str("Fee bootstrap prerequisite: usable CEC is required for BOTH Claim and onward token-payment fees. Token principal cannot pay CEC fees; zero-fee proof validity promises no timely inclusion. Arrange a separately approved bootstrap before exposure.\nSelected historical P2 BTC/CEC example at H641/H642 (not this wallet's balance): Carol advanced 2 plus transfer fee 1, separately paid Fund fee 1; the advance is non-atomic and may be lost. Bob's received 2 funded Claim fee 1, leaving 1. The entire 40 payout was SPENT onward to Alice 39 + fee 1; it is not currently available. Final ordinary balances were Alice 1039 / Bob 1 / Carol 26 atoms/test units. BTC principal 1000000 sat; Fund/Claim paid 1000/1000 sat; unused refund reserve 100000 sat; setup 846 sat separately. Never sum BTC and CEC numerically.\n");
    out.push_str("Recovery: retain current native recovery factors and authenticated wallet/offer/signing history; retain the external signer AND complete external journal/checkpoint material. Seed/keys alone do not guarantee funded recovery. Original uncertain requests keep their locks; query the exact original. Offer cancellation is not funded cancellation/refund permission. Preimage knowledge cannot be erased; recovery renews neither signed clocks nor writer authority. S08 proves only its selected retained recovery scope; P2/P3 add no portable recovery qualification.\nNext safe step: on uncertainty query the exact original request. Every mutation/resume/Continue requires its existing explicit approval path. This read performs no financial or discovery action.\nPrivacy: owner-visible private output; never publish this review. Public offers/export retain their explicit allowlist. No secret keys, preimages, openings, witnesses or signing material are rendered.\nRoute scope: demonstrated P2 local BTC/CEC only; EVM descriptors do not qualify EVM/public routes. Public activation stays disabled. Desktop GUI is separate. S09 -> S18 after acceptance; S10-S17 SKIPPED_BY_OWNER, not passed.\n");
    if out.len() > MAX_TEXT {
        return Err(WalletError::Limit);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "swap_presentation_tests.rs"]
mod tests;
