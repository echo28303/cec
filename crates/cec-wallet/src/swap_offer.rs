//! S09 off-chain discovery and private negotiation. These commands neither
//! activate a route nor fund a swap. All signed private results stay in the
//! ordinary protected runtime output; public export selects only the ad type.
use cec_swap_core::nam_terms::Role;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Identity {
        command_id: String,
    },
    Publish {
        command_id: String,
        advertisement_b64: String,
    },
    Propose {
        command_id: String,
        advertisement_b64: String,
        request_id_hex: String,
        terms_b64: String,
        role: Role,
    },
    Accept {
        command_id: String,
        proposal_b64: String,
        terms_b64: String,
        role: Role,
    },
    Finalize {
        command_id: String,
        acceptance_b64: String,
    },
    Cancel {
        command_id: String,
        offer_id_hex: String,
    },
    /// Resume only the original immutable signing intent. The caller explicitly
    /// approves this current privileged action, separately from a status read.
    Resume {
        command_id: String,
        request_digest_hex: String,
    },
    Preview {
        advertisement_b64: String,
    },
    Status {
        offer_id_hex: Option<String>,
    },
    Query {
        command_id: String,
        request_digest_hex: String,
    },
}

impl Command {
    pub fn read_only(&self) -> bool {
        matches!(
            self,
            Self::Preview { .. } | Self::Status { .. } | Self::Query { .. }
        )
    }
    pub fn command_id(&self) -> Option<&str> {
        match self {
            Self::Identity { command_id }
            | Self::Publish { command_id, .. }
            | Self::Propose { command_id, .. }
            | Self::Accept { command_id, .. }
            | Self::Finalize { command_id, .. }
            | Self::Cancel { command_id, .. }
            | Self::Resume { command_id, .. }
            | Self::Query { command_id, .. } => Some(command_id),
            _ => None,
        }
    }
    /// Only initial mutations own a stable retained request. Resume and Query
    /// refer to that record; they cannot replace its original bytes.
    pub fn retained_mutation_id(&self) -> Option<&str> {
        if self.read_only() || matches!(self, Self::Resume { .. }) {
            None
        } else {
            self.command_id()
        }
    }
    pub fn request_digest_hex(&self) -> crate::Result<String> {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(self).map_err(|_| crate::WalletError::Request)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
    pub fn valid(&self) -> bool {
        use crate::pndr_api::hex_id;
        let encoded = |s: &str, max| {
            cec_api::decode(s, max).is_ok_and(|b| !b.is_empty() && cec_api::encode(&b) == s)
        };
        if self.command_id().is_some_and(|s| !hex_id(s, 32)) {
            return false;
        }
        match self {
            Self::Identity { .. } => true,
            Self::Publish {
                advertisement_b64, ..
            } => cec_api::decode(
                advertisement_b64,
                cec_swap_core::nam_offer::MAX_PUBLIC_ENVELOPE,
            )
            .is_ok_and(|bytes| {
                cec_api::encode(&bytes) == *advertisement_b64
                    && serde_json::from_slice::<cec_swap_core::nam_offer::Advertisement>(&bytes)
                        .is_ok_and(|ad| ad.validate().is_ok())
            }),
            Self::Propose {
                advertisement_b64,
                request_id_hex,
                terms_b64,
                ..
            } => {
                encoded(advertisement_b64, 16384)
                    && hex_id(request_id_hex, 64)
                    && encoded(terms_b64, cec_swap_core::nam_terms::MAX_ENVELOPE)
            }
            Self::Accept {
                proposal_b64,
                terms_b64,
                ..
            } => {
                encoded(proposal_b64, 65536)
                    && encoded(terms_b64, cec_swap_core::nam_terms::MAX_ENVELOPE)
            }
            Self::Finalize { acceptance_b64, .. } => encoded(acceptance_b64, 65536),
            Self::Cancel { offer_id_hex, .. } => hex_id(offer_id_hex, 64),
            Self::Resume {
                request_digest_hex, ..
            }
            | Self::Query {
                request_digest_hex, ..
            } => hex_id(request_digest_hex, 64),
            Self::Preview { advertisement_b64 } => encoded(advertisement_b64, 16384),
            Self::Status { offer_id_hex } => offer_id_hex.as_ref().is_none_or(|s| hex_id(s, 64)),
        }
    }
}

/// Shared owner dispatch used by the resident backend and focused offline
/// fixtures. `actual`, `now`, and mutation eligibility are owner-supplied;
/// imported files cannot appoint them. The store still enforces its writer.
pub(crate) fn dispatch(
    store: &mut crate::wallet_store::WalletStore,
    command: &Command,
    actual: &cec_swap_core::nam_terms::NativeContext,
    now: u64,
    mutation_allowed: bool,
) -> crate::Result<serde_json::Value> {
    use crate::WalletError;
    if !command.valid() {
        return Err(WalletError::Request);
    }
    match command {
        Command::Query {
            command_id,
            request_digest_hex,
        } => {
            let mut value = store.swap_offer_query(command_id)?;
            if value["state"] == "NOT_FOUND" {
                value["request_digest_hex"] = request_digest_hex.clone().into();
                value["result"] = serde_json::json!({});
            } else if value["request_digest_hex"].as_str() != Some(request_digest_hex.as_str()) {
                return Err(WalletError::History);
            }
            Ok(value)
        }
        Command::Status { offer_id_hex } => {
            let mut value = store.swap_offer_status(offer_id_hex.as_deref())?;
            fn expiry(value: &mut serde_json::Value, now: u64) {
                if let Some(offers) = value.get_mut("offers").and_then(|v| v.as_array_mut()) {
                    for offer in offers {
                        expiry(offer, now);
                    }
                } else if let Some(deadline) = value["expires_at"].as_u64() {
                    let expired = now >= deadline;
                    value["expired"] = if now == 0 {
                        serde_json::Value::Null
                    } else {
                        expired.into()
                    };
                    if expired && value["state"] == "OFFERED" {
                        value["state"] = "EXPIRED".into();
                        value["next_action"] = "RETAIN_HISTORY".into();
                    } else if expired && value["state"] == "RESERVED" {
                        value["next_action"] = "QUERY_ORIGINAL_RETAIN_RESERVATION".into();
                    } else if expired
                        && value["state"] == "AGREED"
                        && value["approval_state"] == "NOT_APPROVED"
                    {
                        value["next_action"] = "RETAIN_SIGNED_AGREEMENT".into();
                    }
                }
            }
            expiry(&mut value, now);
            if let Some(projection) = value.get_mut("review") {
                let mut review: crate::swap_presentation::Review = serde_json::from_slice(
                    &serde_json::to_vec(projection).map_err(|_| WalletError::Artifact)?,
                )
                .map_err(|_| WalletError::Artifact)?;
                if &review.context != actual {
                    return Err(WalletError::Network);
                }
                review.context_matches = true;
                review.expired = (now != 0).then_some(now >= review.expires_at);
                review.state = if review.expired == Some(true) && review.state == "OFFERED" {
                    "EXPIRED".into()
                } else {
                    review.state
                };
                *projection = serde_json::to_value(review).map_err(|_| WalletError::Artifact)?;
            }
            Ok(value)
        }
        Command::Preview { advertisement_b64 } => {
            let raw =
                cec_api::decode(advertisement_b64, 16384).map_err(|_| WalletError::Request)?;
            let ad = cec_swap_core::nam_offer::SignedAdvertisement::from_json(&raw)
                .map_err(|_| WalletError::Request)?;
            let mut review = crate::swap_presentation::Review::from_ad(
                &ad.advertisement,
                "PUBLIC_ADVERTISEMENT",
            );
            review.context_matches = &ad.advertisement.context == actual;
            review.expired = (now != 0).then_some(now >= ad.advertisement.expires_at);
            Ok(serde_json::json!({
                "advertisement_b64": cec_api::encode(&ad.to_json().map_err(|_| WalletError::Request)?),
                "offer_id_hex": hex::encode(ad.advertisement.offer_id),
                "signature_verified": true,
                "context_matches": &ad.advertisement.context == actual,
                "expired": (now != 0).then_some(now >= ad.advertisement.expires_at),
                "availability": "UNCONFIRMED",
                "route_activated": false,
                "review": review,
            }))
        }
        _ => {
            if !mutation_allowed {
                return Err(WalletError::Busy);
            }
            store.swap_offer_execute(command, actual, now)
        }
    }
}
