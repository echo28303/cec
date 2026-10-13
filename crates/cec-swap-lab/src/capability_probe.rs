//! Local qualification policy withdrawal over the maintained signer provider.
//! This does not model physical hardware, change signer identity, or grant authority.
use cec_swap_core::{
    Error, Result,
    adapter::{Action, SignerCapabilities, SignerProvider, SignerRef, SignerScheme},
};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Authority {
    Native,
    External,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyLimit {
    Unavailable,
    ZeroFeeCap,
    ZeroFeeReserve,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeRequest {
    pub action: Action,
    pub authority: Authority,
    pub limit: PolicyLimit,
}

pub(crate) struct Restriction {
    reference: SignerRef,
    limit: PolicyLimit,
}

impl ProbeRequest {
    /// The caller supplies the already registered role-bound references. No
    /// probe request can replace a key, role, scheme, or financial action.
    pub fn restriction(&self, native: &SignerRef, external: &SignerRef) -> Result<Restriction> {
        if !matches!(self.action, Action::FundCec | Action::FundExternal)
            || native.scheme != SignerScheme::CecNative
            || !matches!(
                external.scheme,
                SignerScheme::BitcoinP2wshV1 | SignerScheme::EvmTransaction
            )
        {
            return Err(Error::Signer);
        }
        Ok(Restriction {
            reference: match self.authority {
                Authority::Native => native.clone(),
                Authority::External => external.clone(),
            },
            limit: self.limit,
        })
    }
}

/// A probe only lowers an existing provider's authority. Observation, adapter
/// preparation, signing, submission, and durable state remain the real paths.
pub(crate) struct PolicySigner<P> {
    inner: P,
    restriction: Option<Restriction>,
    target_calls: Arc<AtomicU32>,
}

impl<P> PolicySigner<P> {
    pub fn new(inner: P, restriction: Option<Restriction>) -> Self {
        Self {
            inner,
            restriction,
            target_calls: Arc::new(AtomicU32::new(0)),
        }
    }

    #[cfg(test)]
    pub fn target_calls(&self) -> u32 {
        self.target_calls.load(Ordering::Relaxed)
    }

    pub fn target_counter(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.target_calls)
    }
}

impl<P: SignerProvider> SignerProvider for PolicySigner<P> {
    fn capabilities(&mut self, reference: &SignerRef) -> Result<SignerCapabilities> {
        let limit = self
            .restriction
            .as_ref()
            .filter(|r| &r.reference == reference)
            .map(|r| r.limit);
        if limit.is_some() {
            let _ = self
                .target_calls
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_add(1))
                });
        }
        if matches!(limit, Some(PolicyLimit::Unavailable)) {
            return Err(Error::Signer);
        }
        let mut cap = self.inner.capabilities(reference)?;
        match limit {
            Some(PolicyLimit::ZeroFeeCap) => cap.max_fee = 0,
            Some(PolicyLimit::ZeroFeeReserve) => cap.available_fee_reserve = 0,
            _ => {}
        }
        Ok(cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Provider;
    impl SignerProvider for Provider {
        fn capabilities(&mut self, r: &SignerRef) -> Result<SignerCapabilities> {
            Ok(SignerCapabilities {
                reference: r.clone(),
                actions: vec![Action::FundCec, Action::RefundCec],
                max_fee: 7,
                available_fee_reserve: 11,
            })
        }
    }
    fn reference(scheme: SignerScheme) -> SignerRef {
        SignerRef {
            provider: "registered-owner-provider".into(),
            scheme,
            key_reference: "registered-owner-key".into(),
        }
    }
    fn request(limit: &str) -> ProbeRequest {
        serde_json::from_str(&format!(
            "{{\"action\":\"FundCec\",\"authority\":\"native\",\"limit\":\"{limit}\"}}"
        ))
        .unwrap()
    }

    #[test]
    fn withdrawals_keep_registered_identity_and_other_authority() {
        let native = reference(SignerScheme::CecNative);
        let external = reference(SignerScheme::BitcoinP2wshV1);
        for limit in ["unavailable", "zero_fee_cap", "zero_fee_reserve"] {
            let mut p = PolicySigner::new(
                Provider,
                Some(request(limit).restriction(&native, &external).unwrap()),
            );
            let unaffected = p.capabilities(&external).unwrap();
            assert_eq!(unaffected.reference, external);
            assert_eq!(
                (unaffected.max_fee, unaffected.available_fee_reserve),
                (7, 11)
            );
            let mut alias = native.clone();
            alias.provider = "different-registered-provider".into();
            assert!(p.capabilities(&alias).is_ok());
            let counter = p.target_counter();
            match p.capabilities(&native) {
                Err(Error::Signer) if limit == "unavailable" => {}
                Ok(cap) => {
                    assert_eq!(cap.reference, native);
                    assert_eq!(cap.actions, vec![Action::FundCec, Action::RefundCec]);
                    assert_eq!(
                        (cap.max_fee, cap.available_fee_reserve),
                        if limit == "zero_fee_cap" {
                            (0, 11)
                        } else {
                            (7, 0)
                        }
                    );
                }
                _ => panic!("incorrect bounded policy withdrawal"),
            }
            assert_eq!(p.target_calls(), 1);
            assert_eq!(counter.load(Ordering::Relaxed), 1);
            let mut restored = PolicySigner::new(Provider, None);
            let cap = restored.capabilities(&native).unwrap();
            assert_eq!(cap.reference, native);
            assert_eq!((cap.max_fee, cap.available_fee_reserve), (7, 11));
            assert_eq!(restored.target_calls(), 0);
        }
    }

    #[test]
    fn closed_probe_requests_cannot_invent_authority_or_disclose() {
        let native = reference(SignerScheme::CecNative);
        let external = reference(SignerScheme::EvmTransaction);
        for raw in [
            r#"{"action":"FundCec","authority":"native","limit":"unknown"}"#,
            r#"{"action":"FundCec","authority":"replacement-key","limit":"unavailable"}"#,
            r#"{"action":"FundCec","authority":"native","limit":"unavailable","key":"other"}"#,
            r#"{"action":"FundCec","authority":"native","authority":"external","limit":"unavailable"}"#,
        ] {
            assert!(serde_json::from_str::<ProbeRequest>(raw).is_err());
        }
        let claim: ProbeRequest = serde_json::from_str(
            r#"{"action":"ClaimCec","authority":"native","limit":"unavailable"}"#,
        )
        .unwrap();
        assert!(matches!(
            claim.restriction(&native, &external),
            Err(Error::Signer)
        ));
        assert!(matches!(
            request("unavailable").restriction(&external, &native),
            Err(Error::Signer)
        ));
    }

    #[test]
    fn external_policy_withdrawal_targets_both_supported_schemes() {
        let native = reference(SignerScheme::CecNative);
        let request: ProbeRequest = serde_json::from_str(
            r#"{"action":"FundExternal","authority":"external","limit":"zero_fee_reserve"}"#,
        )
        .unwrap();
        for scheme in [SignerScheme::BitcoinP2wshV1, SignerScheme::EvmTransaction] {
            let external = reference(scheme);
            let mut p = PolicySigner::new(
                Provider,
                Some(request.restriction(&native, &external).unwrap()),
            );
            let cap = p.capabilities(&external).unwrap();
            assert_eq!(cap.reference, external);
            assert_eq!((cap.max_fee, cap.available_fee_reserve), (7, 0));
            assert_eq!(p.capabilities(&native).unwrap().available_fee_reserve, 11);
            assert_eq!(p.target_calls(), 1);
        }
    }

    fn btc_config(role: cec_swap_core::terms::Role) -> crate::ActorConfig {
        crate::ActorConfig {
            wallet_configuration: None,
            run: "/unavailable-capability-probe".into(),
            directory: "/unavailable-capability-probe/B".into(),
            role,
            pair: "btc".into(),
            bitcoin_cli: None,
            bitcoin_datadir: None,
            bitcoin_port: None,
            base_endpoint: None,
            base_identity: None,
            base_address: None,
            eth_endpoint: None,
            eth_identity: None,
            eth_address: None,
            confirmations: 1,
            public_profile: None,
            engine_directory: None,
            engine_keyring: None,
            actor_socket: None,
        }
    }

    #[test]
    fn actual_btc_refund_provider_needs_no_free_wallet_rpc() {
        use cec_swap_core::terms::Role;
        let c = btc_config(Role::ExternalContributor);
        let q = crate::tests::generated_quote(true);
        // An actual funding-wallet lookup would fail. The production provider
        // must use the signed HTLC fee source for this exact refund action.
        assert!(c.core().is_err());
        let mut p = crate::LocalSigner::for_action(&c, &q.terms, Action::RefundExternal).unwrap();
        let cap = p.capabilities(&c.signer()).unwrap();
        assert_eq!(cap.reference, c.signer());
        assert!(cap.actions.contains(&Action::RefundExternal));
        assert_eq!(cap.max_fee, 1000);
        assert_eq!(cap.available_fee_reserve, q.terms.external_gross - 330);
        let mut funding =
            crate::LocalSigner::for_action(&c, &q.terms, Action::FundExternal).unwrap();
        assert!(funding.capabilities(&c.signer()).is_err());
    }

    #[test]
    fn actual_btc_settlement_provider_budget_boundaries_and_roles() {
        use cec_swap_core::terms::Role;
        let b = btc_config(Role::ExternalContributor);
        let a = btc_config(Role::CecContributor);
        let mut terms = crate::tests::generated_quote(true).terms;
        terms.external_min_receive = 1;
        for gross in [330, 331] {
            terms.external_gross = gross;
            let mut p = crate::LocalSigner::for_action(&b, &terms, Action::RefundExternal).unwrap();
            assert_eq!(
                p.capabilities(&b.signer()).unwrap().available_fee_reserve,
                gross - 330
            );
        }
        terms.external_gross = 329;
        assert!(matches!(
            crate::LocalSigner::for_action(&b, &terms, Action::RefundExternal),
            Err(Error::Fee)
        ));
        terms.external_gross = 1000;
        terms.external_min_receive = 1000;
        let mut p = crate::LocalSigner::for_action(&a, &terms, Action::ClaimExternal).unwrap();
        assert_eq!(
            p.capabilities(&a.signer()).unwrap().available_fee_reserve,
            0
        );
        terms.external_min_receive = 1001;
        assert!(crate::LocalSigner::for_action(&a, &terms, Action::ClaimExternal).is_err());
        terms.external_min_receive = 999;
        assert!(crate::LocalSigner::for_action(&a, &terms, Action::RefundExternal).is_err());
        assert!(crate::LocalSigner::for_action(&b, &terms, Action::ClaimExternal).is_err());
    }
}
