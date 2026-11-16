//! Deliberately captured public receiving DATA that can outlive native Lock.
//!
//! This owner holds no native session, wallet, custody, private selector or
//! callback. Its only shared object is a nonauthorizing revocation bit. The host
//! must call `revoke` for scope/configuration/policy events learned while locked;
//! no private disk, provider or background service is consulted here.
use crate::{
    Id, Result, WalletError,
    interactive_authority::Session,
    native_network::{AccountRoute, NativeNetwork},
    native_receiving::{PolicyValidity, ReceivingDetails, ReceivingView},
    native_session::NativeWallet,
    wallet_accounts::AccountContext,
};
use serde::Serialize;
use std::{
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// Only the selected, intentionally public receiving identity. In particular,
/// this is not the local Catalog account identifier returned by ordinary views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublicReceivingScope {
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
    pub contact_root: Id,
    pub destination: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum PublicReceivingProvenance {
    /// Authentication and private CURRENT checks occurred at capture. This does
    /// not assert that the locked wallet, policy owner or services remain live.
    LastCapturedWhileUnlocked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum PublicReceivingServices {
    NotChecked,
}

/// Closed export allowlist. Construction is private; serialization contains
/// public signed policy bytes and public context/time facts only. There is no
/// deserialize route from renderer DATA into a native acquired snapshot.
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct PublicReceivingSnapshot {
    pub scope: PublicReceivingScope,
    pub signed_package: Vec<u8>,
    pub bundle_id: Id,
    pub generation: u64,
    pub parent: Id,
    pub issued_at: u64,
    pub valid_until: u64,
    pub captured_at: u64,
    pub observed_at: u64,
    pub provenance: PublicReceivingProvenance,
    pub services: PublicReceivingServices,
}

/// Created only by the protected installation selector after checking explicit
/// consent for its exact authenticated account and complete context.
pub(crate) struct LockedReceivingPermit {
    pub(crate) context: AccountContext,
    pub(crate) valid: Arc<Mutex<bool>>,
}
struct Captured {
    public: PublicReceivingSnapshot,
    valid: Arc<Mutex<bool>>,
    captured_clock: Instant,
    wall_highwater: u64,
}
/// RAM-only public publisher. Dropping every private native object is supported;
/// a fresh process starts empty and cannot reconstruct this object from disk.
#[derive(Default)]
pub struct LockedReceiving {
    captured: Option<Captured>,
}
macro_rules! redacted_debug { ($($t:ty),*) => { $(
    impl std::fmt::Debug for $t {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(concat!(stringify!($t), "([PUBLIC DATA REDACTED])"))
        }
    }
)* }; }
redacted_debug!(
    PublicReceivingSnapshot,
    LockedReceiving,
    LockedReceivingPermit
);

fn refused() -> WalletError {
    WalletError::RecoveryGuarded
}
fn wall_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| refused())
}
impl PublicReceivingScope {
    fn from_view(view: &ReceivingView) -> Self {
        Self {
            network: view.network,
            configuration: view.configuration,
            profile: view.profile,
            genesis: view.genesis,
            contact_root: view.contact_root,
            destination: view.destination,
        }
    }
    fn context(&self) -> AccountContext {
        AccountContext {
            network: self.network,
            configuration: self.configuration,
            profile: self.profile,
            genesis: self.genesis,
        }
    }
}
impl LockedReceiving {
    /// Capture only through the genuine S07 unlocked publisher. Calling capture
    /// supersedes any earlier snapshot, including on refusal. Exact account
    /// consent is checked by NativeNetwork, not inferred from public package DATA.
    pub fn capture(
        &mut self,
        details: &ReceivingDetails,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<PublicReceivingScope> {
        self.revoke();
        let permit = network.locked_receiving_permit(wallet, session, account)?;
        let public = details.publish(network, wallet, session, account, |view, package| {
            let scope = PublicReceivingScope::from_view(view);
            let time = wall_now()?;
            if scope.context() != permit.context
                || !*permit.valid.lock().map_err(|_| refused())?
                || view.policy_validity != PolicyValidity::ValidAtObservedTime
                || time < view.observed_at
            {
                return Err(refused());
            }
            let issued_at = view.issued_at.ok_or_else(refused)?;
            let valid_until = view.valid_until.ok_or_else(refused)?;
            if time < issued_at || time >= valid_until {
                return Err(refused());
            }
            Ok(PublicReceivingSnapshot {
                scope,
                signed_package: package.ok_or_else(refused)?.to_vec(),
                bundle_id: view.bundle_id.ok_or_else(refused)?,
                generation: view.generation.ok_or_else(refused)?,
                parent: view.parent.ok_or_else(refused)?,
                issued_at,
                valid_until,
                captured_at: time,
                observed_at: time,
                provenance: PublicReceivingProvenance::LastCapturedWhileUnlocked,
                services: PublicReceivingServices::NotChecked,
            })
        })??;
        if !*permit.valid.lock().map_err(|_| refused())? {
            return Err(refused());
        }
        let scope = public.scope.clone();
        self.captured = Some(Captured {
            wall_highwater: public.captured_at,
            public,
            valid: permit.valid,
            captured_clock: Instant::now(),
        });
        Ok(scope)
    }
    /// Host opt-out, selected scope/configuration change, policy invalidation or
    /// uncheckable lifecycle event suppresses this owned copy permanently.
    /// Independently copied public receiving DATA cannot be recalled.
    pub fn revoke(&mut self) {
        self.captured = None;
    }

    fn with_checked<T>(
        &mut self,
        expected: Option<&PublicReceivingScope>,
        publish: impl FnOnce(&PublicReceivingSnapshot) -> T,
    ) -> Result<T> {
        let result = (|| {
            let captured = self.captured.as_mut().ok_or_else(refused)?;
            let validity = captured.valid.clone();
            let valid = validity.lock().map_err(|_| refused())?;
            captured.check_at(
                wall_now()?,
                captured.captured_clock.elapsed().as_secs(),
                *valid,
            )?;
            if expected.is_some_and(|expected| &captured.public.scope != expected) {
                return Err(refused());
            }
            // Serialize public publication with nonauthorizing revocation. The
            // callback must not reenter a native selector or public publisher.
            Ok(publish(&captured.public))
        })();
        if result.is_err() {
            self.revoke();
        }
        result
    }
    /// A checked public scope suitable for the host's explicit locked surface.
    pub fn scope(&mut self) -> Result<PublicReceivingScope> {
        self.with_checked(None, |public| public.scope.clone())
    }
    /// Pure RAM/time publication. The caller supplies its exact intended public
    /// scope. Wrong scope revokes rather than retargeting an older snapshot.
    /// No result claims CURRENT, ReadyToReceive or endpoint availability.
    /// Callback must not reenter native selection or public publication.
    pub fn publish<T>(
        &mut self,
        expected: &PublicReceivingScope,
        publish: impl FnOnce(&PublicReceivingSnapshot) -> T,
    ) -> Result<T> {
        self.with_checked(Some(expected), publish)
    }
}
impl Captured {
    fn check_at(&mut self, wall: u64, elapsed_seconds: u64, valid: bool) -> Result<()> {
        if !valid || wall < self.wall_highwater {
            return Err(refused());
        }
        let monotonic = self
            .public
            .captured_at
            .checked_add(elapsed_seconds)
            .ok_or_else(refused)?;
        let observed = wall.max(monotonic);
        if observed < self.public.issued_at || observed >= self.public.valid_until {
            return Err(refused());
        }
        self.wall_highwater = wall;
        self.public.observed_at = observed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn captured() -> Captured {
        Captured {
            public: PublicReceivingSnapshot {
                scope: PublicReceivingScope {
                    network: [1; 32],
                    configuration: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                    contact_root: [5; 32],
                    destination: [6; 32],
                },
                signed_package: vec![7],
                bundle_id: [8; 32],
                generation: 1,
                parent: [0; 32],
                issued_at: 10,
                valid_until: 100,
                captured_at: 20,
                observed_at: 20,
                provenance: PublicReceivingProvenance::LastCapturedWhileUnlocked,
                services: PublicReceivingServices::NotChecked,
            },
            valid: Arc::new(Mutex::new(true)),
            captured_clock: Instant::now(),
            wall_highwater: 20,
        }
    }
    #[test]
    fn expiry_rollback_and_revocation_are_terminal() {
        let mut c = captured();
        c.check_at(20, 79, true).unwrap();
        assert_eq!(c.public.observed_at, 99);
        assert!(c.check_at(20, 80, true).is_err());
        let mut c = captured();
        c.check_at(30, 0, true).unwrap();
        assert!(c.check_at(29, 0, true).is_err());
        let mut c = captured();
        assert!(c.check_at(30, 0, false).is_err());
        assert!(LockedReceiving::default().scope().is_err());
    }
    #[test]
    fn serialization_is_exact_public_allowlist() {
        let value = serde_json::to_value(&captured().public).unwrap();
        let mut fields: Vec<_> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "bundle_id",
                "captured_at",
                "generation",
                "issued_at",
                "observed_at",
                "parent",
                "provenance",
                "scope",
                "services",
                "signed_package",
                "valid_until"
            ]
        );
        let mut fields: Vec<_> = value["scope"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "configuration",
                "contact_root",
                "destination",
                "genesis",
                "network",
                "profile"
            ]
        );
        assert!(!format!("{:?}", captured().public).contains("signed_package"));
    }

    #[test]
    fn publication_serializes_with_revocation_and_never_retargets() {
        let mut c = captured();
        let time = wall_now().unwrap();
        c.public.captured_at = time;
        c.public.issued_at = time - 1;
        c.public.valid_until = time + 60;
        c.wall_highwater = time;
        let validity = c.valid.clone();
        let scope = c.public.scope.clone();
        let mut owner = LockedReceiving { captured: Some(c) };
        owner
            .publish(&scope, |_| {
                assert!(
                    validity.try_lock().is_err(),
                    "publication holds revocation gate"
                );
            })
            .unwrap();
        let mut foreign = scope.clone();
        foreign.genesis = [99; 32];
        assert!(owner.publish(&foreign, |_| ()).is_err());
        assert!(owner.publish(&scope, |_| ()).is_err());

        let mut c = captured();
        c.public.captured_at = time;
        c.public.issued_at = time - 1;
        c.public.valid_until = time + 60;
        c.wall_highwater = time;
        let validity = c.valid.clone();
        let mut owner = LockedReceiving { captured: Some(c) };
        *validity.lock().unwrap() = false;
        assert!(owner.publish(&scope, |_| ()).is_err());
        *validity.lock().unwrap() = true;
        assert!(
            owner.publish(&scope, |_| ()).is_err(),
            "revoked snapshot was removed"
        );
    }
}
