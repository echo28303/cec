//! Optional local node controls. Ordinary wallet and network entry points do
//! not construct a node owner or discover, install, or start a service.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    UnsupportedHost,
    NonSigningNodeUnavailable,
}

/// Release-facing operator availability is side-effect free. Current node
/// profiles require separate consensus and financial writers. Development
/// qualification of their lifecycle grants no release node or signer ability.
pub const fn availability() -> Availability {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Availability::NonSigningNodeUnavailable
    } else {
        Availability::UnsupportedHost
    }
}

#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod test_service;

/// Validator enrollment and management are available only in the selected
/// isolated Linux development host.
#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod signer_test_service;

#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod operator_admin;

#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod operator_health;

#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod operator_registry;

#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod operator_stop;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignerRecovery {
    Unavailable,
}

/// Activating imported custody requires enforceable retirement of the original
/// and complete private signing history. This host has no such transfer path.
pub const fn signer_recovery() -> SignerRecovery {
    SignerRecovery::Unavailable
}
