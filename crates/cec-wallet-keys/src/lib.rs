//! Pure W03 development-v1 derivation. No wallet, runtime, RNG or persistence.
//!
//! The byte contract is `docs/wallet-keys/DERIVATION.md` in the source tree.
//! This example uses **public synthetic bytes**, never real funds or enrollment:
//!
//! ```
//! use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose, RootSecret};
//! let path = DerivationPath {
//!     version: DerivationVersion::try_from(1u16)?,
//!     network_namespace: [0xa5; 32],
//!     account_index: 0,
//!     purpose: Purpose::FinancialSeed,
//! };
//! let root = RootSecret::from_bytes([0x5a; 32]);
//! let seed = root.derive_nam_account_seed(path);
//! let _for_trusted_nam_consumer: &[u8; 32] = seed.borrow_for_nam();
//! # Ok::<(), cec_wallet_keys::UnsupportedVersion>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::fmt;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Closed development derivation version; unknown numeric versions fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivationVersion {
    /// Exact W03 development-v1 bytes; not a permanent mainnet assignment.
    DevV1,
}

impl DerivationVersion {
    /// Stable numeric version for a later checked catalog/descriptor codec.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::DevV1 => 1,
        }
    }

    fn salt(self) -> &'static [u8; 26] {
        match self {
            Self::DevV1 => b"CEC-W03-DEV-HKDF-SHA256\0\x00\x01",
        }
    }
}

/// The supplied nonsecret numeric derivation version is unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedVersion;

impl fmt::Display for UnsupportedVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unsupported W03 derivation version")
    }
}

impl std::error::Error for UnsupportedVersion {}

impl TryFrom<u16> for DerivationVersion {
    type Error = UnsupportedVersion;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::DevV1),
            _ => Err(UnsupportedVersion),
        }
    }
}

/// Only the established financial seed purpose is available to consumers.
/// There is no public raw-purpose decoder or generic-purpose derivation API.
///
/// ```compile_fail
/// use cec_wallet_keys::Purpose;
/// let _ = Purpose::try_from(65535u16);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// 32-byte input to the existing NAM spending-secret mapping (tag 1).
    FinancialSeed,
}

impl Purpose {
    /// Stable purpose tag for a later descriptor; no secret bytes are returned.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::FinancialSeed => 1,
        }
    }
}

/// Nonsecret derivation scope, containing no root fingerprint or wallet ID.
///
/// Network lengths and account bounds are enforced by their field types:
/// ```compile_fail
/// # use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose};
/// let _ = DerivationPath {
///     version: DerivationVersion::DevV1,
///     network_namespace: [0; 31],
///     account_index: 0,
///     purpose: Purpose::FinancialSeed,
/// };
/// ```
/// ```compile_fail
/// # use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose};
/// let _ = DerivationPath {
///     version: DerivationVersion::DevV1,
///     network_namespace: [0; 32],
///     account_index: 4_294_967_296,
///     purpose: Purpose::FinancialSeed,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivationPath {
    /// Closed version of this exact derivation interpretation.
    pub version: DerivationVersion,
    /// Stable opaque key-identity namespace supplied by trusted code.
    pub network_namespace: [u8; 32],
    /// Full u32 account identity, encoded big-endian; not a BIP32 path index.
    pub account_index: u32,
    /// Financial purpose only in production.
    pub purpose: Purpose,
}

/// Root authority supplied by a trusted in-process creation/recovery boundary.
/// Owned bytes zeroize on drop; caller copies and KDF internal state may remain.
/// There is no root export, branch handle or automatic secret copying.
///
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// let _ = RootSecret::from_bytes([0; 31]);
/// ```
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// fn debug<T: std::fmt::Debug>() {}
/// debug::<RootSecret>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// fn display<T: std::fmt::Display>() {}
/// display::<RootSecret>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// fn clone<T: Clone>() {}
/// clone::<RootSecret>(); // Copy also requires Clone.
/// ```
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// fn serialize<T: serde::Serialize>() {}
/// serialize::<RootSecret>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// fn deserialize<T: serde::de::DeserializeOwned>() {}
/// deserialize::<RootSecret>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::RootSecret;
/// fn expose(root: &RootSecret) -> &[u8; 32] { root }
/// ```
pub struct RootSecret(Zeroizing<[u8; 32]>);

impl RootSecret {
    /// Take 32 high-entropy root bytes from trusted code, without assessing entropy.
    /// This is not a user-facing raw-seed import; the caller owns any prior copies.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Derive a terminal financial seed without exposing network/account branches.
    /// Typed inputs are already valid; a different valid namespace gives a new key.
    pub fn derive_nam_account_seed(&self, path: DerivationPath) -> NamAccountSeed {
        let account = self.derive_account(&path);
        NamAccountSeed(derive_purpose(
            &account,
            path.version,
            path.purpose.as_u16(),
        ))
    }

    fn derive_network(&self, path: &DerivationPath) -> Zeroizing<[u8; 32]> {
        let mut info = [0; 40];
        info[..8].copy_from_slice(b"network\0");
        info[8..].copy_from_slice(&path.network_namespace);
        derive_child(&self.0, path.version, &info)
    }

    fn derive_account(&self, path: &DerivationPath) -> Zeroizing<[u8; 32]> {
        let network = self.derive_network(path);
        let mut info = [0; 12];
        info[..8].copy_from_slice(b"account\0");
        info[8..].copy_from_slice(&path.account_index.to_be_bytes());
        derive_child(&network, path.version, &info)
    }
}

/// Account financial authority: a 32-byte seed, not the native NAM scalar.
/// The only byte access is an explicitly named borrow for a trusted consumer.
///
/// ```compile_fail
/// use cec_wallet_keys::{NamAccountSeed, RootSecret};
/// fn ancestor(seed: NamAccountSeed) -> RootSecret { seed.into() }
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn debug<T: std::fmt::Debug>() {}
/// debug::<NamAccountSeed>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn display<T: std::fmt::Display>() {}
/// display::<NamAccountSeed>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn clone<T: Clone>() {}
/// clone::<NamAccountSeed>(); // Copy also requires Clone.
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn serialize<T: serde::Serialize>() {}
/// serialize::<NamAccountSeed>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn deserialize<T: serde::de::DeserializeOwned>() {}
/// deserialize::<NamAccountSeed>();
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn expose(seed: &NamAccountSeed) -> &[u8; 32] { seed }
/// ```
/// ```compile_fail
/// use cec_wallet_keys::NamAccountSeed;
/// fn outlive(seed: NamAccountSeed) -> &'static [u8; 32] { seed.borrow_for_nam() }
/// ```
pub struct NamAccountSeed(Zeroizing<[u8; 32]>);

impl NamAccountSeed {
    /// Borrow exactly the seed expected by the future internal NAM consumer.
    /// A caller can copy these bytes; this API does not enforce process isolation.
    pub fn borrow_for_nam(&self) -> &[u8; 32] {
        &self.0
    }
}

fn derive_purpose(account: &[u8; 32], version: DerivationVersion, tag: u16) -> Zeroizing<[u8; 32]> {
    let mut info = [0; 10];
    info[..8].copy_from_slice(b"purpose\0");
    info[8..].copy_from_slice(&tag.to_be_bytes());
    derive_child(account, version, &info)
}

fn derive_child(parent: &[u8; 32], version: DerivationVersion, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(version.salt()), parent);
    // The context now holds keyed state. Wipe the returned PRK; dependency
    // internals/temporaries are not covered by this owned-buffer guarantee.
    prk.as_mut_slice().zeroize();
    let mut child = Zeroizing::new([0; 32]);
    hkdf.expand(info, child.as_mut())
        .expect("32 bytes is within the HKDF-SHA-256 output limit");
    child
}

#[cfg(test)]
mod tests;
