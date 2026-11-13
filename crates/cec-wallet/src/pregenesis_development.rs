//! DEVELOPMENT-ONLY pre-genesis receiving DATA. No keys, proofs, enrollment,
//! persistence, network installation or financial authority live here.
//!
//! See `docs/wallet-keys/PREGENESIS-RECEIVING.md` for the exact byte contract and
//! OPEN permanent gates. Independent expectations are trusted synthetic fixture
//! inputs, NOT authenticated configuration. A consistent destination does not
//! establish knowledge of its NAM spending secret, delivery or launch.
//!
//! Deliberately absent operational conversions (normal library boundary):
//! ```compile_fail
//! use cec_wallet::{pregenesis_development::DevelopmentDescription,
//!                  wallet_accounts::AccountContext};
//! fn promote(data: DevelopmentDescription) -> AccountContext { data.into() }
//! ```
//! ```compile_fail
//! use cec_wallet::{pregenesis_development::ConsistentDevelopmentData,
//!                  native_network::InstalledNetwork};
//! fn promote(data: ConsistentDevelopmentData) -> InstalledNetwork { data.into() }
//! ```
//! ```compile_fail
//! use cec_wallet::{pregenesis_development::ConsistentDevelopmentData,
//!                  native_network::AccountRoute};
//! fn promote(data: ConsistentDevelopmentData) -> AccountRoute { data.into() }
//! ```

use crate::Id;
use cec_nam::note::FieldBytes;
use sha2::{Digest, Sha256};

pub const MAX_ENCODED_BYTES: usize = 4096;
pub const DEVELOPMENT_MAGIC: &[u8; 32] = b"CEC-PREGENESIS-DEVELOPMENT-ONLY\0";
pub const DEVELOPMENT_VERSION: u16 = 1;
/// Receiving-description DATA, under the development magic only.
pub const DEVELOPMENT_PURPOSE: u8 = 1;
const DESTINATION_FORMAT: u8 = 1; // Canonical NAM owner field, not an address/proof.
const DELIVERY_VERSION: u16 = 1;
const CONTROL_REQUIREMENT: u8 = 1; // Unfunded NAM owner knowledge, NOT implemented.
const COMMITMENT_DOMAIN: &[u8] = b"CEC-PREGENESIS-DEVELOPMENT-COMMITMENT-v1\0";

/// All inputs are synthetic public DATA. Hashes describe required content;
/// neither a hash nor a canonical field proves that content/control exists.
/// There are no opaque payloads, private paths, roots, keys or extension fields.
#[derive(Clone, PartialEq, Eq)]
pub struct DevelopmentFields {
    pub intended_launch: Id,
    pub derivation_contract: Id,
    pub synthetic_namespace: Id,
    pub program: Id,
    pub program_version: u32,
    pub terms: Id,
    pub destination: FieldBytes,
    pub delivery_contract_version: u16,
    pub delivery_commitment: Id,
    pub control_contract: Id,
    /// Program-scoped association, never a global root or person-uniqueness ID.
    pub participation: Option<Id>,
}

impl DevelopmentFields {
    fn check(&self) -> Result<(), Error> {
        if self.delivery_contract_version != DELIVERY_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if self.program_version == 0
            || self.destination.is_zero()
            || [
                self.intended_launch,
                self.derivation_contract,
                self.synthetic_namespace,
                self.program,
                self.terms,
                self.delivery_commitment,
                self.control_contract,
            ]
            .contains(&[0; 32])
            || self.participation == Some([0; 32])
        {
            return Err(Error::InvalidField);
        }
        Ok(())
    }
}

/// Structurally valid, untrusted development DATA; no authority is implied.
#[derive(Clone, PartialEq, Eq)]
pub struct DevelopmentDescription(DevelopmentFields);

/// Independently chosen development fixture expectations. No decoder or trust
/// loader is provided. Copying expectations from submitted DATA authenticates
/// nothing; even independently supplied expectations establish consistency only.
pub struct DevelopmentExpectations(DevelopmentFields);

impl DevelopmentExpectations {
    pub fn new(fields: DevelopmentFields) -> Result<Self, Error> {
        fields.check()?;
        Ok(Self(fields))
    }
}

/// Exact equality with independent development expectations, still DATA only.
pub struct ConsistentDevelopmentData(DevelopmentDescription);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentStatus {
    NonEnrollable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityStatus {
    Unestablished,
}

impl ConsistentDevelopmentData {
    pub fn description(&self) -> &DevelopmentDescription {
        &self.0
    }
    pub fn enrollment_status(&self) -> EnrollmentStatus {
        EnrollmentStatus::NonEnrollable
    }
    /// Unfunded destination-control verification is unsupported, including for
    /// otherwise consistent DATA. There is no verifier callback or trusted flag.
    pub fn control_status(&self) -> AuthorityStatus {
        AuthorityStatus::Unestablished
    }
    pub fn launch_status(&self) -> AuthorityStatus {
        AuthorityStatus::Unestablished
    }
    pub fn financial_status(&self) -> AuthorityStatus {
        AuthorityStatus::Unestablished
    }
}

impl DevelopmentDescription {
    pub fn new(fields: DevelopmentFields) -> Result<Self, Error> {
        fields.check()?;
        Ok(Self(fields))
    }

    pub fn fields(&self) -> &DevelopmentFields {
        &self.0
    }

    /// Closed binary grammar: exactly 300 bytes without association or 332 with
    /// one. No serialization fallback, padding, unknown fields or negotiation.
    pub fn encode(&self) -> Vec<u8> {
        let f = &self.0;
        let mut out = Vec::with_capacity(332);
        out.extend_from_slice(DEVELOPMENT_MAGIC);
        out.extend_from_slice(&DEVELOPMENT_VERSION.to_le_bytes());
        out.push(DEVELOPMENT_PURPOSE);
        for id in [
            f.intended_launch,
            f.derivation_contract,
            f.synthetic_namespace,
            f.program,
        ] {
            out.extend_from_slice(&id);
        }
        out.extend_from_slice(&f.program_version.to_le_bytes());
        out.extend_from_slice(&f.terms);
        out.push(DESTINATION_FORMAT);
        out.extend_from_slice(&f.destination.bytes());
        out.extend_from_slice(&f.delivery_contract_version.to_le_bytes());
        out.extend_from_slice(&f.delivery_commitment);
        out.push(CONTROL_REQUIREMENT);
        out.extend_from_slice(&f.control_contract);
        match f.participation {
            None => out.push(0),
            Some(id) => {
                out.push(1);
                out.extend_from_slice(&id);
            }
        }
        out
    }

    /// Reject the encoded cap before parsing/allocation; exact EOF is mandatory.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ENCODED_BYTES {
            return Err(Error::Oversized);
        }
        let mut r = Reader(bytes);
        if r.take::<32>()? != *DEVELOPMENT_MAGIC {
            return Err(Error::UnsupportedPurpose);
        }
        if u16::from_le_bytes(r.take()?) != DEVELOPMENT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if r.take::<1>()?[0] != DEVELOPMENT_PURPOSE {
            return Err(Error::UnsupportedPurpose);
        }
        let intended_launch = r.take()?;
        let derivation_contract = r.take()?;
        let synthetic_namespace = r.take()?;
        let program = r.take()?;
        let program_version = u32::from_le_bytes(r.take()?);
        let terms = r.take()?;
        if r.take::<1>()?[0] != DESTINATION_FORMAT {
            return Err(Error::UnsupportedVersion);
        }
        let destination = FieldBytes::new(r.take()?).map_err(|_| Error::InvalidField)?;
        let delivery_contract_version = u16::from_le_bytes(r.take()?);
        let delivery_commitment = r.take()?;
        if r.take::<1>()?[0] != CONTROL_REQUIREMENT {
            return Err(Error::UnsupportedVersion);
        }
        let control_contract = r.take()?;
        let participation = match r.take::<1>()?[0] {
            0 => None,
            1 => Some(r.take()?),
            _ => return Err(Error::Encoding),
        };
        if !r.0.is_empty() {
            return Err(Error::Encoding);
        }
        Self::new(DevelopmentFields {
            intended_launch,
            derivation_contract,
            synthetic_namespace,
            program,
            program_version,
            terms,
            destination,
            delivery_contract_version,
            delivery_commitment,
            control_contract,
            participation,
        })
    }

    /// SHA256(domain || complete canonical encoding); a commitment, not proof.
    pub fn commitment(&self) -> Id {
        let mut h = Sha256::new();
        h.update(COMMITMENT_DOMAIN);
        h.update(self.encode());
        h.finalize().into()
    }

    /// Compare every meaning-bearing field, including explicit association
    /// absence, against separate expectations. Never returns an approval.
    pub fn validate(
        &self,
        expected: &DevelopmentExpectations,
    ) -> Result<ConsistentDevelopmentData, Error> {
        if self.0 != expected.0 {
            return Err(Error::ExpectationsMismatch);
        }
        Ok(ConsistentDevelopmentData(self.clone()))
    }
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let bytes = self.0.get(..N).ok_or(Error::Encoding)?;
        let value = bytes.try_into().map_err(|_| Error::Encoding)?;
        self.0 = &self.0[N..];
        Ok(value)
    }
}

/// Bounded errors carry no submitted bytes or identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("development description exceeds encoded limit")]
    Oversized,
    #[error("invalid development encoding")]
    Encoding,
    #[error("unsupported development purpose")]
    UnsupportedPurpose,
    #[error("unsupported development version")]
    UnsupportedVersion,
    #[error("invalid development field")]
    InvalidField,
    #[error("independent development expectations differ")]
    ExpectationsMismatch,
}

macro_rules! redact {
    ($($ty:ty),*) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )*};
}
redact!(
    DevelopmentFields,
    DevelopmentDescription,
    DevelopmentExpectations,
    ConsistentDevelopmentData
);
