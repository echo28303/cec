//! Exact synthetic candidate selection shared by native execution boundaries.

use crate::{Id, dpos_s01_candidate as s01, dpos_s02_candidate as s02};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticCandidate {
    S01,
    S02,
}

impl SyntheticCandidate {
    pub fn from_descriptor_schema(schema: &str) -> Option<Self> {
        match schema {
            s01::DESCRIPTOR_SCHEMA => Some(Self::S01),
            s02::DESCRIPTOR_SCHEMA => Some(Self::S02),
            _ => None,
        }
    }

    pub fn from_authorization_schema(schema: &str) -> Option<Self> {
        match schema {
            s01::AUTHORIZATION_SCHEMA => Some(Self::S01),
            s02::AUTHORIZATION_SCHEMA => Some(Self::S02),
            _ => None,
        }
    }

    pub fn authorization_schema(self) -> &'static str {
        match self {
            Self::S01 => s01::AUTHORIZATION_SCHEMA,
            Self::S02 => s02::AUTHORIZATION_SCHEMA,
        }
    }

    pub fn membership_field(self) -> &'static str {
        match self {
            Self::S01 => "s01_membership",
            Self::S02 => "s02_membership",
        }
    }

    pub fn profile(self) -> Id {
        match self {
            Self::S01 => s01::profile(),
            Self::S02 => s02::profile(),
        }
    }

    pub fn parameters(self) -> &'static [u8] {
        match self {
            Self::S01 => s01::parameters(),
            Self::S02 => s02::parameters(),
        }
    }

    pub fn checked_run_root(self, root: &Path) -> bool {
        match self {
            Self::S01 => s01::checked_run_root(root),
            Self::S02 => s02::checked_run_root(root),
        }
    }
}
