//! Fresh-key provisioning. There is deliberately no public raw-key reset API.
use crate::{
    StoreError,
    guard::{Guard, check_private, sync_directory, write_new_private},
};
use cec_core::Id;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use std::os::unix::fs::DirBuilderExt;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

/// A fresh, persisted identity that has not yet been bound to a network/store.
/// Its fields and the signing secret are never exposed to a caller.
pub struct ProvisionedIdentity {
    pub(crate) directory: PathBuf,
    public_key: Id,
}
impl ProvisionedIdentity {
    pub fn provision(directory: &Path) -> Result<Self, StoreError> {
        if directory.exists() {
            return Err(StoreError::Exists);
        }
        let parent = directory
            .parent()
            .ok_or(StoreError::Layout)?
            .canonicalize()?;
        let name = directory.file_name().ok_or(StoreError::Layout)?;
        let directory = parent.join(name);
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        sync_directory(&parent)?;
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        let public_key = key.verifying_key().to_bytes();
        write_new_private(&directory.join("cec-signing-key.bin"), &key.to_bytes())?;
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        let guard = Guard::create(&directory.join("cec-continuity.bin"), public_key, nonce)?;
        drop(guard);
        drop(key);
        Ok(Self {
            directory,
            public_key,
        })
    }
    /// Resume an interrupted network-generation step only while the identity
    /// has never been bound or used. Bound/missing guard history is rejected.
    pub fn open_unbound(directory: &Path) -> Result<Self, StoreError> {
        check_private(directory, true)?;
        let directory = directory.canonicalize()?;
        let key = load_key(&directory)?;
        let (guard, ()) = Guard::open_checked(&directory.join("cec-continuity.bin"), |guard| {
            guard.require_pristine()?;
            if key.verifying_key().to_bytes() != guard.public_key {
                return Err(StoreError::Integrity);
            }
            Ok(())
        })?;
        Ok(Self {
            directory,
            public_key: guard.public_key,
        })
    }
    /// Separate domain-bound local registration challenge; never a vote API.
    pub fn prove_possession(&self, challenge: Id) -> Result<[u8; 64], StoreError> {
        let key = load_key(&self.directory)?;
        let (_guard, ()) =
            Guard::open_checked(&self.directory.join("cec-continuity.bin"), |guard| {
                guard.require_pristine()?;
                if key.verifying_key().to_bytes() != self.public_key
                    || guard.public_key != self.public_key
                {
                    return Err(StoreError::Integrity);
                }
                Ok(())
            })?;
        let message =
            cec_core::certificate::Roster::possession_statement(challenge, self.public_key)?;
        Ok(key.sign(&message).to_bytes())
    }
    /// Prove the distinct financial key for one complete B03 enrollment.
    /// This domain cannot sign a financial vote or appoint an administrator.
    pub fn prove_financial_enrollment(
        &self,
        request: &cec_nam::dpos::admin::ControlRequest,
    ) -> Result<[u8; 64], StoreError> {
        if !matches!(request.action,
            cec_nam::dpos::admin::ControlAction::FinancialEnroll { financial_key, .. }
                if financial_key == self.public_key)
        {
            return Err(StoreError::Configuration);
        }
        let message = request
            .possession_message()
            .map_err(|_| StoreError::Configuration)?;
        let key = load_key(&self.directory)?;
        let (_guard, ()) =
            Guard::open_checked(&self.directory.join("cec-continuity.bin"), |guard| {
                guard.require_pristine()?;
                if key.verifying_key().to_bytes() != self.public_key
                    || guard.public_key != self.public_key
                {
                    return Err(StoreError::Integrity);
                }
                Ok(())
            })?;
        Ok(key.sign(&message).to_bytes())
    }
    pub fn public_key(&self) -> Id {
        self.public_key
    }
    pub fn directory(&self) -> &Path {
        &self.directory
    }
}
pub(crate) fn load_key(directory: &Path) -> Result<SigningKey, StoreError> {
    check_private(directory, true)?;
    let path = directory.join("cec-signing-key.bin");
    check_private(&path, false)?;
    let mut file = File::open(path)?;
    if file.metadata()?.len() != 32 {
        return Err(StoreError::Integrity);
    }
    let mut seed = [0; 32];
    file.read_exact(&mut seed)?;
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(key)
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;
    use cec_nam::dpos::admin::{Context, ControlAction, ControlRequest};
    use ed25519_dalek::{Signature, VerifyingKey};

    #[test]
    fn b03_financial_possession_binds_request_and_requires_pristine_custody() {
        let root = std::env::temp_dir().join(format!(
            "cec-b03-enrollment-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let identity = ProvisionedIdentity::provision(&root.join("identity")).unwrap();
        let mut request = ControlRequest {
            context: Context {
                network: [1; 32],
                genesis: [2; 32],
                configuration: [3; 32],
                profile: [4; 32],
                state_binding: [5; 32],
            },
            nam_context: [6; 32],
            pool: [7; 32],
            request_id: [8; 32],
            sequence: 2,
            action: ControlAction::FinancialEnroll {
                financial_key: identity.public_key(),
                possession: [0; 64],
            },
        };
        let signature = identity.prove_financial_enrollment(&request).unwrap();
        let public = VerifyingKey::from_bytes(&identity.public_key()).unwrap();
        public
            .verify_strict(
                &request.possession_message().unwrap(),
                &Signature::from_bytes(&signature),
            )
            .unwrap();
        request.request_id = [9; 32];
        assert!(
            public
                .verify_strict(
                    &request.possession_message().unwrap(),
                    &Signature::from_bytes(&signature)
                )
                .is_err()
        );
        request.action = ControlAction::RotateConsensus {
            old_key: [11; 32],
            new_key: identity.public_key(),
            possession: [0; 64],
        };
        assert!(matches!(
            identity.prove_financial_enrollment(&request),
            Err(StoreError::Configuration)
        ));
        request.action = ControlAction::FinancialEnroll {
            financial_key: [12; 32],
            possession: [0; 64],
        };
        assert!(matches!(
            identity.prove_financial_enrollment(&request),
            Err(StoreError::Configuration)
        ));
        request.action = ControlAction::FinancialEnroll {
            financial_key: identity.public_key(),
            possession: [0; 64],
        };
        // A genuine retained committed journal forbids reusing a key as pristine.
        // This test record grants no financial, consensus or administrator authority.
        let path = identity.directory().join("cec-continuity.bin");
        let (mut guard, ()) = Guard::open_checked(&path, |guard| guard.require_pristine()).unwrap();
        guard
            .prepare(
                &crate::codec::CheckedRecords::new(vec![crate::codec::Record::new(
                    "meta",
                    b"test-used-custody",
                    b"used",
                )])
                .unwrap(),
            )
            .unwrap();
        guard.commit().unwrap();
        drop(guard);
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            identity.prove_financial_enrollment(&request),
            Err(StoreError::HistoryUnavailable)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(identity);
        fs::remove_dir_all(root).unwrap();
    }
}
