//! Fixed-purpose escrow control framing. No proof or release authority is created here.
use crate::{
    Error, Id, Result,
    certificate::Roster,
    recovery_v2::{Control as RecoveryControl, Resolve},
    wire::{Context, Reader, hash, put_bytes},
};
pub const ENTRY_PREFIX: &[u8] = b"CEC-SWAP-ENTRY-v1\0";
#[derive(Clone, PartialEq, Eq)]
pub enum Control {
    Seal {
        lock: Vec<u8>,
    },
    /// Existing complete report and candidate authentication, under the swap seal identity.
    Fund {
        resolution: Resolve,
    },
    Claim {
        lock_id: Id,
        secret: Id,
    },
    Refund {
        lock_id: Id,
    },
}
impl Control {
    pub fn encode_entry(&self) -> Result<Vec<u8>> {
        let mut body = ENTRY_PREFIX.to_vec();
        match self {
            Self::Seal { lock } => {
                body.push(1);
                put_bytes(&mut body, lock)?;
            }
            Self::Fund { resolution } => {
                body.push(2);
                put_bytes(&mut body, &resolution.encode_entry()?)?;
            }
            Self::Claim { lock_id, secret } => {
                body.push(3);
                body.extend(lock_id);
                body.extend(secret);
            }
            Self::Refund { lock_id } => {
                body.push(4);
                body.extend(lock_id);
            }
        }
        let mut out = Vec::new();
        put_bytes(&mut out, &body)?;
        Ok(out)
    }
    pub fn id(&self) -> Result<Id> {
        hash("SWAP-CONTROL-v1", &[&self.encode_entry()?])
    }
    pub fn decode_entry(
        raw: &[u8],
        context: &Context,
        roster: &Roster,
        max_payment: usize,
        max_entry: usize,
        max_lock: usize,
    ) -> Result<Self> {
        let mut outer = Reader::new(raw, max_entry)?;
        let body = outer.bytes(max_entry)?;
        outer.finish()?;
        let mut r = Reader::new(body, max_entry)?;
        if r.take(ENTRY_PREFIX.len())? != ENTRY_PREFIX {
            return Err(Error::Malformed);
        }
        let control = match r.u8()? {
            1 => Self::Seal {
                lock: r.bytes(max_lock)?.to_vec(),
            },
            2 => {
                let inner = r.bytes(max_entry)?;
                let RecoveryControl::Resolve(resolution) =
                    RecoveryControl::decode_entry(inner, context, roster, max_payment, max_entry)?
                else {
                    return Err(Error::Malformed);
                };
                Self::Fund { resolution }
            }
            3 => Self::Claim {
                lock_id: r.fixed()?,
                secret: r.fixed()?,
            },
            4 => Self::Refund {
                lock_id: r.fixed()?,
            },
            _ => return Err(Error::Malformed),
        };
        r.finish()?;
        Ok(control)
    }
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seal { lock } => f
                .debug_struct("SwapSeal")
                .field("lock_bytes", &lock.len())
                .finish(),
            Self::Fund { resolution } => f
                .debug_struct("SwapFund")
                .field("seal_id", &resolution.seal_id)
                .finish(),
            Self::Claim { lock_id, .. } => f
                .debug_struct("SwapClaim")
                .field("lock_id", lock_id)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::Refund { lock_id } => f
                .debug_struct("SwapRefund")
                .field("lock_id", lock_id)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_resolution_framing_redacts_secrets_and_refuses_trailing_data() {
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let keys = (0..4u8)
            .map(|i| {
                ed25519_dalek::SigningKey::from_bytes(&[i + 1; 32])
                    .verifying_key()
                    .to_bytes()
            })
            .collect::<Vec<_>>();
        let roster = Roster::from_keys(&keys).unwrap();
        for control in [
            Control::Claim {
                lock_id: [4; 32],
                secret: [17; 32],
            },
            Control::Refund { lock_id: [4; 32] },
        ] {
            let raw = control.encode_entry().unwrap();
            assert_eq!(
                Control::decode_entry(&raw, &context, &roster, 10000, 100000, 20000).unwrap(),
                control
            );
            let mut trailing = raw.clone();
            trailing.push(0);
            assert!(
                Control::decode_entry(&trailing, &context, &roster, 10000, 100000, 20000).is_err()
            );
            let length = (trailing.len() - 4) as u32;
            trailing[..4].copy_from_slice(&length.to_le_bytes());
            assert!(
                Control::decode_entry(&trailing, &context, &roster, 10000, 100000, 20000).is_err()
            );
            assert!(!format!("{control:?}").contains("17, 17"));
        }
    }
}
