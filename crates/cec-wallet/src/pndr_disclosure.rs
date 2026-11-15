//! Explicit owner-local selection. Preview contains no opening or rho; only the
//! separately requested canonical export transfers those private fields.
use cec_disclosure::SelectedOutputDisclosureV1;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum DisclosureSelector {
    Outgoing {
        workflow_id: [u8; 16],
        output_index: u16,
        include_change: bool,
    },
    Incoming {
        transaction_id: [u8; 32],
        output_index: u16,
        include_change: bool,
    },
}
impl DisclosureSelector {
    pub fn valid(&self) -> bool {
        usize::from(self.output_index()) < cec_nam::note::OUTPUTS
    }
    pub fn output_index(&self) -> u16 {
        match self {
            Self::Outgoing { output_index, .. } | Self::Incoming { output_index, .. } => {
                *output_index
            }
        }
    }
    pub fn include_change(&self) -> bool {
        match self {
            Self::Outgoing { include_change, .. } | Self::Incoming { include_change, .. } => {
                *include_change
            }
        }
    }
    fn hash_into(&self, hash: &mut Sha256) {
        match self {
            Self::Outgoing { workflow_id, .. } => {
                hash.update([1]);
                hash.update(workflow_id);
            }
            Self::Incoming { transaction_id, .. } => {
                hash.update([2]);
                hash.update(transaction_id);
            }
        }
        hash.update(self.output_index().to_le_bytes());
        hash.update([u8::from(self.include_change())]);
    }
}

/// The fixed field list is a disclosure notice, never a redaction request.
pub const DISCLOSED_FIELDS: [&str; 4] = ["asset", "amount", "owner", "rho"];

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisclosurePreview {
    pub selector: DisclosureSelector,
    pub transaction_id: [u8; 32],
    pub output_index: u16,
    pub role: DisclosureRole,
    /// Derived from the exact selected candidate. Swap support is receipt-only.
    pub origin: cec_disclosure::ReceiptOrigin,
    /// Swap previews require F = R - 1 and the authenticated signed successor R.
    pub cut_height: Option<u64>,
    pub anchor_height: Option<u64>,
    pub asset_id: [u8; 32],
    pub atomic_amount: String,
    pub commitment: [u8; 32],
    /// Cryptographic identifier; not a contact identity or proof of control.
    pub owner_field: [u8; 32],
    pub network: [u8; 32],
    pub config: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
    pub disclosed_fields: Vec<String>,
    pub complete_opening_disclosed: bool,
    pub preview_digest: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureRole {
    OutgoingRecipient,
    IncomingOutput,
    Change,
}
impl DisclosurePreview {
    pub fn valid(&self) -> bool {
        self.matches_selector(&self.selector)
            && self
                .atomic_amount
                .parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == self.atomic_amount)
            && match self.origin {
                cec_disclosure::ReceiptOrigin::Transfer => {
                    self.cut_height.is_none() && self.anchor_height.is_none()
                }
                _ => {
                    self.output_index == 0
                        && !self.selector.include_change()
                        && self
                            .cut_height
                            .is_some_and(|f| f > 0 && f.checked_add(1) == self.anchor_height)
                }
            }
            && self.complete_opening_disclosed
            && self
                .disclosed_fields
                .iter()
                .map(String::as_str)
                .eq(DISCLOSED_FIELDS)
    }
    pub fn matches_selector(&self, selector: &DisclosureSelector) -> bool {
        self.selector == *selector
            && selector.valid()
            && self.output_index == selector.output_index()
            && match selector {
                DisclosureSelector::Outgoing { include_change, .. } => {
                    self.role
                        == if *include_change {
                            DisclosureRole::Change
                        } else {
                            DisclosureRole::OutgoingRecipient
                        }
                }
                DisclosureSelector::Incoming {
                    transaction_id,
                    include_change,
                    ..
                } => {
                    self.transaction_id == *transaction_id
                        && self.role
                            == if *include_change {
                                DisclosureRole::Change
                            } else {
                                DisclosureRole::IncomingOutput
                            }
                }
            }
    }
}

// No Debug: transient IPC necessarily contains the explicitly selected opening.
#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisclosureExport {
    pub selector: DisclosureSelector,
    pub preview_digest: [u8; 32],
    pub record: Vec<u8>,
}
impl<'de> Deserialize<'de> for DisclosureExport {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // Guard partial records too: derived Vec deserialization alone would
        // discard a decoded opening uncleared if a later field is malformed.
        struct PrivateRecord(zeroize::Zeroizing<Vec<u8>>);
        impl<'de> Deserialize<'de> for PrivateRecord {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                struct RecordVisitor;
                impl<'de> serde::de::Visitor<'de> for RecordVisitor {
                    type Value = PrivateRecord;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("one canonical selected disclosure")
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let mut record = zeroize::Zeroizing::new(Vec::with_capacity(
                            cec_disclosure::SELECTED_OUTPUT_DISCLOSURE_V1_LEN,
                        ));
                        while let Some(byte) = seq.next_element::<u8>()? {
                            if record.len() == cec_disclosure::SELECTED_OUTPUT_DISCLOSURE_V1_LEN {
                                return Err(serde::de::Error::custom("disclosure length"));
                            }
                            record.push(byte);
                        }
                        if record.len() != cec_disclosure::SELECTED_OUTPUT_DISCLOSURE_V1_LEN {
                            return Err(serde::de::Error::custom("disclosure length"));
                        }
                        Ok(PrivateRecord(record))
                    }
                }
                deserializer.deserialize_seq(RecordVisitor)
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            selector: DisclosureSelector,
            preview_digest: [u8; 32],
            record: PrivateRecord,
        }
        let mut wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            selector: wire.selector,
            preview_digest: wire.preview_digest,
            record: std::mem::take(&mut *wire.record.0),
        })
    }
}
impl Drop for DisclosureExport {
    fn drop(&mut self) {
        self.record.zeroize();
    }
}
impl DisclosureExport {
    pub fn valid_for(&self, selector: &DisclosureSelector, digest: &[u8; 32]) -> bool {
        self.selector == *selector
            && selector.valid()
            && self.preview_digest == *digest
            && SelectedOutputDisclosureV1::decode(&self.record).is_ok_and(|record| {
                record.output_index == selector.output_index()
                    && match selector {
                        DisclosureSelector::Incoming { transaction_id, .. } => {
                            record.transaction == *transaction_id
                        }
                        _ => true,
                    }
            })
    }
}

pub(crate) fn selection_digest(
    selector: &DisclosureSelector,
    role: DisclosureRole,
    record: &[u8],
    context: cec_core::wire::Context,
    genesis: [u8; 32],
    owner: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-OWNER-SELECTED-DISCLOSURE-v1\0");
    selector.hash_into(&mut hash);
    hash.update([match role {
        DisclosureRole::OutgoingRecipient => 1,
        DisclosureRole::IncomingOutput => 2,
        DisclosureRole::Change => 3,
    }]);
    hash.update((record.len() as u64).to_le_bytes());
    hash.update(record);
    hash.update(context.network);
    hash.update(context.config);
    hash.update(context.profile);
    hash.update(genesis);
    hash.update(owner);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record() -> SelectedOutputDisclosureV1 {
        SelectedOutputDisclosureV1 {
            context: cec_nam::operation::Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            transaction: [5; 32],
            output_index: 0,
            opening: cec_nam::note::Opening {
                asset: cec_nam::note::NATIVE,
                amount: u64::MAX,
                owner: cec_nam::note::FieldBytes::new(
                    crate::nam_owner_from_seed(&[6; 32]).unwrap(),
                )
                .unwrap(),
                rho: cec_nam::note::FieldBytes::new([7; 32]).unwrap(),
            },
        }
    }
    #[test]
    fn disclosure_preview_digest_binds_full_record_selector_role_and_owner_context() {
        let mut record = record();
        let selector = DisclosureSelector::Outgoing {
            workflow_id: [8; 16],
            output_index: 0,
            include_change: false,
        };
        let context = cec_core::wire::Context {
            network: [9; 32],
            config: [10; 32],
            profile: [11; 32],
        };
        let bytes = record.encode().unwrap();
        let digest = selection_digest(
            &selector,
            DisclosureRole::OutgoingRecipient,
            &bytes,
            context,
            [12; 32],
            [13; 32],
        );
        let changed_selector = DisclosureSelector::Outgoing {
            workflow_id: [8; 16],
            output_index: 0,
            include_change: true,
        };
        let mut other = context;
        other.config[0] ^= 1;
        for changed in [
            selection_digest(
                &changed_selector,
                DisclosureRole::OutgoingRecipient,
                &bytes,
                context,
                [12; 32],
                [13; 32],
            ),
            selection_digest(
                &selector,
                DisclosureRole::Change,
                &bytes,
                context,
                [12; 32],
                [13; 32],
            ),
            selection_digest(
                &selector,
                DisclosureRole::OutgoingRecipient,
                &bytes,
                other,
                [12; 32],
                [13; 32],
            ),
            selection_digest(
                &selector,
                DisclosureRole::OutgoingRecipient,
                &bytes,
                context,
                [14; 32],
                [13; 32],
            ),
            selection_digest(
                &selector,
                DisclosureRole::OutgoingRecipient,
                &bytes,
                context,
                [12; 32],
                [14; 32],
            ),
        ] {
            assert_ne!(digest, changed);
        }
        // Same displayed amount/owner with a different retained rho must refuse.
        record.opening.rho = cec_nam::note::FieldBytes::new([8; 32]).unwrap();
        assert_ne!(
            digest,
            selection_digest(
                &selector,
                DisclosureRole::OutgoingRecipient,
                &record.encode().unwrap(),
                context,
                [12; 32],
                [13; 32]
            )
        );
        let preview = DisclosurePreview {
            selector: selector.clone(),
            transaction_id: record.transaction,
            output_index: 0,
            role: DisclosureRole::OutgoingRecipient,
            origin: cec_disclosure::ReceiptOrigin::Transfer,
            cut_height: None,
            anchor_height: None,
            asset_id: record.opening.asset,
            atomic_amount: u64::MAX.to_string(),
            commitment: record.opening.commitment().unwrap().bytes(),
            owner_field: record.opening.owner.bytes(),
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: [12; 32],
            disclosed_fields: DISCLOSED_FIELDS.iter().map(|s| (*s).to_owned()).collect(),
            complete_opening_disclosed: true,
            preview_digest: digest,
        };
        assert!(preview.valid());
        assert!(!preview.matches_selector(&changed_selector));
        let encoded = serde_json::to_value(&preview).unwrap();
        assert!(encoded.get("record").is_none());
        assert!(encoded.get("rho").is_none());
        assert!(
            encoded["disclosed_fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == "rho")
        );
        let mut bad = preview;
        bad.atomic_amount = format!("0{}", u64::MAX);
        assert!(!bad.valid());
    }
    #[test]
    fn disclosure_export_accepts_only_exact_canonical_selected_record() {
        let record = record();
        let selector = DisclosureSelector::Incoming {
            transaction_id: record.transaction,
            output_index: 0,
            include_change: false,
        };
        let mut export = DisclosureExport {
            selector: selector.clone(),
            preview_digest: [9; 32],
            record: record.encode().unwrap().to_vec(),
        };
        assert!(export.valid_for(&selector, &[9; 32]));
        let json = zeroize::Zeroizing::new(serde_json::to_vec(&export).unwrap());
        let decoded: DisclosureExport = serde_json::from_slice(&json).unwrap();
        assert!(decoded.valid_for(&selector, &[9; 32]));
        let mut value = serde_json::to_value(&export).unwrap();
        value["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<DisclosureExport>(value).is_err());
        assert!(!export.valid_for(&selector, &[10; 32]));
        export.record.push(0);
        assert!(!export.valid_for(&selector, &[9; 32]));
        assert!(
            serde_json::from_slice::<DisclosureExport>(&serde_json::to_vec(&export).unwrap())
                .is_err()
        );
        export.record.pop();
        export.record[136] ^= 1;
        assert!(!export.valid_for(&selector, &[9; 32]));
    }
}
