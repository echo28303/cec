//! Private operator agreement approval. No implicit non-default amount approval.
use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FinancialTerms {
    cec_gross: u64,
    cec_min_receive: u64,
    cec_native_fee: u64,
    external_gross: String,
    external_min_receive: String,
    external_funding_max: String,
    external_claim_max: String,
    external_refund_max: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_withdrawal_max: Option<String>,
}
fn decimal(text: &str) -> Result<u128> {
    check(
        !text.is_empty()
            && text.len() <= 39
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0')),
        "SWAP_LAB_CANONICAL_AMOUNT",
    )?;
    Ok(text.parse()?)
}
impl FinancialTerms {
    pub(super) fn from_agreement(a: &Agreement) -> Self {
        Self {
            cec_gross: a.cec_gross,
            cec_min_receive: a.cec_min_receive,
            cec_native_fee: a.fees.cec_native_fee,
            external_gross: a.external_gross.to_string(),
            external_min_receive: a.external_min_receive.to_string(),
            external_funding_max: a.fees.external_funding_max.to_string(),
            external_claim_max: a.fees.external_claim_max.to_string(),
            external_refund_max: a.fees.external_refund_max.to_string(),
            external_withdrawal_max: (a.schema == 2)
                .then(|| a.fees.external_withdrawal_max.to_string()),
        }
    }
    pub(super) fn apply(&self, a: &mut Agreement, native_fee: u64) -> Result<()> {
        check(self.cec_native_fee == native_fee, "SWAP_LAB_NATIVE_FEE")?;
        a.cec_gross = self.cec_gross;
        a.cec_min_receive = self.cec_min_receive;
        a.fees.cec_native_fee = self.cec_native_fee;
        a.external_gross = decimal(&self.external_gross)?;
        a.external_min_receive = decimal(&self.external_min_receive)?;
        a.fees.external_funding_max = decimal(&self.external_funding_max)?;
        a.fees.external_claim_max = decimal(&self.external_claim_max)?;
        a.fees.external_refund_max = decimal(&self.external_refund_max)?;
        a.fees.external_withdrawal_max = self
            .external_withdrawal_max
            .as_deref()
            .map(decimal)
            .transpose()?
            .unwrap_or(0);
        a.validate()?;
        Ok(())
    }
    fn fixture(pair: &str) -> Result<Self> {
        check(matches!(pair, "btc" | "base" | "eth"), "SWAP_LAB_PAIR")?;
        let btc = pair == "btc";
        let gross = if pair == "eth" {
            "1000000000000000000"
        } else {
            "1000000"
        };
        let cap = if btc { "1000" } else { "5000000000000000" };
        Ok(Self {
            cec_gross: 100,
            cec_min_receive: 99,
            cec_native_fee: 1,
            external_gross: gross.into(),
            external_min_receive: if btc { "999000" } else { gross }.into(),
            external_funding_max: cap.into(),
            external_claim_max: cap.into(),
            external_refund_max: cap.into(),
            external_withdrawal_max: (pair == "eth").then(|| cap.into()),
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    expected_agreement_hex: String,
    expected_financial_terms: FinancialTerms,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedRequest {
    invitation: PathBuf,
    approval: PathBuf,
}
pub(super) fn load(path: &Path) -> Result<(Invitation, Option<Approval>)> {
    // Decode the typed invitation directly to preserve serde's u128 handling;
    // an intermediate JSON Value or untagged buffer would narrow large integers.
    if let Ok(invitation) = read::<Invitation>(path) {
        return Ok((invitation, None));
    }
    let input: ApprovedRequest = read(path)?;
    Ok((read(&input.invitation)?, Some(read(&input.approval)?)))
}
pub(super) fn verify(a: &Agreement, pair: &str, approval: Option<&Approval>) -> Result<()> {
    a.validate()?;
    let actual = FinancialTerms::from_agreement(a);
    if let Some(approval) = approval {
        check(
            approval.expected_agreement_hex == hex::encode(a.digest()?)
                && approval.expected_financial_terms == actual,
            "SWAP_LAB_OPERATOR_APPROVAL_MISMATCH",
        )?;
    } else {
        check(
            actual == FinancialTerms::fixture(pair)?,
            "SWAP_LAB_EXPLICIT_AMOUNT_APPROVAL_REQUIRED",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_large_amounts_use_canonical_decimals() {
        assert_eq!(decimal(&u128::MAX.to_string()).unwrap(), u128::MAX);
        for text in [
            "",
            "01",
            "+1",
            "1.0",
            "1e6",
            " 1",
            "-1",
            "340282366920938463463374607431768211456",
        ] {
            assert!(decimal(text).is_err());
        }
    }
    #[test]
    fn non_fixture_terms_need_exact_private_approval() {
        let mut a = super::super::tests::generated_quote(true).terms;
        verify(&a, "btc", None).unwrap();
        a.cec_gross = 80;
        a.cec_min_receive = 79;
        assert!(verify(&a, "btc", None).is_err());
        let approval = Approval {
            expected_agreement_hex: hex::encode(a.digest().unwrap()),
            expected_financial_terms: FinancialTerms::from_agreement(&a),
        };
        verify(&a, "btc", Some(&approval)).unwrap();
        a.external_gross += 1;
        assert!(verify(&a, "btc", Some(&approval)).is_err());
    }
    #[test]
    fn private_invitation_loading_preserves_u128_amounts() {
        let root = std::env::temp_dir().join(format!(
            "cec-swap-operator-{}-{}",
            std::process::id(),
            hex::encode(Secret::generate().unwrap().hashlock())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let mut terms = super::super::tests::generated_quote(false).terms;
        terms.external_gross = u128::MAX;
        terms.external_min_receive = u128::MAX;
        let quote = SignedAgreement::sign(
            terms,
            &SigningKey::from_bytes(&[1; 32]),
            &SigningKey::from_bytes(&[2; 32]),
        )
        .unwrap();
        let invitation = Invitation {
            quote,
            salt: Secret::from_bytes([8; 32]),
        };
        let path = root.join("invitation.json");
        write(&path, &invitation).unwrap();
        let (loaded, approval) = load(&path).unwrap();
        assert!(approval.is_none());
        assert_eq!(loaded.quote.terms.external_gross, u128::MAX);
        loaded.quote.verify().unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
