//! Nonfinancial H01 controls; the exact P11 request and permit select authority.
pub use crate::dpos_p7::Action;

#[cfg(test)]
mod tests {
    #[test]
    fn p11_control_cannot_author_financial_actions() {
        for action in [
            r#"{"kind":"vote","phase":"reserve"}"#,
            r#"{"kind":"learn_receipt","receipt_b64":"AA=="}"#,
            r#"{"kind":"recover"}"#,
            r#"{"kind":"status","ready":true}"#,
        ] {
            let raw = format!(r#"{{"operation":"dpos_p11_control","action":{action}}}"#);
            assert!(serde_json::from_str::<crate::Request>(&raw).is_err());
        }
        let request: crate::Request =
            serde_json::from_str(r#"{"operation":"dpos_p11_control","action":{"kind":"status"}}"#)
                .unwrap();
        assert_eq!(request.operation_name(), "dpos_p11_control");
    }
}
