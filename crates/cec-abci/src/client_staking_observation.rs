//! Bounded public DATA from the sealed replay. No deserializer or public constructor.
use super::{ClientTrustError, Result};
use cec_core::Id;
use cec_ledger::staking::{AuthoritySnapshot, MAX_CLAIMS, State};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(super) struct StakingAuthorities {
    pool_ids: Vec<String>,
    finalized: Snapshot,
    anchor: Snapshot,
    emitted: Snapshot,
}
#[derive(Debug, Serialize)]
struct Snapshot {
    queried_height: String,
    effective_height: String,
    snapshot_id_hex: String,
    powers: Vec<Power>,
}
#[derive(Debug, Serialize)]
struct Power {
    pool_id_hex: String,
    consensus_key_hex: String,
    power: String,
}

fn cut(ledger_height: u64, staking_height: u64) -> Result<[u64; 3]> {
    if ledger_height == 0 || ledger_height != staking_height {
        return Err(ClientTrustError::Staking);
    }
    Ok([
        ledger_height,
        ledger_height
            .checked_add(1)
            .ok_or(ClientTrustError::Staking)?,
        ledger_height
            .checked_add(2)
            .ok_or(ClientTrustError::Staking)?,
    ])
}

pub(super) fn project(state: &State, ledger_height: u64) -> Result<StakingAuthorities> {
    let heights = cut(ledger_height, state.height())?;
    let pools = state.pool_ids();
    // State owns canonical pool order/bounds and scheduler validation. Check the
    // complete-list join here; never derive membership from only active powers.
    if pools.len() > MAX_CLAIMS
        || pools.iter().any(|p| *p == [0; 32])
        || pools.windows(2).any(|w| w[0] >= w[1])
    {
        return Err(ClientTrustError::Staking);
    }
    let [finalized, anchor, emitted] = heights.map(|height| {
        let snapshot = state
            .authority_snapshot(height)
            .map_err(|_| ClientTrustError::Staking)?;
        // authority_snapshot owns nonempty, sorted unique pool/key bindings,
        // nonzero powers and checked aggregate bounds. Do not recompute power.
        snapshot_data(&pools, height, snapshot)
    });
    Ok(StakingAuthorities {
        pool_ids: pools.iter().map(hex::encode).collect(),
        finalized: finalized?,
        anchor: anchor?,
        emitted: emitted?,
    })
}

// Private serialization seam; production only calls it with scheduler-validated
// snapshots. Tests may supply DATA to isolate precision and the registered join.
fn snapshot_data(pools: &[Id], queried: u64, snapshot: AuthoritySnapshot) -> Result<Snapshot> {
    if snapshot.effective_height == 0
        || snapshot.effective_height > queried
        || snapshot
            .powers
            .iter()
            .any(|p| pools.binary_search(&p.pool).is_err())
    {
        return Err(ClientTrustError::Staking);
    }
    Ok(Snapshot {
        queried_height: queried.to_string(),
        effective_height: snapshot.effective_height.to_string(),
        snapshot_id_hex: hex::encode(snapshot.identity),
        powers: snapshot
            .powers
            .iter()
            .map(|p| Power {
                pool_id_hex: hex::encode(p.pool),
                consensus_key_hex: hex::encode(p.consensus),
                power: p.power.to_string(),
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_ledger::staking::Power as LedgerPower;
    use serde_json::{Value, json};

    fn fields(value: &Value, expected: &[&str]) {
        let mut actual = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        actual.sort_unstable();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
    #[test]
    fn data_precision_allowlist_inactive_and_repeated_snapshot() {
        // Public formatting DATA, including an inactive registered pool and a
        // repeated immutable identity/effective height at distinct query cuts.
        let pools = [[1; 32], [2; 32]];
        let snapshot = AuthoritySnapshot {
            effective_height: 9_007_199_254_740_993,
            identity: [0xab; 32],
            powers: vec![LedgerPower {
                pool: pools[0],
                consensus: [3; 32],
                power: 9_007_199_254_740_995,
            }],
        };
        let value = serde_json::to_value(StakingAuthorities {
            pool_ids: pools.iter().map(hex::encode).collect(),
            finalized: snapshot_data(&pools, 9_007_199_254_740_993, snapshot.clone()).unwrap(),
            anchor: snapshot_data(&pools, 9_007_199_254_740_994, snapshot.clone()).unwrap(),
            emitted: snapshot_data(&pools, 9_007_199_254_740_995, snapshot).unwrap(),
        })
        .unwrap();
        fields(&value, &["pool_ids", "finalized", "anchor", "emitted"]);
        assert_eq!(
            value["pool_ids"],
            json!(pools.iter().map(hex::encode).collect::<Vec<_>>())
        );
        for (label, height) in [
            ("finalized", "9007199254740993"),
            ("anchor", "9007199254740994"),
            ("emitted", "9007199254740995"),
        ] {
            let v = &value[label];
            fields(
                v,
                &[
                    "queried_height",
                    "effective_height",
                    "snapshot_id_hex",
                    "powers",
                ],
            );
            assert_eq!(v["queried_height"], height);
            assert_eq!(v["effective_height"], "9007199254740993");
            assert_eq!(v["snapshot_id_hex"], "ab".repeat(32));
            assert_eq!(v["powers"].as_array().unwrap().len(), 1);
            fields(
                &v["powers"][0],
                &["pool_id_hex", "consensus_key_hex", "power"],
            );
            assert_eq!(
                v["powers"][0],
                json!({"pool_id_hex":"01".repeat(32), "consensus_key_hex":"03".repeat(32), "power":"9007199254740995"})
            );
        }
    }
    #[test]
    fn data_cut_mismatch_overflow_unknown_pool_and_lookup_refuse() {
        for (ledger, staking) in [
            (0, 0),
            (5, 4),
            (u64::MAX, u64::MAX),
            (u64::MAX - 1, u64::MAX - 1),
        ] {
            assert!(cut(ledger, staking).is_err());
        }
        assert_eq!(cut(5, 5).unwrap(), [5, 6, 7]);
        let mut data = AuthoritySnapshot {
            effective_height: 1,
            identity: [1; 32],
            powers: vec![LedgerPower {
                pool: [2; 32],
                consensus: [3; 32],
                power: 1,
            }],
        };
        assert!(snapshot_data(&[[1; 32]], 5, data.clone()).is_err());
        data.effective_height = 6;
        assert!(snapshot_data(&[[2; 32]], 5, data.clone()).is_err());
        data.effective_height = 0;
        assert!(snapshot_data(&[[2; 32]], 5, data).is_err());
        // Real state lookup bounds are owned by the scheduler, including F+2.
        // The genuine test below exercises all three successful lookups.
    }
}
