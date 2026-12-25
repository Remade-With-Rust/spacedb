//! Board 3 — Economics. "Are we making money, and is a customer about to overspend?"

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spacedb_meter::Resource;

use crate::intern::Interner;
use crate::observe::{AgentBudgetObs, SettledObs};

/// Revenue split across the three rails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RailBreakdown {
    pub storage: u64,
    pub compute: u64,
    pub transit: u64,
}

/// One agent's budget burn-down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetStatus {
    pub agent: String,
    pub remaining: u64,
    pub limit: u64,
    pub used_pct: u8,
    pub exhausted: bool,
    pub low: bool,
}

/// The business board.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Economics {
    /// Total micro-$MATA credited to hosting homes.
    pub revenue_micro_mata: u64,
    /// micro-$MATA billed per customer mID.
    pub spend_by_customer: BTreeMap<String, u64>,
    pub per_rail: RailBreakdown,
    pub budgets: Vec<BudgetStatus>,
    pub unsettled_claims: usize,
}

/// `part` as a whole percentage of `whole` (rounded down), `whole > 0`. In
/// `u128`: budgets saturate at `u64::MAX` (`Budget::credit`), and `part * 100`
/// in `u64` overflowed past `u64::MAX / 100` (a panic in debug builds, a
/// wrapped, wrong percentage in release). Below that it is the same number.
pub(crate) fn percent_of(part: u64, whole: u64) -> u128 {
    part as u128 * 100 / whole as u128
}

/// Roll up settled receipts and agent budgets. `budget_low_pct` is the
/// remaining-percentage threshold below which an agent is flagged low.
pub fn rollup_economics(
    settled: &[SettledObs],
    budgets: &[AgentBudgetObs],
    unsettled_claims: usize,
    budget_low_pct: u8,
) -> Economics {
    let mut revenue = 0u64;
    let mut per_rail = RailBreakdown::default();
    // Customers repeat across thousands of receipts: tally per interned name,
    // build the ordered map once at the end (see `intern`).
    let mut customers: Interner<u64> = Interner::new();

    for r in settled {
        revenue += r.micro_mata;
        *customers.slot(&r.settles_to_did) += r.micro_mata;
        match r.resource {
            Resource::Storage => per_rail.storage += r.micro_mata,
            Resource::Compute => per_rail.compute += r.micro_mata,
            Resource::Transit => per_rail.transit += r.micro_mata,
        }
    }

    let budgets = budgets
        .iter()
        .map(|b| {
            let used = b.limit.saturating_sub(b.remaining);
            let used_pct = if b.limit > 0 {
                // `used <= limit`, so at most 100.
                percent_of(used, b.limit) as u8
            } else {
                100
            };
            let low = b.limit > 0 && percent_of(b.remaining, b.limit) <= budget_low_pct as u128;
            BudgetStatus {
                agent: b.agent.clone(),
                remaining: b.remaining,
                limit: b.limit,
                used_pct,
                exhausted: b.remaining == 0,
                low,
            }
        })
        .collect();

    Economics {
        revenue_micro_mata: revenue,
        spend_by_customer: customers.into_map(),
        per_rail,
        budgets,
        unsettled_claims,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{derive_alerts, AlertKind, AlertThresholds};

    fn obs(remaining: u64, limit: u64) -> AgentBudgetObs {
        AgentBudgetObs {
            agent: "did:agent:x".into(),
            remaining,
            limit,
        }
    }

    /// Budgets near `u64::MAX` (a saturated credit) roll up and alert with the
    /// true percentages; the multiply by 100 overflowed there (a panic in a
    /// debug build). Small budgets keep their old numbers.
    #[test]
    fn huge_budgets_do_not_overflow_the_percentages() {
        let big = u64::MAX / 100 + 1;
        let cases = [
            // (remaining, limit, used_pct, low, low-alert detail)
            (u64::MAX, 1_000_000, 0, false, None),
            (u64::MAX, u64::MAX, 0, false, None),
            (0, u64::MAX, 100, true, None),
            (1, u64::MAX, 99, true, Some("0% of budget remaining")),
            (big, u64::MAX, 98, true, Some("1% of budget remaining")),
            (5, 100, 95, true, Some("5% of budget remaining")),
            (50, 100, 50, false, None),
        ];
        for (remaining, limit, used_pct, low, detail) in cases {
            let econ = rollup_economics(&[], &[obs(remaining, limit)], 0, 10);
            let b = &econ.budgets[0];
            assert_eq!((b.used_pct, b.low), (used_pct, low), "{remaining}/{limit}");
            let alerts = derive_alerts(
                &[],
                &[],
                &[],
                &[],
                &[obs(remaining, limit)],
                &AlertThresholds::default(),
            );
            let got = alerts
                .iter()
                .find(|a| a.kind == AlertKind::AgentBudgetLow)
                .map(|a| a.detail.as_str());
            assert_eq!(got, detail, "{remaining}/{limit}");
        }
        assert_eq!(percent_of(u64::MAX, 1), u64::MAX as u128 * 100);
    }
}
