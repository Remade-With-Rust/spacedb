//! The page-me surface — alerts ranked by severity.
//!
//! Everything an operator should be interrupted for, derived from the same
//! observations, sorted worst-first.

use serde::{Deserialize, Serialize};

use crate::economics::percent_of;
use crate::observe::{AgentBudgetObs, HomeObs, LagObs, ShardObs, StrongObs};

/// Sort order is the variant order: `Critical` < `Warning` < `Info`, so sorting
/// ascending puts the worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertKind {
    ShardLost,
    QuorumLost,
    ShardAtRisk,
    ShardUnderReplicated,
    ShardOverReplicated,
    HomeOffline,
    ReplicaLagHigh,
    AgentBudgetExhausted,
    AgentBudgetLow,
}

impl Severity {
    /// The variant's name, exactly what the derived `Debug` writes.
    pub(crate) fn debug_name(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::Warning => "Warning",
            Severity::Info => "Info",
        }
    }
}

impl AlertKind {
    /// The variant's name, exactly what the derived `Debug` writes.
    pub(crate) fn debug_name(self) -> &'static str {
        match self {
            AlertKind::ShardLost => "ShardLost",
            AlertKind::QuorumLost => "QuorumLost",
            AlertKind::ShardAtRisk => "ShardAtRisk",
            AlertKind::ShardUnderReplicated => "ShardUnderReplicated",
            AlertKind::ShardOverReplicated => "ShardOverReplicated",
            AlertKind::HomeOffline => "HomeOffline",
            AlertKind::ReplicaLagHigh => "ReplicaLagHigh",
            AlertKind::AgentBudgetExhausted => "AgentBudgetExhausted",
            AlertKind::AgentBudgetLow => "AgentBudgetLow",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub severity: Severity,
    pub kind: AlertKind,
    pub subject: String,
    pub detail: String,
}

/// Thresholds for what counts as alert-worthy.
#[derive(Clone, Copy, Debug)]
pub struct AlertThresholds {
    /// Lag (ops) at or above which a replica is "behind".
    pub lag_ops_warn: u64,
    /// Remaining-budget percentage at or below which an agent is "low".
    pub budget_low_pct: u8,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            lag_ops_warn: 100,
            budget_low_pct: 10,
        }
    }
}

/// Derive the full alert list, sorted worst-first.
pub fn derive_alerts(
    homes: &[HomeObs],
    shards: &[ShardObs],
    strong: &[StrongObs],
    lags: &[LagObs],
    budgets: &[AgentBudgetObs],
    thresholds: &AlertThresholds,
) -> Vec<Alert> {
    let mut alerts = Vec::new();

    for s in shards {
        if s.lost() {
            alerts.push(Alert {
                severity: Severity::Critical,
                kind: AlertKind::ShardLost,
                subject: s.id.clone(),
                detail: lost_detail(&s.collection, s.reachable_replicas, s.durable_floor),
            });
        } else if s.at_risk() {
            alerts.push(Alert {
                severity: Severity::Critical,
                kind: AlertKind::ShardAtRisk,
                subject: s.id.clone(),
                detail: at_risk_detail(&s.collection, s.reachable_replicas),
            });
        } else if s.under_replicated() {
            alerts.push(Alert {
                severity: Severity::Warning,
                kind: AlertKind::ShardUnderReplicated,
                subject: s.id.clone(),
                detail: under_replicated_detail(
                    &s.collection,
                    s.reachable_replicas,
                    s.target_replicas,
                ),
            });
        }
        // Cost, not danger: surplus copies an operator can reclaim.
        if s.over_replicated() {
            alerts.push(Alert {
                severity: Severity::Warning,
                kind: AlertKind::ShardOverReplicated,
                subject: s.id.clone(),
                detail: over_replicated_detail(
                    &s.collection,
                    s.excess(),
                    s.reachable_replicas,
                    s.target_replicas,
                ),
            });
        }
    }

    for s in strong {
        if !s.has_quorum() {
            alerts.push(Alert {
                severity: Severity::Critical,
                kind: AlertKind::QuorumLost,
                subject: s.collection.clone(),
                detail: format!(
                    "{}/{} quorum members online — strong writes are Unavailable",
                    s.members_online, s.members_total
                ),
            });
        }
    }

    for h in homes.iter().filter(|h| !h.online) {
        alerts.push(Alert {
            severity: Severity::Warning,
            kind: AlertKind::HomeOffline,
            subject: h.id.clone(),
            detail: format!("home in {} is offline", h.region),
        });
    }

    for l in lags.iter().filter(|l| l.lag_ops >= thresholds.lag_ops_warn) {
        alerts.push(Alert {
            severity: Severity::Warning,
            kind: AlertKind::ReplicaLagHigh,
            subject: l.collection.clone(),
            detail: format!("{} ops behind", l.lag_ops),
        });
    }

    for b in budgets {
        if b.remaining == 0 {
            alerts.push(Alert {
                severity: Severity::Warning,
                kind: AlertKind::AgentBudgetExhausted,
                subject: b.agent.clone(),
                detail: "budget exhausted — further priced ops will be refused".into(),
            });
        } else if b.limit > 0
            && percent_of(b.remaining, b.limit) <= thresholds.budget_low_pct as u128
        {
            alerts.push(Alert {
                severity: Severity::Info,
                kind: AlertKind::AgentBudgetLow,
                subject: b.agent.clone(),
                detail: format!("{}% of budget remaining", percent_of(b.remaining, b.limit)),
            });
        }
    }

    // The subject is compared only when the severities tie: `then` took an
    // Ordering already computed, a string compare on every sort step.
    alerts.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    alerts
}

// The shard alert details, built by hand: these run once per shard alert,
// hundreds per board, and `format!` paid the formatting machinery (dispatch,
// padding checks, `pad_integral`) to join a name and two or three integers.
// The bytes are exactly the `format!` forms quoted on each (pinned by test).

/// The decimal digits of `n`, as `Display` writes an unsigned integer with no
/// width or fill.
fn push_decimal(out: &mut String, mut n: u32) {
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for &d in &digits[at..] {
        out.push(d as char);
    }
}

/// A detail starting `"{collection}: "`, with room for `rest` more bytes.
fn detail_for(collection: &str, rest: usize) -> String {
    let mut d = String::with_capacity(collection.len() + 2 + rest);
    d.push_str(collection);
    d.push_str(": ");
    d
}

/// `"{collection}: {reachable} reachable < {floor} required to reconstruct"`.
fn lost_detail(collection: &str, reachable: u32, floor: u32) -> String {
    let mut d = detail_for(collection, 52);
    push_decimal(&mut d, reachable);
    d.push_str(" reachable < ");
    push_decimal(&mut d, floor);
    d.push_str(" required to reconstruct");
    d
}

/// `"{collection}: {reachable} reachable, at the durability floor — one more
/// loss is data loss"`.
fn at_risk_detail(collection: &str, reachable: u32) -> String {
    let mut d = detail_for(collection, 80);
    push_decimal(&mut d, reachable);
    d.push_str(" reachable, at the durability floor — one more loss is data loss");
    d
}

/// `"{collection}: {reachable}/{target} replicas"`.
fn under_replicated_detail(collection: &str, reachable: u32, target: u32) -> String {
    let mut d = detail_for(collection, 30);
    push_decimal(&mut d, reachable);
    d.push('/');
    push_decimal(&mut d, target);
    d.push_str(" replicas");
    d
}

/// `"{collection}: {excess} surplus replicas ({reachable}/{target}) — reclaimable"`.
fn over_replicated_detail(collection: &str, excess: u32, reachable: u32, target: u32) -> String {
    let mut d = detail_for(collection, 64);
    push_decimal(&mut d, excess);
    d.push_str(" surplus replicas (");
    push_decimal(&mut d, reachable);
    d.push('/');
    push_decimal(&mut d, target);
    d.push_str(") — reclaimable");
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lazy tie-break orders alerts exactly as the eager one did: the same
    /// comparator result for every pair, so the same stable permutation.
    #[test]
    fn lazy_tie_break_sorts_the_same() {
        let severities = [Severity::Critical, Severity::Warning, Severity::Info];
        let mut x: u32 = 12345;
        let alerts: Vec<Alert> = (0..500)
            .map(|i| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                Alert {
                    severity: severities[(x >> 16) as usize % 3],
                    kind: AlertKind::ShardLost,
                    subject: format!("shard-{}", (x >> 8) % 40),
                    detail: format!("{i}"),
                }
            })
            .collect();
        let mut eager = alerts.clone();
        eager.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.subject.cmp(&b.subject)));
        let mut lazy = alerts;
        lazy.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.subject.cmp(&b.subject))
        });
        assert_eq!(lazy, eager);
    }

    /// Every hand-built shard detail is byte for byte its old `format!` form,
    /// over edge integers and names (empty, plain, non-ASCII).
    #[test]
    fn shard_details_match_the_formatted_form() {
        let nums = [
            0u32,
            1,
            9,
            10,
            99,
            100,
            1_000,
            65_535,
            1_000_000_000,
            u32::MAX - 1,
            u32::MAX,
        ];
        for c in ["", "notes", "é—x/ü", "a long collection name with spaces"] {
            for &a in &nums {
                assert_eq!(
                    at_risk_detail(c, a),
                    format!(
                        "{}: {} reachable, at the durability floor — one more loss is data loss",
                        c, a
                    )
                );
                for &b in &nums {
                    assert_eq!(
                        lost_detail(c, a, b),
                        format!("{}: {} reachable < {} required to reconstruct", c, a, b)
                    );
                    assert_eq!(
                        under_replicated_detail(c, a, b),
                        format!("{}: {}/{} replicas", c, a, b)
                    );
                    for &e in &nums[..4] {
                        assert_eq!(
                            over_replicated_detail(c, e, a, b),
                            format!("{}: {} surplus replicas ({}/{}) — reclaimable", c, e, a, b)
                        );
                    }
                }
            }
        }
    }
}
