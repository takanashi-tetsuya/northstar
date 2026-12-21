//! Process-wide counters of the cluster reliability repairs
//! (`ARCH-CLU-VOLATILE`, design `cluster-reliability.zh-TW.md`). The workers
//! and delivery gates increment them; the metrics registry renders them.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReliabilityCounter {
    /// A groupchat sequence refilled from the MUC archive to a route.
    GroupchatRepaired,
    /// A missing groupchat sequence with no archive row to refill.
    GroupchatUnrecoverable,
    /// A live or repaired groupchat a route already had.
    GroupchatDuplicatesDropped,
    /// A gap given up because a route kept too many sequences above it.
    GroupchatGapsSkipped,
    /// A roster cursor repaired from the journal after it stayed behind.
    RosterRepairs,
    /// A resource whose aged pending subscription requests were replayed.
    SubscriptionReplays,
    /// A MUC private outbox row published again to its target node.
    PrivateResent,
    /// A MUC private outbox row that expired unacknowledged.
    PrivateExpired,
    /// A repeated MUC private outbox delivery a connection already had.
    PrivateDuplicatesDropped,
    /// An unavailable presence sent for a contact whose session is gone.
    GhostPresenceCleared,
}

const COUNTERS: [(ReliabilityCounter, &str); 10] = [
    (
        ReliabilityCounter::GroupchatRepaired,
        "xmpp_cluster_muc_groupchat_repaired_total",
    ),
    (
        ReliabilityCounter::GroupchatUnrecoverable,
        "xmpp_cluster_muc_groupchat_unrecoverable_total",
    ),
    (
        ReliabilityCounter::GroupchatDuplicatesDropped,
        "xmpp_cluster_muc_groupchat_duplicates_dropped_total",
    ),
    (
        ReliabilityCounter::GroupchatGapsSkipped,
        "xmpp_cluster_muc_groupchat_gaps_skipped_total",
    ),
    (
        ReliabilityCounter::RosterRepairs,
        "xmpp_cluster_roster_reconcile_repairs_total",
    ),
    (
        ReliabilityCounter::SubscriptionReplays,
        "xmpp_cluster_subscription_reconcile_replays_total",
    ),
    (
        ReliabilityCounter::PrivateResent,
        "xmpp_cluster_muc_private_resent_total",
    ),
    (
        ReliabilityCounter::PrivateExpired,
        "xmpp_cluster_muc_private_expired_total",
    ),
    (
        ReliabilityCounter::PrivateDuplicatesDropped,
        "xmpp_cluster_muc_private_duplicates_dropped_total",
    ),
    (
        ReliabilityCounter::GhostPresenceCleared,
        "xmpp_cluster_presence_ghosts_cleared_total",
    ),
];

static VALUES: [AtomicU64; COUNTERS.len()] = [const { AtomicU64::new(0) }; COUNTERS.len()];

fn index(counter: ReliabilityCounter) -> usize {
    COUNTERS
        .iter()
        .position(|(candidate, _)| *candidate == counter)
        .expect("every reliability counter is listed")
}

pub fn record(counter: ReliabilityCounter, amount: u64) {
    VALUES[index(counter)].fetch_add(amount, Ordering::Relaxed);
}

pub fn value(counter: ReliabilityCounter) -> u64 {
    VALUES[index(counter)].load(Ordering::Relaxed)
}

/// Append the Prometheus text lines of every counter.
pub fn render(rendered: &mut String) {
    for (counter, name) in COUNTERS {
        let _ = write!(
            rendered,
            "# TYPE {name} counter\n{name} {}\n",
            value(counter)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_counter_renders_once() {
        record(ReliabilityCounter::GroupchatRepaired, 2);
        let mut rendered = String::new();
        render(&mut rendered);
        for (_, name) in COUNTERS {
            assert_eq!(
                rendered
                    .lines()
                    .filter(|line| line.starts_with(&format!("{name} ")))
                    .count(),
                1,
                "{name}"
            );
        }
        assert!(value(ReliabilityCounter::GroupchatRepaired) >= 2);
    }
}
