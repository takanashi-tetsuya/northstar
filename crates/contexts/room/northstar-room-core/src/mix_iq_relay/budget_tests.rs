use super::{
    MixIqRelayIndex, MixIqRelayStage, MIX_IQ_RELAY_PER_REMOTE_DOMAIN_LIMIT,
    MIX_IQ_RELAY_PER_REQUESTER_LIMIT,
};
use std::time::{Duration, Instant};

fn participant(requester: &str, channel: &str, seed: usize) -> MixIqRelayStage {
    MixIqRelayStage::Participant {
        requester_full_jid: format!("{requester}/res-{seed}"),
        original_id: format!("original-{seed}"),
        expected_from: channel.to_owned(),
        channel_jid: channel.to_owned(),
    }
}

fn channel_stage(requester: &str, target: &str, seed: usize) -> MixIqRelayStage {
    MixIqRelayStage::Channel {
        requester_full_jid: format!("{requester}/res-{seed}"),
        requester_encoded_jid: format!("{seed}#room@mix.local.test/res"),
        original_id: format!("original-{seed}"),
        target_real_jid: target.to_owned(),
        target_encoded_jid: format!("{seed}#room@mix.local.test"),
        channel_jid: "room@mix.local.test".to_owned(),
    }
}

#[test]
fn default_sub_budgets_use_named_constants() {
    let index = MixIqRelayIndex::new();
    let now = Instant::now();
    for seed in 0..MIX_IQ_RELAY_PER_REQUESTER_LIMIT {
        let channel = format!("c{seed}@mix.remote-{seed}.test");
        assert!(index.admit(
            format!("relay-{seed}"),
            participant("mallory@local.test", &channel, seed),
            now
        ));
    }
    assert!(!index.admit(
        "relay-over".to_owned(),
        participant("mallory@local.test", "c@mix.other.test", 999),
        now
    ));
    const { assert!(MIX_IQ_RELAY_PER_REQUESTER_LIMIT < MIX_IQ_RELAY_PER_REMOTE_DOMAIN_LIMIT) };
}

#[test]
fn one_requester_cannot_exhaust_the_shared_pool() {
    let index = MixIqRelayIndex::with_limits(16, Duration::from_secs(30)).with_sub_budgets(4, 16);
    let now = Instant::now();
    for seed in 0..4 {
        assert!(index.admit(
            format!("mallory-{seed}"),
            participant("mallory@local.test", "silent@mix.evil.test", seed),
            now
        ));
    }
    // A fifth relay from the same account, even from another resource or
    // towards another domain, is over the requester's sub-budget.
    assert!(!index.admit(
        "mallory-4".to_owned(),
        participant("Mallory@local.test", "c@mix.other.test", 4),
        now
    ));
    // Other users still get relays.
    assert!(index.admit(
        "alice-0".to_owned(),
        participant("alice@local.test", "silent@mix.evil.test", 0),
        now
    ));
    assert_eq!(index.len(), 5);
}

#[test]
fn one_remote_domain_cannot_exhaust_the_shared_pool() {
    let index = MixIqRelayIndex::with_limits(16, Duration::from_secs(30)).with_sub_budgets(4, 6);
    let now = Instant::now();
    let mut admitted = 0;
    for user in 0..4 {
        for seed in 0..4 {
            let stage = if seed % 2 == 0 {
                participant(&format!("u{user}@local.test"), "c@mix.evil.test", seed)
            } else {
                channel_stage(&format!("u{user}@local.test"), "x@MIX.EVIL.TEST/r", seed)
            };
            if index.admit(format!("relay-{user}-{seed}"), stage, now) {
                admitted += 1;
            }
        }
    }
    assert_eq!(admitted, 6);
    // A fresh user is refused towards the saturated domain...
    assert!(!index.admit(
        "fresh-evil".to_owned(),
        participant("fresh@local.test", "c@mix.evil.test", 9),
        now
    ));
    // ...but still reaches every other domain.
    assert!(index.admit(
        "fresh-good".to_owned(),
        participant("fresh@local.test", "c@mix.good.test", 9),
        now
    ));
}

#[test]
fn sub_budgets_are_released_by_every_removal_path() {
    let index = MixIqRelayIndex::with_limits(16, Duration::from_secs(30)).with_sub_budgets(1, 1);
    let now = Instant::now();
    let stage = || participant("mallory@local.test", "c@mix.evil.test", 0);

    assert!(index.admit("a".to_owned(), stage(), now));
    assert!(!index.admit("b".to_owned(), stage(), now));
    assert!(index.remove("a").is_some());

    assert!(index.admit("b".to_owned(), stage(), now));
    let pending = index.get("b").expect("pending relay");
    assert!(matches!(
        index.take_response("b", &pending, now),
        super::ResponseTake::Response(_)
    ));

    assert!(index.admit("c".to_owned(), stage(), now));
    assert_eq!(index.take_expired(now + Duration::from_secs(31)).len(), 1);

    assert!(index.admit("d".to_owned(), stage(), now));
    assert_eq!(index.len(), 1);
}
