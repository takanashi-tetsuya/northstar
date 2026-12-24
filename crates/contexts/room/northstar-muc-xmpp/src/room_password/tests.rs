use super::*;
use PasswordVerdict::{Accepted, Later, Wrong};

const ROOM: Uuid = Uuid::from_u128(1);
const OTHER_ROOM: Uuid = Uuid::from_u128(2);

fn local(bare_jid: &str) -> Joiner<'_> {
    Joiner {
        bare_jid,
        remote_domain: None,
    }
}

fn remote<'a>(bare_jid: &'a str, domain: &'a str) -> Joiner<'a> {
    Joiner {
        bare_jid,
        remote_domain: Some(domain),
    }
}

async fn attempt(
    passwords: &WrongPasswords,
    room: Uuid,
    joiner: Joiner<'_>,
    valid: bool,
) -> PasswordVerdict {
    tokio::time::timeout(
        Duration::from_secs(10),
        passwords.check(room, joiner, move || valid),
    )
    .await
    .expect("the check ends")
    .unwrap()
}

#[tokio::test]
async fn the_right_password_works_after_a_few_mistakes_but_not_after_many() {
    let passwords = WrongPasswords::new(16);
    let alice = local("alice@example.test");
    for _ in 1..FAILURES_PER_JID {
        assert_eq!(attempt(&passwords, ROOM, alice, false).await, Wrong);
    }
    assert_eq!(attempt(&passwords, ROOM, alice, true).await, Accepted);
    assert_eq!(attempt(&passwords, ROOM, alice, false).await, Wrong);
    assert_eq!(attempt(&passwords, ROOM, alice, true).await, Later);
    // Neither another member nor another room is affected.
    let bob = local("bob@example.test");
    assert_eq!(attempt(&passwords, ROOM, bob, true).await, Accepted);
    assert_eq!(attempt(&passwords, OTHER_ROOM, alice, true).await, Accepted);
}

#[tokio::test]
async fn a_remote_domain_cannot_go_on_with_new_names() {
    let passwords = WrongPasswords::new(64);
    for number in 0..FAILURES_PER_DOMAIN {
        let name = format!("user{number}@remote.test");
        let verdict = attempt(&passwords, ROOM, remote(&name, "remote.test"), false).await;
        assert_eq!(verdict, Wrong);
    }
    let fresh = remote("fresh@remote.test", "remote.test");
    assert_eq!(attempt(&passwords, ROOM, fresh, true).await, Later);
    assert_eq!(attempt(&passwords, OTHER_ROOM, fresh, true).await, Accepted);
    let neighbour = remote("fresh@other.test", "other.test");
    assert_eq!(attempt(&passwords, ROOM, neighbour, true).await, Accepted);
}

#[test]
fn attempts_judged_together_share_one_budget_and_it_comes_back() {
    let passwords = WrongPasswords::new(16);
    let limits = passwords.limits(ROOM, local("alice@example.test"));
    let start = Instant::now();
    for _ in 0..FAILURES_PER_JID {
        assert_eq!(passwords.settle(&limits, false, start), Wrong);
    }
    // These were let in before the budget was spent.
    assert_eq!(passwords.settle(&limits, false, start), Later);
    assert_eq!(passwords.settle(&limits, true, start), Later);
    let last = start + WINDOW - Duration::from_millis(1);
    assert!(passwords.spent(&limits, last));
    let end = start + WINDOW;
    assert!(!passwords.spent(&limits, end));
    assert_eq!(passwords.settle(&limits, false, end), Wrong);
    assert_eq!(passwords.settle(&limits, true, end), Accepted);
}

#[test]
fn the_number_of_counters_is_bounded() {
    let passwords = WrongPasswords::new(4);
    let start = Instant::now();
    let limits = |name: &str| passwords.limits(ROOM, local(name));
    for number in 0..10_u64 {
        let now = start + Duration::from_millis(number);
        let verdict = passwords.settle(&limits(&number.to_string()), false, now);
        assert_eq!(verdict, Wrong);
        assert!(passwords.lock().len() <= 4);
    }
    // The newest counters are kept.
    for number in 6..10_u64 {
        let key = limits(&number.to_string())[0].0;
        assert!(passwords.lock().contains_key(&key), "{number}");
    }
}
