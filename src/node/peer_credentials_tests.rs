//! The table against an in-memory model of migration 0248's functions, with
//! injected release failures.

use super::*;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

#[derive(Default)]
struct Lease {
    digest: String,
    domains: BTreeSet<String>,
}

/// Models `northstar_peer_credential_issue`: under a live lease a re-issue
/// only replaces the digest and keeps every recorded domain.
#[derive(Default)]
struct ModelAuthority {
    leases: Mutex<HashMap<Uuid, Lease>>,
    failing_releases: Mutex<u32>,
    calls: Mutex<Vec<String>>,
}

impl ModelAuthority {
    fn domains(&self, connection_id: Uuid) -> BTreeSet<String> {
        self.leases
            .lock()
            .unwrap()
            .get(&connection_id)
            .map(|lease| lease.domains.clone())
            .unwrap_or_default()
    }

    fn digest(&self, connection_id: Uuid) -> Option<String> {
        self.leases
            .lock()
            .unwrap()
            .get(&connection_id)
            .map(|lease| lease.digest.clone())
    }

    fn fail_releases(&self, count: u32) {
        *self.failing_releases.lock().unwrap() = count;
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl PeerCredentialPort for ModelAuthority {
    fn issue(
        &self,
        connection_id: Uuid,
        _: PeerConnectionKind,
        _: &str,
        domain: &str,
        _: PeerDomainMethod,
        _: i32,
    ) -> impl Future<Output = anyhow::Result<Option<Zeroizing<String>>>> + Send {
        self.calls.lock().unwrap().push(format!("issue {domain}"));
        let credential = Uuid::new_v4().to_string();
        let mut leases = self.leases.lock().unwrap();
        let lease = leases.entry(connection_id).or_default();
        let issued = if lease.domains.is_empty() || lease.domains.contains(domain) {
            lease.domains.insert(domain.to_owned());
            lease.digest = credential.clone();
            Some(Zeroizing::new(credential))
        } else {
            None
        };
        std::future::ready(Ok(issued))
    }

    fn add_domain(
        &self,
        connection_id: Uuid,
        domain: &str,
        _: PeerDomainMethod,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send {
        self.calls.lock().unwrap().push(format!("add {domain}"));
        let added = self
            .leases
            .lock()
            .unwrap()
            .get_mut(&connection_id)
            .map(|lease| lease.domains.insert(domain.to_owned()))
            .is_some();
        std::future::ready(Ok(added))
    }

    fn renew(
        &self,
        _: &str,
        connections: &[Uuid],
        _: i32,
    ) -> impl Future<Output = anyhow::Result<Vec<Uuid>>> + Send {
        let leases = self.leases.lock().unwrap();
        let renewed = connections
            .iter()
            .copied()
            .filter(|connection_id| leases.contains_key(connection_id))
            .collect();
        std::future::ready(Ok(renewed))
    }

    fn release(&self, connection_id: Uuid) -> impl Future<Output = anyhow::Result<bool>> + Send {
        let released = self.leases.lock().unwrap().remove(&connection_id).is_some();
        std::future::ready(Ok(released))
    }

    fn release_domain(
        &self,
        connection_id: Uuid,
        domain: &str,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send {
        self.calls.lock().unwrap().push(format!("release {domain}"));
        let outcome = {
            let mut failing = self.failing_releases.lock().unwrap();
            if *failing > 0 {
                *failing -= 1;
                Err(anyhow::anyhow!("injected release failure"))
            } else {
                Ok(self
                    .leases
                    .lock()
                    .unwrap()
                    .get_mut(&connection_id)
                    .is_some_and(|lease| lease.domains.remove(domain)))
            }
        };
        std::future::ready(outcome)
    }

    fn reap(&self, _: i32) -> impl Future<Output = anyhow::Result<i64>> + Send {
        std::future::ready(Ok(0))
    }
}

fn table() -> PeerCredentialTable<ModelAuthority> {
    PeerCredentialTable::new(ModelAuthority::default(), "node-a".into(), 120)
}

fn set(domains: &[&str]) -> BTreeSet<String> {
    domains.iter().map(|domain| (*domain).to_owned()).collect()
}

async fn bound(table: &PeerCredentialTable<ModelAuthority>, connection_id: Uuid) {
    table
        .authenticated(
            connection_id,
            PeerConnectionKind::Component,
            "a.component.test",
            PeerDomainMethod::ComponentBind,
        )
        .await;
    table
        .authenticated(
            connection_id,
            PeerConnectionKind::Component,
            "b.component.test",
            PeerDomainMethod::ComponentBind,
        )
        .await;
    assert!(table.credential(connection_id).is_some());
    assert_eq!(
        table.authority.domains(connection_id),
        set(&["a.component.test", "b.component.test"])
    );
    table.authority.calls();
}

#[tokio::test]
async fn failed_domain_release_blocks_reissue_until_the_release_succeeds() {
    let table = table();
    let connection_id = Uuid::new_v4();
    bound(&table, connection_id).await;

    table.authority.fail_releases(2);
    table
        .domain_released(connection_id, "b.component.test")
        .await;
    assert!(table.credential(connection_id).is_none());
    // The unbound domain is still recorded under the live lease.
    assert_eq!(
        table.authority.domains(connection_id),
        set(&["a.component.test", "b.component.test"])
    );
    let stale_digest = table.authority.digest(connection_id);

    // The retried release fails again: no credential that would still
    // prove the unbound domain is issued.
    table.renew_round().await.unwrap();
    assert!(table.credential(connection_id).is_none());
    assert_eq!(table.authority.digest(connection_id), stale_digest);
    assert_eq!(
        table.authority.calls(),
        ["release b.component.test", "release b.component.test"]
    );

    // The release succeeds first, then the re-issue proves only the domain
    // still bound.
    table.renew_round().await.unwrap();
    assert_eq!(
        table.authority.calls(),
        ["release b.component.test", "issue a.component.test"]
    );
    assert!(table.credential(connection_id).is_some());
    assert_ne!(table.authority.digest(connection_id), stale_digest);
    assert_eq!(
        table.authority.domains(connection_id),
        set(&["a.component.test"])
    );

    // Nothing is outstanding any more.
    table.renew_round().await.unwrap();
    assert!(table.authority.calls().is_empty());
}

#[tokio::test]
async fn a_domain_proved_again_is_no_longer_released() {
    let table = table();
    let connection_id = Uuid::new_v4();
    bound(&table, connection_id).await;

    table.authority.fail_releases(1);
    table
        .domain_released(connection_id, "b.component.test")
        .await;
    assert!(table.credential(connection_id).is_none());
    assert_eq!(table.authority.calls(), ["release b.component.test"]);
    table
        .authenticated(
            connection_id,
            PeerConnectionKind::Component,
            "b.component.test",
            PeerDomainMethod::ComponentBind,
        )
        .await;
    assert!(table.credential(connection_id).is_some());
    assert!(!table
        .authority
        .calls()
        .iter()
        .any(|call| call.starts_with("release")));
    assert_eq!(
        table.authority.domains(connection_id),
        set(&["a.component.test", "b.component.test"])
    );
}

#[tokio::test]
async fn a_new_domain_waits_for_an_outstanding_release() {
    let table = table();
    let connection_id = Uuid::new_v4();
    bound(&table, connection_id).await;

    table.authority.fail_releases(2);
    table
        .domain_released(connection_id, "b.component.test")
        .await;
    // Binding another domain issues afresh, which first retries the
    // release; it fails, so nothing is issued.
    table
        .authenticated(
            connection_id,
            PeerConnectionKind::Component,
            "c.component.test",
            PeerDomainMethod::ComponentBind,
        )
        .await;
    assert!(table.credential(connection_id).is_none());
    assert_eq!(
        table.authority.calls(),
        ["release b.component.test", "release b.component.test"]
    );

    table.renew_round().await.unwrap();
    assert!(table.credential(connection_id).is_some());
    assert_eq!(
        table.authority.domains(connection_id),
        set(&["a.component.test", "c.component.test"])
    );
}
