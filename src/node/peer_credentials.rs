//! Peer-domain credentials of this node's S2S and component connections
//! (migration 0248, design auth-authority chapter 12).
//!
//! The authentication login records a credential's digest and the domains a
//! peer connection authenticated; the credential itself stays here, keyed by
//! the connection, and is presented where the database must check that a
//! remote actor's domain arrived over a connection that proved it. The
//! table also drives the lease round: live credentials are renewed,
//! connections whose lease lapsed or whose issuance failed are issued again.

use std::future::Future;
use std::sync::Arc;

use anyhow::Context as _;
use dashmap::DashMap;
use northstar_auth_postgres::issuance::{
    PeerConnectionKind, PeerCredentialAuthority, PeerDomainMethod,
};
use northstar_s2s::host as s2s_host;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The authentication-login operations the table drives. The database
/// adapter is `PeerCredentialAuthority`; tests inject failures through it.
pub(crate) trait PeerCredentialPort: Send + Sync {
    fn issue(
        &self,
        connection_id: Uuid,
        kind: PeerConnectionKind,
        node_id: &str,
        domain: &str,
        method: PeerDomainMethod,
        lease_seconds: i32,
    ) -> impl Future<Output = anyhow::Result<Option<Zeroizing<String>>>> + Send;

    fn add_domain(
        &self,
        connection_id: Uuid,
        domain: &str,
        method: PeerDomainMethod,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send;

    fn renew(
        &self,
        node_id: &str,
        connections: &[Uuid],
        lease_seconds: i32,
    ) -> impl Future<Output = anyhow::Result<Vec<Uuid>>> + Send;

    fn release(&self, connection_id: Uuid) -> impl Future<Output = anyhow::Result<bool>> + Send;

    fn release_domain(
        &self,
        connection_id: Uuid,
        domain: &str,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send;

    fn reap(&self, limit: i32) -> impl Future<Output = anyhow::Result<i64>> + Send;
}

impl PeerCredentialPort for PeerCredentialAuthority {
    fn issue(
        &self,
        connection_id: Uuid,
        kind: PeerConnectionKind,
        node_id: &str,
        domain: &str,
        method: PeerDomainMethod,
        lease_seconds: i32,
    ) -> impl Future<Output = anyhow::Result<Option<Zeroizing<String>>>> + Send {
        PeerCredentialAuthority::issue(
            self,
            connection_id,
            kind,
            node_id,
            domain,
            method,
            lease_seconds,
        )
    }

    fn add_domain(
        &self,
        connection_id: Uuid,
        domain: &str,
        method: PeerDomainMethod,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send {
        PeerCredentialAuthority::add_domain(self, connection_id, domain, method)
    }

    fn renew(
        &self,
        node_id: &str,
        connections: &[Uuid],
        lease_seconds: i32,
    ) -> impl Future<Output = anyhow::Result<Vec<Uuid>>> + Send {
        PeerCredentialAuthority::renew(self, node_id, connections, lease_seconds)
    }

    fn release(&self, connection_id: Uuid) -> impl Future<Output = anyhow::Result<bool>> + Send {
        PeerCredentialAuthority::release(self, connection_id)
    }

    fn release_domain(
        &self,
        connection_id: Uuid,
        domain: &str,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send {
        PeerCredentialAuthority::release_domain(self, connection_id, domain)
    }

    fn reap(&self, limit: i32) -> impl Future<Output = anyhow::Result<i64>> + Send {
        PeerCredentialAuthority::reap(self, limit)
    }
}

struct PeerConnection {
    kind: PeerConnectionKind,
    /// The authenticated domains in the order the connection proved them.
    domains: Vec<(String, PeerDomainMethod)>,
    /// Domains the connection gave up whose database release has not
    /// succeeded yet. A re-issue under a live lease keeps every recorded
    /// domain, so no credential is issued while one is outstanding.
    unreleased: Vec<String>,
    credential: Option<Zeroizing<String>>,
}

/// One connection's state. Every issuance, domain change and release for a
/// connection runs under its lock, so the credential held here is always the
/// one whose digest the database last recorded, and a close waits for an
/// issuance in flight before it ends the lease.
type PeerEntry = Arc<tokio::sync::Mutex<PeerConnection>>;

pub(crate) struct PeerCredentialTable<A = PeerCredentialAuthority> {
    authority: A,
    node_id: String,
    lease_seconds: i32,
    connections: DashMap<Uuid, PeerEntry>,
    /// The credential each connection holds, written only under that
    /// connection's lock, so a stanza never waits for a lease round.
    published: DashMap<Uuid, Zeroizing<String>>,
}

pub(crate) fn connection_kind(kind: s2s_host::PeerConnectionKind) -> PeerConnectionKind {
    match kind {
        s2s_host::PeerConnectionKind::S2s => PeerConnectionKind::S2s,
        s2s_host::PeerConnectionKind::Component => PeerConnectionKind::Component,
    }
}

pub(crate) fn domain_method(method: s2s_host::PeerDomainMethod) -> PeerDomainMethod {
    match method {
        s2s_host::PeerDomainMethod::Dialback => PeerDomainMethod::Dialback,
        s2s_host::PeerDomainMethod::SaslExternal => PeerDomainMethod::SaslExternal,
        s2s_host::PeerDomainMethod::ComponentHandshake => PeerDomainMethod::ComponentHandshake,
        s2s_host::PeerDomainMethod::ComponentBind => PeerDomainMethod::ComponentBind,
    }
}

impl<A: PeerCredentialPort> PeerCredentialTable<A> {
    pub(crate) fn new(authority: A, node_id: String, lease_seconds: u64) -> Self {
        Self {
            authority,
            node_id,
            lease_seconds: i32::try_from(lease_seconds.clamp(30, 600)).unwrap_or(120),
            connections: DashMap::new(),
            published: DashMap::new(),
        }
    }

    fn entry(&self, connection_id: Uuid) -> Option<PeerEntry> {
        self.connections
            .get(&connection_id)
            .map(|entry| Arc::clone(entry.value()))
    }

    /// Whether `entry` is still the live state of `connection_id`.
    fn current(&self, connection_id: Uuid, entry: &PeerEntry) -> bool {
        self.connections
            .get(&connection_id)
            .is_some_and(|live| Arc::ptr_eq(live.value(), entry))
    }

    /// The credential of a live peer connection, if one was issued. A
    /// connection whose issuance is in flight has none yet.
    pub(crate) fn credential(&self, connection_id: Uuid) -> Option<Zeroizing<String>> {
        self.published
            .get(&connection_id)
            .map(|credential| credential.value().clone())
    }

    /// Record the credential a connection holds; the caller holds its lock.
    fn hold(
        &self,
        connection_id: Uuid,
        connection: &mut PeerConnection,
        credential: Option<Zeroizing<String>>,
    ) {
        match &credential {
            Some(credential) => {
                self.published.insert(connection_id, credential.clone());
            }
            None => {
                self.published.remove(&connection_id);
            }
        }
        connection.credential = credential;
    }

    /// Retry the releases of domains the connection gave up. Every one must
    /// succeed before a credential can be issued again; the caller holds the
    /// connection's lock.
    async fn release_outstanding(
        &self,
        connection_id: Uuid,
        connection: &mut PeerConnection,
    ) -> anyhow::Result<()> {
        while let Some(domain) = connection.unreleased.first().cloned() {
            self.authority
                .release_domain(connection_id, &domain)
                .await
                .with_context(|| format!("peer domain {domain} is still recorded"))?;
            connection.unreleased.retain(|known| known != &domain);
        }
        Ok(())
    }

    /// Issue a credential for every domain the connection proved; the caller
    /// holds the connection's lock.
    async fn issue_all(
        &self,
        connection_id: Uuid,
        connection: &mut PeerConnection,
    ) -> anyhow::Result<()> {
        self.hold(connection_id, connection, None);
        // A re-issue under a live lease only replaces the digest and keeps
        // the recorded domains, so the release comes first.
        self.release_outstanding(connection_id, connection).await?;
        let domains_held = connection.domains.clone();
        let mut domains = domains_held.iter();
        let Some((first, method)) = domains.next() else {
            return Ok(());
        };
        let Some(credential) = self
            .authority
            .issue(
                connection_id,
                connection.kind,
                &self.node_id,
                first,
                *method,
                self.lease_seconds,
            )
            .await?
        else {
            tracing::warn!(%connection_id, peer_domain = %first, "the authentication login refused a peer-domain credential");
            return Ok(());
        };
        for (domain, method) in domains {
            if !self
                .authority
                .add_domain(connection_id, domain, *method)
                .await?
            {
                tracing::warn!(%connection_id, peer_domain = %domain, "the authentication login refused a peer domain");
            }
        }
        self.hold(connection_id, connection, Some(credential));
        Ok(())
    }

    /// A connection authenticated `domain`: issue its credential with this
    /// first domain, or add the domain to the credential it holds.
    pub(crate) async fn authenticated(
        &self,
        connection_id: Uuid,
        kind: PeerConnectionKind,
        domain: &str,
        method: PeerDomainMethod,
    ) {
        let entry = Arc::clone(
            self.connections
                .entry(connection_id)
                .or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(PeerConnection {
                        kind,
                        domains: Vec::new(),
                        unreleased: Vec::new(),
                        credential: None,
                    }))
                })
                .value(),
        );
        let mut connection = entry.lock().await;
        if !self.current(connection_id, &entry) {
            // Closed before this domain was recorded.
            return;
        }
        if connection.domains.iter().any(|(known, _)| known == domain) {
            return;
        }
        // Proved again: the domain may stay recorded.
        connection.unreleased.retain(|known| known != domain);
        connection.domains.push((domain.to_owned(), method));
        let outcome = if connection.credential.is_some() {
            match self
                .authority
                .add_domain(connection_id, domain, method)
                .await
            {
                Ok(true) => Ok(()),
                Ok(false) => {
                    tracing::warn!(%connection_id, peer_domain = %domain, "the authentication login refused a peer domain");
                    Ok(())
                }
                Err(error) => Err(error),
            }
        } else {
            self.issue_all(connection_id, &mut connection).await
        };
        if let Err(error) = outcome {
            // A domain the database may not have recorded: issue afresh in
            // the next lease round.
            self.hold(connection_id, &mut connection, None);
            tracing::warn!(%connection_id, peer_domain = %domain, ?error, "peer-domain credential issuance failed; the next lease round retries");
        }
    }

    /// A connection gave up one domain.
    pub(crate) async fn domain_released(&self, connection_id: Uuid, domain: &str) {
        let Some(entry) = self.entry(connection_id) else {
            return;
        };
        let mut connection = entry.lock().await;
        connection.domains.retain(|(known, _)| known != domain);
        if let Err(error) = self.authority.release_domain(connection_id, domain).await {
            // The credential must not keep proving the domain, and no new
            // one may be issued until the release succeeds.
            connection.unreleased.push(domain.to_owned());
            self.hold(connection_id, &mut connection, None);
            tracing::warn!(%connection_id, peer_domain = %domain, ?error, "peer domain release failed; the credential is dropped until the release succeeds");
        }
    }

    /// A connection closed: wait for any issuance in flight, then end the
    /// lease.
    pub(crate) async fn closed(&self, connection_id: Uuid) {
        let Some((_, entry)) = self.connections.remove(&connection_id) else {
            return;
        };
        let mut connection = entry.lock().await;
        self.hold(connection_id, &mut connection, None);
        connection.domains.clear();
        connection.unreleased.clear();
        if let Err(error) = self.authority.release(connection_id).await {
            tracing::warn!(%connection_id, ?error, "peer credential release failed; its lease expires on its own");
        }
    }

    /// One lease round: renew the live credentials, issue again for
    /// connections whose lease lapsed or whose issuance failed, and reap
    /// expired leases.
    pub(crate) async fn renew_round(&self) -> anyhow::Result<()> {
        let entries: Vec<(Uuid, PeerEntry)> = self
            .connections
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
            .collect();
        let mut held = Vec::new();
        for (connection_id, entry) in &entries {
            if entry.lock().await.credential.is_some() {
                held.push(*connection_id);
            }
        }
        let renewed = if held.is_empty() {
            Vec::new()
        } else {
            self.authority
                .renew(&self.node_id, &held, self.lease_seconds)
                .await?
        };
        for (connection_id, entry) in entries {
            let mut connection = entry.lock().await;
            if !self.current(connection_id, &entry) {
                continue;
            }
            if connection.credential.is_some() && renewed.contains(&connection_id) {
                continue;
            }
            // Not renewed (the lease lapsed), never issued, or dropped after
            // a failed release: release what is outstanding, then issue
            // afresh under the lock, so the held credential matches the
            // digest and proves only the domains still bound.
            if let Err(error) = self.issue_all(connection_id, &mut connection).await {
                tracing::warn!(%connection_id, ?error, "peer-domain credential issuance failed; the next lease round retries");
            }
        }
        self.authority.reap(1000).await?;
        Ok(())
    }
}

impl<A> std::fmt::Debug for PeerCredentialTable<A> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerCredentialTable")
            .field("connections", &self.connections.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "peer_credentials_tests.rs"]
mod tests;
