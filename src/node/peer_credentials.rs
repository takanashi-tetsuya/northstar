//! Peer-domain credentials of this node's S2S and component connections
//! (migration 0248, design auth-authority chapter 12).
//!
//! The authentication login records a credential's digest and the domains a
//! peer connection authenticated; the credential itself stays here, keyed by
//! the connection, and is presented where the database must check that a
//! remote actor's domain arrived over a connection that proved it. The
//! table also drives the lease round: live credentials are renewed,
//! connections whose lease lapsed or whose issuance failed are issued again.

use std::sync::Arc;

use dashmap::DashMap;
use northstar_auth_postgres::issuance::{
    PeerConnectionKind, PeerCredentialAuthority, PeerDomainMethod,
};
use northstar_s2s::host as s2s_host;
use uuid::Uuid;
use zeroize::Zeroizing;

struct PeerConnection {
    kind: PeerConnectionKind,
    /// The authenticated domains in the order the connection proved them.
    domains: Vec<(String, PeerDomainMethod)>,
    credential: Option<Zeroizing<String>>,
}

/// One connection's state. Every issuance, domain change and release for a
/// connection runs under its lock, so the credential held here is always the
/// one whose digest the database last recorded, and a close waits for an
/// issuance in flight before it ends the lease.
type PeerEntry = Arc<tokio::sync::Mutex<PeerConnection>>;

pub(crate) struct PeerCredentialTable {
    authority: PeerCredentialAuthority,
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

impl PeerCredentialTable {
    pub(crate) fn new(
        authority: PeerCredentialAuthority,
        node_id: String,
        lease_seconds: u64,
    ) -> Self {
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

    /// Issue a credential for every domain the connection proved; the caller
    /// holds the connection's lock.
    async fn issue_all(
        &self,
        connection_id: Uuid,
        connection: &mut PeerConnection,
    ) -> anyhow::Result<()> {
        self.hold(connection_id, connection, None);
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
            // The credential must not keep proving the domain.
            self.hold(connection_id, &mut connection, None);
            tracing::warn!(%connection_id, peer_domain = %domain, ?error, "peer domain release failed; the credential is dropped and issued again");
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
            // Not renewed (the lease lapsed) or never issued: issue afresh
            // under the lock, so the held credential matches the digest.
            if let Err(error) = self.issue_all(connection_id, &mut connection).await {
                tracing::warn!(%connection_id, ?error, "peer-domain credential issuance failed; the next lease round retries");
            }
        }
        self.authority.reap(1000).await?;
        Ok(())
    }
}

impl std::fmt::Debug for PeerCredentialTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerCredentialTable")
            .field("connections", &self.connections.len())
            .finish_non_exhaustive()
    }
}
