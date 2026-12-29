//! A node for the transport's own tests: real admission, failure records, TLS and connection
//! actors, an outbox in memory, and a DNS server on a loopback socket that answers as a test says.

use crate::admission::S2sAdmission;
use crate::dns::{FederationDnsContext, HostMetaCache};
use crate::host::{InboundFederationRoute, PeerConnectionKind, PeerDomainMethod, S2sHost};
use crate::outbox::{OutboxBounce, S2sOutboxDispatchContext, S2sOutboxFailureEffects};
use crate::peer_failures::PeerFailures;
use crate::resume;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;
use northstar_federation_application::dispatch::{
    OutboxFailureDisposition, RouteRecoveryHead, S2sOutboxDispatchPolicy,
    S2sOutboxDispatchRepository, S2sOutboxDispatchService,
};
use northstar_federation_application::outbox::{
    FederationOutboxRepository, FederationOutboxService,
};
use northstar_federation_application::registry::S2sConnectionRegistry;
use northstar_federation_application::sm_outbox::{
    SmOutboxClaim, SmOutboxRepository, SmOutboxService,
};
use northstar_federation_application::telemetry::{
    InboundConnectionTelemetry, OutboundDispositionTelemetry, OutboxDeliveryTelemetry,
};
use northstar_federation_application::{FederationDeliveryMode, FederationEnvelope};
use northstar_federation_core::dialback::S2sFeaturePolicy;
use northstar_federation_core::{
    ExpiredS2sOutboxItem, FederationAdmission, S2sOutboxItem, S2sOutboxPolicy,
};
use northstar_runtime::connection_actors::ConnectionActorRegistry;
use northstar_security::dane::DaneMode;
use northstar_security::tls::{ReloadableTlsConfig, TlsContext, TlsPolicyFiles};
use std::sync::{atomic::AtomicU64, Arc, Mutex, OnceLock};
use tokio::net::UdpSocket;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, RwLock, RwLockReadGuard, Semaphore};
use uuid::Uuid;

pub const LOCAL_DOMAIN: &str = "local.test";
pub const SRV: u16 = 33;

pub enum DnsAnswer {
    /// The name does not exist; `soa` tells whether the answer names its zone.
    NoSuchName {
        soa: bool,
    },
    /// The name exists without records of the requested type.
    NoRecords,
    ServerFailure,
    Silence,
    /// SRV records for port 5269 of these hosts.
    Srv(Vec<String>),
}

/// Starts a DNS server that answers each question with `answer(name, type)`, and a resolver that
/// asks only this server.
pub async fn dns_server(answer: impl Fn(&str, u16) -> DnsAnswer + Send + 'static) -> TokioResolver {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut query = [0u8; 1500];
        loop {
            let (length, client) = socket.recv_from(&mut query).await.unwrap();
            if let Some(response) = dns_response(&query[..length], &answer) {
                socket.send_to(&response, client).await.unwrap();
            }
        }
    });
    let mut connection = ConnectionConfig::udp();
    connection.port = address.port();
    let server = NameServerConfig::new(address.ip(), false, vec![connection]);
    TokioResolver::builder_with_config(
        ResolverConfig::from_parts(None, Vec::new(), vec![server]),
        TokioRuntimeProvider::default(),
    )
    .build()
    .unwrap()
}

fn dns_response(query: &[u8], answer: &impl Fn(&str, u16) -> DnsAnswer) -> Option<Vec<u8>> {
    let mut labels = Vec::new();
    let mut position = 12;
    while query[position] != 0 {
        let length = usize::from(query[position]);
        labels.push(String::from_utf8_lossy(&query[position + 1..][..length]).into_owned());
        position += 1 + length;
    }
    let question = &query[12..position + 5];
    let kind = u16::from_be_bytes([query[position + 1], query[position + 2]]);
    let (code, records, soa) = match answer(&labels.join(".").to_lowercase(), kind) {
        DnsAnswer::NoSuchName { soa } => (3, Vec::new(), soa),
        DnsAnswer::NoRecords => (0, Vec::new(), true),
        DnsAnswer::ServerFailure => (2, Vec::new(), false),
        DnsAnswer::Silence => return None,
        DnsAnswer::Srv(hosts) => (0, hosts, false),
    };
    let mut response = query[..2].to_vec();
    response.extend([0x81, 0x80 | code, 0, 1]);
    response.extend((records.len() as u16).to_be_bytes());
    response.extend(u16::from(soa).to_be_bytes());
    response.extend([0, 0]);
    response.extend(question);
    let mut record = |owner: &[u8], kind: u16, data: &[u8]| {
        response.extend(owner);
        response.extend(kind.to_be_bytes());
        // Class IN, one minute.
        response.extend([0, 1, 0, 0, 0, 60]);
        response.extend((data.len() as u16).to_be_bytes());
        response.extend(data);
    };
    for host in records {
        let mut data = vec![0, 0, 0, 0];
        data.extend(5269u16.to_be_bytes());
        for label in host.split('.') {
            data.push(label.len() as u8);
            data.extend(label.as_bytes());
        }
        data.push(0);
        // The owner is the name of the question.
        record(&[0xc0, 12], kind, &data);
    }
    if soa {
        // The root zone, with no names and 60 for every number.
        let mut data = vec![0, 0];
        data.extend([0, 0, 0, 60].repeat(5));
        record(&[0], 6, &data);
    }
    Some(response)
}

/// A certificate that the host's own TLS profile accepts for [`LOCAL_DOMAIN`].
fn tls_context() -> TlsContext {
    use openssl::{asn1, bn, ec, hash, nid, pkey, x509};
    static CONTEXT: OnceLock<TlsContext> = OnceLock::new();
    CONTEXT
        .get_or_init(|| {
            let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
            let group = ec::EcGroup::from_curve_name(nid::Nid::X9_62_PRIME256V1).unwrap();
            let key = pkey::PKey::from_ec_key(ec::EcKey::generate(&group).unwrap()).unwrap();
            let mut name = x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", LOCAL_DOMAIN).unwrap();
            let name = name.build();
            let mut builder = x509::X509::builder().unwrap();
            builder.set_version(2).unwrap();
            let serial = bn::BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
            builder.set_serial_number(&serial).unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(&key).unwrap();
            let from = asn1::Asn1Time::days_from_now(0).unwrap();
            let until = asn1::Asn1Time::days_from_now(2).unwrap();
            builder.set_not_before(&from).unwrap();
            builder.set_not_after(&until).unwrap();
            let usage = x509::extension::KeyUsage::new()
                .digital_signature()
                .build()
                .unwrap();
            let extended = x509::extension::ExtendedKeyUsage::new()
                .server_auth()
                .client_auth()
                .build()
                .unwrap();
            let constraints = x509::extension::BasicConstraints::new().build().unwrap();
            let names = x509::extension::SubjectAlternativeName::new()
                .dns(LOCAL_DOMAIN)
                .build(&builder.x509v3_context(None, None))
                .unwrap();
            for extension in [constraints, usage, extended, names] {
                builder.append_extension(extension).unwrap();
            }
            builder.sign(&key, hash::MessageDigest::sha256()).unwrap();
            let directory =
                std::env::temp_dir().join(format!("northstar-s2s-test-{}", Uuid::new_v4()));
            std::fs::create_dir(&directory).unwrap();
            let certificate_path = directory.join("server.crt");
            let key_path = directory.join("server.key");
            std::fs::write(&certificate_path, builder.build().to_pem().unwrap()).unwrap();
            std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for path in [&certificate_path, &key_path] {
                    let private = std::fs::Permissions::from_mode(0o600);
                    std::fs::set_permissions(path, private).unwrap();
                }
            }
            let config = ReloadableTlsConfig::new(
                &certificate_path,
                &key_path,
                LOCAL_DOMAIN,
                TlsPolicyFiles::default(),
            );
            std::fs::remove_dir_all(&directory).unwrap();
            TlsContext::new(config.unwrap())
        })
        .clone()
}

/// What the outbox did with each failed envelope: its error and whether it was given up.
#[derive(Clone, Default)]
pub struct TestOutbox {
    pub failures: Arc<Mutex<Vec<(String, bool)>>>,
    /// What waits for a peer, oldest first.
    pub queued: Arc<Mutex<Vec<FederationAdmission>>>,
}

impl S2sOutboxDispatchRepository for TestOutbox {
    async fn renew(&self, _: Uuid, _: Uuid, _: u64) -> anyhow::Result<bool> {
        Ok(true)
    }
    async fn complete(&self, _: Uuid, _: Uuid) -> anyhow::Result<bool> {
        Ok(true)
    }
    async fn fail(
        &self,
        _: &S2sOutboxItem,
        error: &str,
        _: u64,
        _: u64,
        _: i32,
        permanent: bool,
    ) -> anyhow::Result<OutboxFailureDisposition> {
        self.failures
            .lock()
            .unwrap()
            .push((error.to_owned(), permanent));
        Ok(if permanent {
            OutboxFailureDisposition::Dropped
        } else {
            OutboxFailureDisposition::RetryScheduled
        })
    }
    async fn expire(&self, _: i64) -> anyhow::Result<Vec<ExpiredS2sOutboxItem>> {
        Ok(Vec::new())
    }
    async fn claim_excluding_domains(
        &self,
        _: i64,
        _: u64,
        _: &[String],
    ) -> anyhow::Result<Vec<S2sOutboxItem>> {
        Ok(Vec::new())
    }
    async fn claim_for_domains(
        &self,
        _: i64,
        _: u64,
        _: &[String],
    ) -> anyhow::Result<Vec<S2sOutboxItem>> {
        Ok(Vec::new())
    }
    async fn route_head(&self, domain: &str) -> anyhow::Result<Option<RouteRecoveryHead>> {
        Ok(self
            .queued
            .lock()
            .unwrap()
            .iter()
            .find(|admission| admission.target_domain == domain)
            .map(|admission| RouteRecoveryHead {
                id: Uuid::nil(),
                target_domain: domain.to_owned(),
                stanza: admission.stanza.clone(),
                attempt_count: 1,
                retry_due: false,
                claim_in_flight: false,
            }))
    }
    async fn wake_route_head(&self, _: Uuid, _: &str, _: i32) -> anyhow::Result<bool> {
        Ok(false)
    }
}

impl SmOutboxRepository for TestOutbox {
    async fn renew(&self, _: SmOutboxClaim, _: u64) -> anyhow::Result<bool> {
        Ok(true)
    }
    async fn complete(&self, _: SmOutboxClaim) -> anyhow::Result<bool> {
        Ok(true)
    }
}

impl FederationOutboxRepository for TestOutbox {
    async fn enqueue<'a>(
        &'a self,
        admission: &'a FederationAdmission,
        _: S2sOutboxPolicy,
    ) -> anyhow::Result<()> {
        self.queued.lock().unwrap().push(admission.clone());
        Ok(())
    }
}

struct NoComponents;

impl northstar_federation_application::outbox::ComponentWake for NoComponents {
    fn wake_route(
        &self,
        _: &std::collections::HashSet<String>,
        _: &str,
    ) -> northstar_federation_application::outbox::ComponentRoute {
        northstar_federation_application::outbox::ComponentRoute::NotConfigured
    }
}

pub struct TestHost {
    pub outbox: TestOutbox,
    pub bounces: Mutex<Vec<OutboxBounce>>,
    pub unreachable: Mutex<Vec<String>>,
    pub actors: ConnectionActorRegistry,
    pub admission: S2sAdmission,
    failures: PeerFailures,
    resolver: TokioResolver,
    host_meta: HostMetaCache,
    tls: TlsContext,
    registry: S2sConnectionRegistry,
    resumption: resume::Registry,
    dispatch: S2sOutboxDispatchService<TestOutbox>,
    federation: FederationOutboxService<TestOutbox>,
    sm_outbox: SmOutboxService<TestOutbox>,
    attempts: Arc<Semaphore>,
    write_gate: RwLock<()>,
    counter: Arc<AtomicU64>,
}

impl TestHost {
    pub fn new(max_connections: usize, resolver: TokioResolver) -> Arc<Self> {
        let outbox = TestOutbox::default();
        let policy = S2sOutboxDispatchPolicy {
            claim_batch: 10,
            lease_seconds: 120,
            retry_base_seconds: 5,
            retry_max_seconds: 300,
            max_attempts: 200,
        };
        Arc::new(Self {
            dispatch: S2sOutboxDispatchService::new(outbox.clone(), policy),
            federation: FederationOutboxService::channel(
                outbox.clone(),
                S2sOutboxPolicy::new(3_600, 100, 1 << 20, 100),
                Arc::new(NoComponents),
                std::collections::HashSet::new(),
            )
            .0,
            sm_outbox: SmOutboxService::new(outbox.clone()),
            outbox,
            bounces: Mutex::default(),
            unreachable: Mutex::default(),
            actors: ConnectionActorRegistry::for_transport_limits(
                max_connections,
                max_connections,
                max_connections,
            )
            .unwrap(),
            admission: S2sAdmission::new(max_connections),
            failures: PeerFailures::default(),
            resolver,
            host_meta: HostMetaCache::default(),
            tls: tls_context(),
            registry: S2sConnectionRegistry::default(),
            resumption: resume::Registry::default(),
            attempts: Arc::new(Semaphore::new(max_connections)),
            write_gate: RwLock::default(),
            counter: Arc::default(),
        })
    }

    /// A message from a local user to `domain`, claimed for its `attempt`-th attempt.
    pub fn envelope(domain: &str, attempt: i32) -> FederationEnvelope {
        FederationEnvelope::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            attempt,
            domain.to_owned(),
            Some(format!("alice@{LOCAL_DOMAIN}")),
            format!(
                "<message from='alice@{LOCAL_DOMAIN}' to='bob@{domain}' id='m1'><body>hi</body></message>"
            ),
            FederationDeliveryMode::DurableOutbox,
        )
    }
}

impl S2sHost for TestHost {
    type OutboxStore = TestOutbox;
    type DispatchStore = TestOutbox;
    type SmOutboxStore = TestOutbox;

    fn local_domain(&self) -> &str {
        LOCAL_DOMAIN
    }
    fn island_mode_enabled(&self) -> bool {
        false
    }
    async fn federation_delivery_permit(&self) -> Option<RwLockReadGuard<'_, ()>> {
        Some(self.write_gate.read().await)
    }
    fn federation_domain_allowed(&self, _: &str) -> bool {
        true
    }
    fn s2s_federation_enabled(&self) -> bool {
        true
    }
    fn s2s_dialback_enabled(&self) -> bool {
        true
    }
    fn s2s_sasl_external_enabled(&self) -> bool {
        false
    }
    fn s2s_ocsp_staple_required(&self) -> bool {
        false
    }
    fn s2s_dane_mode(&self) -> DaneMode {
        DaneMode::Off
    }
    fn s2s_feature_policy(&self) -> S2sFeaturePolicy {
        S2sFeaturePolicy {
            sasl_external: false,
            dialback: true,
            bidi: true,
        }
    }
    fn tls_context(&self) -> &TlsContext {
        &self.tls
    }
    fn federation_dns_context(&self) -> FederationDnsContext<'_> {
        FederationDnsContext {
            resolver: &self.resolver,
            host_meta: &self.host_meta,
            overrides: &[],
            dane_required: false,
            private_addresses_allowed: true,
            tls: &self.tls,
        }
    }
    fn s2s_dnssec_resolver(&self) -> Option<&TokioResolver> {
        None
    }
    fn derive_dialback_key(&self, receiving: &str, originating: &str, stream_id: &str) -> String {
        northstar_federation_core::compute_dialback_key(b"key", receiving, originating, stream_id)
    }
    fn connection_actors(&self) -> &ConnectionActorRegistry {
        &self.actors
    }
    fn s2s_admission(&self) -> &S2sAdmission {
        &self.admission
    }
    fn s2s_peer_failures(&self) -> &PeerFailures {
        &self.failures
    }
    async fn acquire_s2s_connection_attempt(&self) -> Result<OwnedSemaphorePermit, AcquireError> {
        Arc::clone(&self.attempts).acquire_owned().await
    }
    fn s2s_connection_registry(&self) -> &S2sConnectionRegistry {
        &self.registry
    }
    fn s2s_resumption(&self) -> &resume::Registry {
        &self.resumption
    }
    fn federation_outbox(&self) -> &FederationOutboxService<TestOutbox> {
        &self.federation
    }
    fn s2s_outbox_dispatch_service(&self) -> &S2sOutboxDispatchService<TestOutbox> {
        &self.dispatch
    }
    fn s2s_sm_outbox_service(&self) -> &SmOutboxService<TestOutbox> {
        &self.sm_outbox
    }
    fn s2s_outbox_dispatch_context(&self) -> S2sOutboxDispatchContext<TestOutbox> {
        unreachable!("these tests drain no outbox")
    }
    fn s2s_outbox_failure_effects(&self) -> S2sOutboxFailureEffects<TestOutbox> {
        S2sOutboxFailureEffects {
            service: self.dispatch.clone(),
            connection_failure: Arc::clone(&self.counter),
            lease_lost: Arc::clone(&self.counter),
            delivered: Arc::clone(&self.counter),
            permanent_failure: Arc::clone(&self.counter),
            expired: Arc::clone(&self.counter),
            retry: Arc::clone(&self.counter),
        }
    }
    async fn route_outbox_bounce(self: Arc<Self>, bounce: OutboxBounce) {
        self.bounces.lock().unwrap().push(bounce);
    }
    fn s2s_inbound_connection_telemetry(&self) -> InboundConnectionTelemetry<'_> {
        InboundConnectionTelemetry::new(&self.counter, &self.counter)
    }
    fn s2s_outbox_delivery_telemetry(&self) -> OutboxDeliveryTelemetry<'_> {
        unreachable!("these tests deliver no stanza")
    }
    fn s2s_outbound_disposition_telemetry(&self) -> OutboundDispositionTelemetry<'_> {
        OutboundDispositionTelemetry::new(
            &self.counter,
            &self.counter,
            &self.counter,
            &self.counter,
            &self.counter,
            &self.counter,
        )
    }
    async fn route_inbound_stanza(
        self: Arc<Self>,
        _: String,
        _: String,
        _: Uuid,
        _: String,
    ) -> anyhow::Result<InboundFederationRoute> {
        Ok(InboundFederationRoute::Reply(None))
    }
    fn federated_caps_stream_ended(&self, _: Uuid) {}
    async fn federated_caps_connection_closed(&self, _: Uuid) {}
    async fn federated_muc_connection_closed(&self, _: &str, _: Uuid) -> anyhow::Result<()> {
        Ok(())
    }
    async fn federated_peer_unreachable(&self, peer_domain: &str) -> anyhow::Result<()> {
        self.unreachable
            .lock()
            .unwrap()
            .push(peer_domain.to_owned());
        Ok(())
    }
    async fn peer_connection_authenticated(
        &self,
        _: Uuid,
        _: PeerConnectionKind,
        _: &str,
        _: PeerDomainMethod,
    ) {
    }
    async fn peer_domain_released(&self, _: Uuid, _: &str) {}
    async fn peer_connection_closed(&self, _: Uuid) {}
}
