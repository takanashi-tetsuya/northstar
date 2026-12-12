use anyhow::Result as AnyhowResult;
use base64::Engine;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use northstar_xep_0215::{
    plan_credential_matches, select_services, CredentialedService, CredentialsRequest,
    PublicService, SecretText, ServiceCredentials, ServiceHost, ServiceIdentity, ServiceToken,
    ServicesRequest,
};
use northstar_xmpp_types::jid::CanonicalJid;
use sha1::Sha1;
use sha2::Sha256;
use std::num::NonZeroU16;
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const CREDENTIAL_RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_WINDOW_SWEEP_INTERVAL: u64 = 256;
const MAX_ACTIVE_RATE_KEYS: usize = 65_536;

#[derive(Debug, Eq, PartialEq)]
struct TurnCredentials {
    username: String,
    password: Zeroizing<String>,
    expires: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CredentialIssueError {
    NotConfigured,
    RateLimited,
    TimestampOverflow,
}

pub struct ExtDiscoRequestScope<'a> {
    pub username: Option<&'a str>,
    pub full_jid: Option<&'a str>,
    pub iq_type: Option<&'a str>,
    pub target: Option<&'a str>,
}

pub struct ExtDiscoQuery<'a> {
    pub scope: ExtDiscoRequestScope<'a>,
    /// `None` represents a malformed or unexpected payload.
    pub request: Option<ServicesRequest>,
}

pub struct ExtDiscoCommand<'a> {
    pub scope: ExtDiscoRequestScope<'a>,
    /// `None` represents a malformed or unexpected payload.
    pub request: Option<CredentialsRequest>,
    pub peer_ip: IpAddr,
}

pub struct IssuanceTime {
    pub unix_seconds: i64,
    pub monotonic: Instant,
}

pub enum ExtDiscoServices {
    Listed {
        service_type: Option<ServiceToken>,
        services: Vec<PublicService>,
    },
    Rejected(ExtDiscoRejection),
}

pub enum ExtDiscoIssuance {
    Issued(Vec<CredentialedService>),
    Rejected(ExtDiscoRejection),
}

#[derive(Debug, Eq, PartialEq)]
pub enum ExtDiscoRejection {
    NotAuthorized,
    OutOfScope,
    MalformedRequest,
    Unavailable,
    RateLimited,
    TimestampOverflow,
}

#[derive(Clone)]
pub struct ExtDiscoService {
    inner: Arc<ExtDiscoInner>,
}

struct ExtDiscoInner {
    domain: String,
    stun_service: Option<(String, u16)>,
    turn_service: Option<(String, u16)>,
    turn_shared_secret: Option<Zeroizing<Vec<u8>>>,
    credential_ttl_seconds: u64,
    requests_per_minute: usize,
    rate_windows: DashMap<String, VecDeque<Instant>>,
    /// Serializes only first insertion of a rate key. Existing keys remain
    /// independently sharded by DashMap, while the global key ceiling cannot
    /// be crossed by concurrent check-then-insert races.
    rate_key_insertion: Mutex<()>,
    max_active_rate_keys: usize,
    rate_window_checks: AtomicU64,
}

impl ExtDiscoService {
    pub fn new(
        domain: String,
        stun_service: Option<(String, u16)>,
        turn_service: Option<(String, u16)>,
        mut turn_shared_secret: Option<String>,
        credential_ttl_seconds: u64,
        requests_per_minute: usize,
    ) -> Self {
        Self::new_with_rate_key_limit(
            domain,
            stun_service,
            turn_service,
            turn_shared_secret.take(),
            credential_ttl_seconds,
            requests_per_minute,
            MAX_ACTIVE_RATE_KEYS,
        )
    }

    fn new_with_rate_key_limit(
        domain: String,
        stun_service: Option<(String, u16)>,
        turn_service: Option<(String, u16)>,
        mut turn_shared_secret: Option<String>,
        credential_ttl_seconds: u64,
        requests_per_minute: usize,
        max_active_rate_keys: usize,
    ) -> Self {
        let protected_secret = turn_shared_secret.as_mut().map(|secret| {
            let protected = Zeroizing::new(secret.as_bytes().to_vec());
            secret.zeroize();
            protected
        });
        Self {
            inner: Arc::new(ExtDiscoInner {
                domain,
                stun_service,
                turn_service,
                turn_shared_secret: protected_secret,
                credential_ttl_seconds,
                requests_per_minute,
                rate_windows: DashMap::new(),
                rate_key_insertion: Mutex::new(()),
                max_active_rate_keys,
                rate_window_checks: AtomicU64::new(0),
            }),
        }
    }

    pub fn domain(&self) -> &str {
        &self.inner.domain
    }

    pub fn list_services(&self, query: ExtDiscoQuery<'_>) -> AnyhowResult<ExtDiscoServices> {
        if let Some(rejection) = self.request_rejection(&query.scope) {
            return Ok(ExtDiscoServices::Rejected(rejection));
        }
        let Some(request) = query.request else {
            return Ok(ExtDiscoServices::Rejected(
                ExtDiscoRejection::MalformedRequest,
            ));
        };
        let configured = self.public_services()?;
        let services = select_services(&request, &configured)
            .into_iter()
            .cloned()
            .collect();
        Ok(ExtDiscoServices::Listed {
            service_type: request.service_type,
            services,
        })
    }

    pub fn issue_credentials(
        &self,
        command: ExtDiscoCommand<'_>,
        time: IssuanceTime,
    ) -> AnyhowResult<ExtDiscoIssuance> {
        if let Some(rejection) = self.request_rejection(&command.scope) {
            return Ok(ExtDiscoIssuance::Rejected(rejection));
        }
        let Some(request) = command.request else {
            return Ok(ExtDiscoIssuance::Rejected(
                ExtDiscoRejection::MalformedRequest,
            ));
        };
        if !self.turn_is_restricted() {
            return Ok(ExtDiscoIssuance::Rejected(ExtDiscoRejection::Unavailable));
        }
        let configured = self.public_services()?;
        let matches = plan_credential_matches(&request, &configured);
        if matches.is_empty() {
            return Ok(ExtDiscoIssuance::Rejected(ExtDiscoRejection::Unavailable));
        }

        let bare_jid = CanonicalJid::parse(
            command
                .scope
                .full_jid
                .expect("authorization requires a bound JID"),
        )?
        .bare();
        let issued = match self.issue_turn_credentials(
            &bare_jid,
            command.peer_ip,
            time.monotonic,
            u64::try_from(time.unix_seconds)?,
        ) {
            Ok(credentials) => credentials,
            Err(error) => {
                let rejection = match error {
                    CredentialIssueError::NotConfigured => ExtDiscoRejection::Unavailable,
                    CredentialIssueError::RateLimited => ExtDiscoRejection::RateLimited,
                    CredentialIssueError::TimestampOverflow => ExtDiscoRejection::TimestampOverflow,
                };
                return Ok(ExtDiscoIssuance::Rejected(rejection));
            }
        };

        let mut services = Vec::with_capacity(matches.len());
        for identity in matches {
            let Some(service) = configured
                .iter()
                .find(|service| service.identity == identity)
                .cloned()
            else {
                continue;
            };
            let credentials = ServiceCredentials::new(
                issued.username.clone(),
                SecretText::new(issued.password.as_str())?,
                issued.expires.clone(),
            )?;
            services.push(CredentialedService {
                service,
                credentials,
            });
        }
        if services.is_empty() {
            return Ok(ExtDiscoIssuance::Rejected(ExtDiscoRejection::Unavailable));
        }
        Ok(ExtDiscoIssuance::Issued(services))
    }

    fn request_rejection(&self, scope: &ExtDiscoRequestScope<'_>) -> Option<ExtDiscoRejection> {
        if !self.request_authorized(scope.username, scope.full_jid, scope.iq_type) {
            return Some(ExtDiscoRejection::NotAuthorized);
        }
        if !self.target_allowed(scope.target) {
            return Some(ExtDiscoRejection::OutOfScope);
        }
        None
    }

    fn target_allowed(&self, target: Option<&str>) -> bool {
        target.is_none_or(|target| {
            CanonicalJid::parse_bare(target).is_ok_and(|jid| {
                jid.localpart().is_none()
                    && jid.resourcepart().is_none()
                    && jid.domainpart() == self.inner.domain
            })
        })
    }

    fn request_authorized(
        &self,
        username: Option<&str>,
        full_jid: Option<&str>,
        iq_type: Option<&str>,
    ) -> bool {
        let (Some(username), Some(full_jid)) = (username, full_jid) else {
            return false;
        };
        CanonicalJid::parse(full_jid).is_ok_and(|jid| {
            jid.resourcepart().is_some()
                && jid.localpart() == Some(username)
                && jid.domainpart() == self.inner.domain
                && iq_type == Some("get")
        })
    }

    fn public_services(&self) -> AnyhowResult<Vec<PublicService>> {
        let mut services = Vec::with_capacity(3);
        if let Some((host, port)) = &self.inner.stun_service {
            services.push(public_service(
                host,
                *port,
                "stun",
                "udp",
                "STUN Service (RFC 5389)",
                false,
            )?);
        }
        if let Some((host, port)) = &self.inner.turn_service {
            let restricted = self.turn_is_restricted();
            for transport in ["udp", "tcp"] {
                services.push(public_service(
                    host,
                    *port,
                    "turn",
                    transport,
                    "TURN Relay (RFC 5766)",
                    restricted,
                )?);
            }
        }
        Ok(services)
    }

    fn turn_is_restricted(&self) -> bool {
        self.inner.turn_shared_secret.is_some()
    }

    fn issue_turn_credentials(
        &self,
        bare_jid: &str,
        peer_ip: IpAddr,
        now: Instant,
        now_seconds: u64,
    ) -> Result<TurnCredentials, CredentialIssueError> {
        let secret = self
            .inner
            .turn_shared_secret
            .as_deref()
            .ok_or(CredentialIssueError::NotConfigured)?;
        let limit = self.inner.requests_per_minute;
        if !self.rate_window_allows(&format!("account:{bare_jid}"), limit, now)
            || !self.rate_window_allows(
                &northstar_abuse_policy::client_ip::ip_actor(peer_ip),
                limit,
                now,
            )
        {
            return Err(CredentialIssueError::RateLimited);
        }
        derive_turn_credentials(
            secret,
            bare_jid,
            self.inner.credential_ttl_seconds,
            now_seconds,
        )
        .ok_or(CredentialIssueError::TimestampOverflow)
    }

    fn rate_window_allows(&self, key: &str, limit: usize, now: Instant) -> bool {
        if self
            .inner
            .rate_window_checks
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(RATE_WINDOW_SWEEP_INTERVAL)
        {
            self.inner.rate_windows.retain(|_, events| {
                events.back().is_some_and(|event| {
                    now.saturating_duration_since(*event) < CREDENTIAL_RATE_WINDOW
                })
            });
        }

        if let Some(mut events) = self.inner.rate_windows.get_mut(key) {
            return rate_events_allow(&mut events, limit, now);
        }

        // The first lookup deliberately stays outside the global insertion
        // gate. Only a new actor pays this lock; established actors continue
        // to use independent DashMap shard locks.
        let _insertion = self
            .inner
            .rate_key_insertion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut events) = self.inner.rate_windows.get_mut(key) {
            return rate_events_allow(&mut events, limit, now);
        }
        if self.inner.rate_windows.len() >= self.inner.max_active_rate_keys {
            return false;
        }
        let mut events = VecDeque::new();
        let allowed = rate_events_allow(&mut events, limit, now);
        if allowed {
            self.inner.rate_windows.insert(key.to_owned(), events);
        }
        allowed
    }
}

fn public_service(
    host: &str,
    port: u16,
    service_type: &str,
    transport: &str,
    name: &str,
    restricted: bool,
) -> AnyhowResult<PublicService> {
    let mut service = PublicService::new(ServiceIdentity {
        host: ServiceHost::parse(host)?,
        service_type: ServiceToken::parse_service_type(service_type)?,
        port: NonZeroU16::new(port),
        transport: Some(ServiceToken::parse_transport(transport)?),
    });
    service.name = Some(name.to_owned());
    service.restricted = restricted;
    service.validate()?;
    Ok(service)
}

fn rate_events_allow(events: &mut VecDeque<Instant>, limit: usize, now: Instant) -> bool {
    while events
        .front()
        .is_some_and(|event| now.saturating_duration_since(*event) >= CREDENTIAL_RATE_WINDOW)
    {
        events.pop_front();
    }
    if events.len() >= limit {
        return false;
    }
    events.push_back(now);
    true
}

fn derive_turn_credentials(
    secret: &[u8],
    bare_jid: &str,
    ttl_seconds: u64,
    now_seconds: u64,
) -> Option<TurnCredentials> {
    let expires_at = now_seconds.checked_add(ttl_seconds)?;
    let mut identity_hmac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    identity_hmac.update(expires_at.to_string().as_bytes());
    identity_hmac.update(b":");
    identity_hmac.update(bare_jid.as_bytes());
    let opaque_identity = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(identity_hmac.finalize().into_bytes());
    let username = format!("{expires_at}:{opaque_identity}");
    let mut hmac = Hmac::<Sha1>::new_from_slice(secret).ok()?;
    hmac.update(username.as_bytes());
    let password = Zeroizing::new(
        base64::engine::general_purpose::STANDARD.encode(hmac.finalize().into_bytes()),
    );
    let expires =
        northstar_time::DateTime::<northstar_time::Utc>::from_timestamp(expires_at as i64, 0)?
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
    Some(TurnCredentials {
        username,
        password,
        expires,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_service(secret: Option<String>, ttl: u64, limit: usize) -> ExtDiscoService {
        ExtDiscoService::new("example.test".to_owned(), None, None, secret, ttl, limit)
    }

    #[test]
    fn targets_and_requests_are_bound_to_the_configured_domain() {
        let service = test_service(None, 60, 4);
        assert!(service.target_allowed(None));
        assert!(service.target_allowed(Some("EXAMPLE.test")));
        assert!(!service.target_allowed(Some("alice@example.test")));
        assert!(!service.target_allowed(Some("example.test/resource")));
        assert!(service.request_authorized(
            Some("alice"),
            Some("alice@example.test/device"),
            Some("get")
        ));
        assert!(!service.request_authorized(
            Some("alice"),
            Some("alice@elsewhere.test/device"),
            Some("get")
        ));
        assert!(!service.request_authorized(
            Some("alice"),
            Some("alice@example.test/device"),
            Some("set")
        ));
    }

    #[test]
    fn advertised_services_are_strict_and_secret_free() {
        let service = ExtDiscoService::new(
            "example.test".to_owned(),
            Some(("stun.example.test".to_owned(), 3478)),
            Some(("TURN.Example.test.".to_owned(), 3478)),
            Some(test_secret()),
            60,
            4,
        );
        let configured = service.public_services().unwrap();
        assert_eq!(configured.len(), 3);
        let xml = northstar_xep_0215::build_services_result(None, &configured).unwrap();
        assert!(xml.contains("host='turn.example.test'"));
        assert!(xml.contains("restricted='true'"));
        assert!(!xml.contains("username="));
        assert!(!xml.contains("password="));
    }

    fn test_secret() -> String {
        use ring::rand::SecureRandom;
        let mut bytes = [0_u8; 32];
        ring::rand::SystemRandom::new().fill(&mut bytes).unwrap();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn credentials_are_opaque_short_lived_and_verifiable() {
        let secret = test_secret();
        let service = test_service(Some(secret.clone()), 3_600, 4);
        let credentials = service
            .issue_turn_credentials(
                "alice@example.test",
                "192.0.2.10".parse().unwrap(),
                Instant::now(),
                1_700_000_000,
            )
            .unwrap();
        assert!(credentials.username.starts_with("1700003600:"));
        assert!(!credentials.username.contains("alice"));
        assert_eq!(credentials.expires, "2023-11-14T23:13:20Z");

        let mut hmac = Hmac::<Sha1>::new_from_slice(secret.as_bytes()).unwrap();
        hmac.update(credentials.username.as_bytes());
        assert_eq!(
            credentials.password.as_str(),
            base64::engine::general_purpose::STANDARD.encode(hmac.finalize().into_bytes())
        );
    }

    #[test]
    fn missing_secret_and_timestamp_overflow_fail_closed() {
        let ip = "192.0.2.10".parse().unwrap();
        let now = Instant::now();
        assert_eq!(
            test_service(None, 3_600, 4).issue_turn_credentials("alice@example.test", ip, now, 1),
            Err(CredentialIssueError::NotConfigured)
        );
        assert_eq!(
            test_service(Some(test_secret()), 1, 4).issue_turn_credentials(
                "alice@example.test",
                ip,
                now,
                u64::MAX
            ),
            Err(CredentialIssueError::TimestampOverflow)
        );
    }

    #[test]
    fn account_and_ip_rate_windows_are_bounded_and_recover() {
        let service = test_service(Some("a sufficiently long secret".to_owned()), 60, 2);
        let start = Instant::now();
        let ip = "192.0.2.10".parse().unwrap();
        assert!(service
            .issue_turn_credentials("alice@example.test", ip, start, 1)
            .is_ok());
        assert!(service
            .issue_turn_credentials("alice@example.test", ip, start + Duration::from_secs(1), 2)
            .is_ok());
        assert_eq!(
            service.issue_turn_credentials(
                "alice@example.test",
                ip,
                start + Duration::from_secs(59),
                3
            ),
            Err(CredentialIssueError::RateLimited)
        );
        assert!(service
            .issue_turn_credentials(
                "alice@example.test",
                ip,
                start + Duration::from_secs(60),
                61
            )
            .is_ok());
    }

    #[test]
    fn the_ip_rate_window_counts_one_ipv6_prefix_as_one_client() {
        let service = test_service(Some("a sufficiently long secret".to_owned()), 60, 2);
        let start = Instant::now();
        let addresses: [std::net::IpAddr; 3] = [
            "2001:db8:1:2::5".parse().unwrap(),
            "2001:db8:1:2::6".parse().unwrap(),
            "2001:db8:1:2:ffff::1".parse().unwrap(),
        ];
        for (index, (account, ip)) in ["a@example.test", "b@example.test"]
            .into_iter()
            .zip(addresses)
            .enumerate()
        {
            assert!(service
                .issue_turn_credentials(account, ip, start, index as u64 + 1)
                .is_ok());
        }
        assert_eq!(
            service.issue_turn_credentials("c@example.test", addresses[2], start, 3),
            Err(CredentialIssueError::RateLimited)
        );
        assert!(service
            .issue_turn_credentials(
                "c@example.test",
                "2001:db8:1:3::1".parse().unwrap(),
                start,
                4
            )
            .is_ok());
    }

    #[test]
    fn concurrent_new_rate_keys_cannot_cross_the_hard_capacity() {
        const KEY_CAPACITY: usize = 8;
        const CONTENDERS: usize = 64;
        let service = ExtDiscoService::new_with_rate_key_limit(
            "example.test".to_owned(),
            None,
            None,
            None,
            60,
            1,
            KEY_CAPACITY,
        );
        let barrier = Arc::new(std::sync::Barrier::new(CONTENDERS));
        let now = Instant::now();
        let threads = (0..CONTENDERS)
            .map(|index| {
                let service = service.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    service.rate_window_allows(&format!("actor:{index}"), 1, now)
                })
            })
            .collect::<Vec<_>>();
        let admitted = threads
            .into_iter()
            .map(|thread| thread.join().expect("rate-key contender panicked"))
            .filter(|admitted| *admitted)
            .count();

        assert_eq!(admitted, KEY_CAPACITY);
        assert_eq!(service.inner.rate_windows.len(), KEY_CAPACITY);
    }
}

#[cfg(test)]
mod operation_tests;
