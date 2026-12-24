use super::NoSuchDomain;
use crate::dns::resolve_federation_endpoints;
use crate::host::S2sHost;
use crate::test_host::{dns_server, DnsAnswer, TestHost, SRV};

async fn resolve(answer: impl Fn(&str, u16) -> DnsAnswer + Send + 'static) -> anyhow::Error {
    let host = TestHost::new(16, dns_server(answer).await);
    resolve_federation_endpoints(host.federation_dns_context(), "typo.test")
        .await
        .expect_err("no endpoint is published")
}

#[tokio::test(start_paused = true)]
async fn only_an_authoritative_answer_for_every_name_means_no_such_domain() {
    for soa in [true, false] {
        let error = resolve(move |_, _| DnsAnswer::NoSuchName { soa }).await;
        assert!(error.is::<NoSuchDomain>(), "soa={soa}: {error:#}");
    }

    let other = [
        ("failure", resolve(|_, _| DnsAnswer::ServerFailure).await),
        ("silence", resolve(|_, _| DnsAnswer::Silence).await),
        ("no records", resolve(|_, _| DnsAnswer::NoRecords).await),
        (
            "failure of the address lookup",
            resolve(|_, kind| match kind {
                SRV => DnsAnswer::NoSuchName { soa: true },
                _ => DnsAnswer::ServerFailure,
            })
            .await,
        ),
        (
            "failure of one SRV lookup",
            resolve(|name, _| {
                if name.starts_with("_xmpps-server.") {
                    DnsAnswer::ServerFailure
                } else {
                    DnsAnswer::NoSuchName { soa: true }
                }
            })
            .await,
        ),
        (
            "a domain without records",
            resolve(|_, kind| match kind {
                SRV => DnsAnswer::NoSuchName { soa: true },
                _ => DnsAnswer::NoRecords,
            })
            .await,
        ),
    ];
    for (case, error) in other {
        assert!(!error.is::<NoSuchDomain>(), "{case}: {error:#}");
    }
}
