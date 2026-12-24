//! Asks the authoritative server to verify a peer's dialback key (XEP-0220 section 2.3).

use crate::host::S2sHost;
use northstar_xml_builder::XmlElement;
use std::net::IpAddr;
use tokio::io::AsyncWriteExt;

use super::*;

/// Discovery, connection and answer together. Whoever opened the stream chose
/// the domain, and with it the name servers and hosts that this server asks.
const VERIFICATION_DEADLINE: Duration = Duration::from_secs(30);
const VERIFICATION_ENDPOINTS_PER_METHOD: usize = 3;

/// A verification that ended before the authoritative server answered.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
enum VerificationFailure {
    #[error("too many concurrent dialback verifications")]
    Capacity,
    #[error("dialback verification exceeded its total deadline")]
    Deadline,
}

/// The dialback error that a peer receives for a failed verification. Each of
/// them tells a peer to try again later: none is a verdict on its key.
pub fn verification_error_condition(error: &anyhow::Error) -> &'static str {
    match error.downcast_ref::<VerificationFailure>() {
        Some(VerificationFailure::Capacity) => "resource-constraint",
        Some(VerificationFailure::Deadline) => "remote-server-timeout",
        None if error.is::<NoSuchDomain>() => "remote-server-not-found",
        None => "remote-connection-failed",
    }
}

/// `client` is the address of the stream that asked for the verification.
pub async fn verify_remote<H: S2sHost>(
    state: Arc<H>,
    client: IpAddr,
    originating_domain: &str,
    receiving_domain: &str,
    stream_id: &str,
    supplied_key: &str,
) -> Result<DialbackOutcome> {
    if !northstar_federation_core::is_valid_dialback_key(supplied_key) {
        return Ok(DialbackOutcome::Invalid);
    }
    let originating_domain =
        prepare_domainpart(originating_domain).context("invalid dialback originating domain")?;
    let receiving_domain =
        prepare_domainpart(receiving_domain).context("invalid dialback receiving domain")?;
    let permit = state
        .s2s_admission()
        .try_admit_verification(client)
        .ok_or(VerificationFailure::Capacity)?;
    let _connection_permit = state
        .s2s_admission()
        .try_acquire_connection()
        .context(VerificationFailure::Capacity)?;
    let deadline = tokio::time::Instant::now() + VERIFICATION_DEADLINE;
    let (mut stream, response) = tokio::time::timeout_at(
        deadline,
        ask_authoritative_server(
            state.as_ref(),
            &originating_domain,
            &receiving_domain,
            stream_id,
            supplied_key,
        ),
    )
    .await
    .context(VerificationFailure::Deadline)??;
    drop(permit);
    // RFC 6120 section 4.4: close the one-shot verification stream instead of
    // dropping the connection. Best effort: the verdict is already read.
    let _ = tokio::time::timeout_at(deadline, async {
        write_xml(&mut stream, &XmlElement::new("stream:stream").close()).await?;
        stream.shutdown().await.map_err(anyhow::Error::from)
    })
    .await;
    parse_verify_response(&response, &originating_domain, &receiving_domain, stream_id)
}

async fn ask_authoritative_server<H: S2sHost>(
    state: &H,
    originating_domain: &str,
    receiving_domain: &str,
    stream_id: &str,
    supplied_key: &str,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, String)> {
    let (mut stream, opening, _features, mut input, _peer_certificates, _tls_generation) =
        connect_secure_stream_from(
            state,
            receiving_domain,
            originating_domain,
            VERIFICATION_ENDPOINTS_PER_METHOD,
        )
        .await?;
    if stream_attribute(&opening, "from")
        .is_none_or(|domain| !same_s2s_domain(&domain, originating_domain))
        || stream_attribute(&opening, "to")
            .is_none_or(|domain| !same_s2s_domain(&domain, receiving_domain))
    {
        anyhow::bail!("authoritative dialback endpoint returned an invalid stream identity");
    }
    write_xml(
        &mut stream,
        &verify_request(
            receiving_domain,
            originating_domain,
            stream_id,
            supplied_key,
        ),
    )
    .await?;
    let response = timed_read_frame(&mut stream, &mut input).await?;
    Ok((stream, response))
}
