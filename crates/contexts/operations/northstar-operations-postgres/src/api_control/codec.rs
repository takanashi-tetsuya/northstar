//! Validation of idempotency requests and replay headers, and the sealed
//! replay envelope.
use super::*;

pub(super) fn validate_replay_headers(headers: &BTreeMap<String, String>) -> Result<()> {
    for (name, value) in headers {
        anyhow::ensure!(
            name == &name.to_ascii_lowercase()
                && ALLOWED_REPLAY_HEADERS.binary_search(&name.as_str()).is_ok(),
            "response header is not safe for idempotent replay"
        );
        anyhow::ensure!(
            value.len() <= 2048
                && !value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t'),
            "response header value is invalid"
        );
    }
    anyhow::ensure!(
        serde_json::to_vec(headers)?.len() <= MAX_REPLAY_HEADERS_BYTES,
        "replay headers exceed the database bound"
    );
    Ok(())
}

pub(super) fn encode_replay_envelope(
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<Vec<u8>> {
    validate_replay_headers(headers)?;
    let header_bytes = serde_json::to_vec(headers)?;
    let header_len = u32::try_from(header_bytes.len()).context("replay headers are too large")?;
    let mut envelope = Vec::with_capacity(4 + header_bytes.len() + body.len());
    envelope.extend_from_slice(&header_len.to_be_bytes());
    envelope.extend_from_slice(&header_bytes);
    envelope.extend_from_slice(body);
    Ok(envelope)
}

pub(super) fn decode_replay_envelope(
    envelope: &[u8],
) -> Result<(BTreeMap<String, String>, Vec<u8>)> {
    anyhow::ensure!(
        envelope.len() >= 4,
        "idempotency replay envelope is truncated"
    );
    let header_len = u32::from_be_bytes(
        envelope[..4]
            .try_into()
            .expect("four-byte slice has fixed length"),
    ) as usize;
    anyhow::ensure!(
        header_len <= MAX_REPLAY_HEADERS_BYTES && 4 + header_len <= envelope.len(),
        "idempotency replay header envelope is invalid"
    );
    let headers: BTreeMap<String, String> = serde_json::from_slice(&envelope[4..4 + header_len])?;
    validate_replay_headers(&headers)?;
    let body = envelope[4 + header_len..].to_vec();
    anyhow::ensure!(
        body.len() <= MAX_REPLAY_BODY_BYTES,
        "idempotency replay body exceeds the database bound"
    );
    Ok((headers, body))
}

pub(super) fn validate_request(request: &IdempotencyRequest<'_>) -> Result<()> {
    anyhow::ensure!(
        matches!(request.method, "POST" | "PUT" | "PATCH" | "DELETE"),
        "idempotency is only valid for mutation methods"
    );
    anyhow::ensure!(
        !request.route.is_empty()
            && request.route.len() <= 512
            && request.route.starts_with('/')
            && !request.route.contains('?')
            && !request.route.chars().any(char::is_control),
        "idempotency route must be a canonical path template"
    );
    anyhow::ensure!(
        !request.principal_scope.is_empty() && request.principal_scope.len() <= 1024,
        "idempotency principal scope is invalid"
    );
    anyhow::ensure!(
        !request.capacity_scope.is_empty() && request.capacity_scope.len() <= 1024,
        "idempotency capacity scope is invalid"
    );
    anyhow::ensure!(
        request.target_scope.len() <= 1024,
        "idempotency target scope is invalid"
    );
    anyhow::ensure!(
        (8..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&request.idempotency_key.len())
            && request
                .idempotency_key
                .bytes()
                .all(|byte| (0x21..=0x7e).contains(&byte)),
        "Idempotency-Key must contain 8 to 200 visible ASCII bytes"
    );
    anyhow::ensure!(
        (60..=86_400).contains(&request.ttl_seconds),
        "idempotency TTL must be between 60 and 86400 seconds"
    );
    anyhow::ensure!(
        (5..=300).contains(&request.lease_seconds),
        "idempotency lease must be between 5 and 300 seconds"
    );
    Ok(())
}

pub(super) fn replay_aad(
    record_id: Uuid,
    scope_hash: &[u8; 32],
    request_fingerprint: &[u8; 32],
    status: u16,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 32 + 32 + 2 + 33);
    aad.extend_from_slice(b"northstar/api-control/replay/v1\0");
    aad.extend_from_slice(record_id.as_bytes());
    aad.extend_from_slice(scope_hash);
    aad.extend_from_slice(request_fingerprint);
    aad.extend_from_slice(&status.to_be_bytes());
    aad
}

pub(super) fn seal_replay(
    key: &ApiControlKey,
    nonce: [u8; 12],
    aad: Vec<u8>,
    body: &mut Vec<u8>,
) -> Result<()> {
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key.replay_aead)
        .map(aead::LessSafeKey::new)
        .map_err(|_| anyhow::anyhow!("could not initialize replay AEAD"))?;
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        body,
    )
    .map_err(|_| anyhow::anyhow!("could not encrypt idempotency replay"))?;
    Ok(())
}

pub(super) fn open_replay(
    key: &ApiControlKey,
    nonce: [u8; 12],
    aad: Vec<u8>,
    body: &mut Vec<u8>,
) -> Result<()> {
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key.replay_aead)
        .map(aead::LessSafeKey::new)
        .map_err(|_| anyhow::anyhow!("could not initialize replay AEAD"))?;
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            body,
        )
        .map_err(|_| anyhow::anyhow!("idempotency replay authentication failed"))?;
    let plaintext_len = plaintext.len();
    body.truncate(plaintext_len);
    Ok(())
}
