use super::*;

#[test]
fn a_bearer_digest_is_the_stored_token_hash() {
    let token = crate::new_session_token();
    let digest = BearerDigest::of(&token);
    assert_eq!(digest.as_bytes().as_slice(), crate::token_hash(&token));
    assert_eq!(
        BearerDigest::of(&token).as_bytes(),
        digest.as_bytes(),
        "the digest of one token never changes"
    );
    assert_ne!(BearerDigest::of("other").as_bytes(), digest.as_bytes());
}

#[test]
fn debug_output_never_shows_a_bearer_digest() {
    let digest = BearerDigest::of("secret-session-token");
    let shown = format!("{digest:?}");
    let hex: String = digest
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(shown, "BearerDigest(<redacted>)");
    assert!(!shown.contains(&hex[..8]));
}
