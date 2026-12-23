use super::*;
use crate::password::{hash_password_with, new_session_token, new_session_token_with};
use crate::sasl::{SaslMechanism, SaslStep, ScramSha256Mechanism};
use crate::scram::{compute_scram_sha256, generate_scram_salt_with, MIN_SCRAM_ITERATIONS};
use std::sync::Mutex;

/// Yields consecutive byte values, wrapping at 256, from `start`.
struct Counting(Mutex<u8>);

impl Counting {
    fn from(start: u8) -> Self {
        Self(Mutex::new(start))
    }
}

impl CredentialEntropy for Counting {
    fn fill(&self, bytes: &mut [u8]) {
        let mut next = self.0.lock().unwrap();
        for byte in bytes {
            *byte = *next;
            *next = next.wrapping_add(1);
        }
    }
}

fn bytes(range: std::ops::Range<u8>) -> Vec<u8> {
    range.collect()
}

#[test]
fn alphanumeric_maps_accepted_bytes_and_rejects_the_biased_tail() {
    // 240..=247 map to '2'..='9'; 248..=255 are rejected; 0 and 1 map to
    // 'A' and 'B'.
    assert_eq!(alphanumeric(&Counting::from(240), 10), "23456789AB");
    let mut alphabet = String::from_utf8(ALPHANUMERIC.to_vec()).unwrap();
    alphabet.push_str("AB");
    assert_eq!(alphanumeric(&Counting::from(0), 64), alphabet);
}

#[test]
fn a_temporary_password_is_readable_and_satisfies_the_password_policy() {
    let password = temporary_password(&Counting::from(8));
    assert_eq!(password.as_str(), "89abc-defgh-jkmnp-qrstv");
    crate::password::validate_password(&password).unwrap();
    assert_ne!(
        temporary_password(&OsEntropy),
        temporary_password(&OsEntropy)
    );
}

#[test]
fn password_material_is_drawn_from_the_given_source() {
    let password = "correct horse battery staple";
    let hash = |start| {
        hash_password_with(
            &Counting::from(start),
            password,
            false,
            MIN_SCRAM_ITERATIONS,
            true,
        )
        .unwrap()
    };
    let credentials = hash(0);
    // The Argon2 salt takes the first 16 bytes, then each SCRAM family 32.
    assert_eq!(credentials.scram_salt, bytes(16..48));
    assert_eq!(credentials.scram_sha1_salt, Some(bytes(48..80)));
    assert!(crate::password::verify_password(&credentials.hash, password).unwrap());
    assert_eq!(hash(0).hash, credentials.hash);
    assert_ne!(hash(1).hash, credentials.hash);
    assert_eq!(
        generate_scram_salt_with(&Counting::from(16)),
        credentials.scram_salt
    );
}

#[test]
fn bearer_tokens_keep_their_format_for_every_source() {
    assert_eq!(
        new_session_token_with(&Counting::from(0)),
        alphanumeric(&Counting::from(0), 64)
    );
    let token = new_session_token();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_ne!(new_session_token(), token);
}

#[test]
fn random_uuids_are_version_4() {
    let id = random_uuid(&Counting::from(0));
    assert_eq!(id.get_version_num(), 4);
    assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
    assert_eq!(random_uuid(&Counting::from(0)), id);
}

#[test]
fn the_scram_server_nonce_comes_from_the_injected_source() {
    let salt = vec![7_u8; 32];
    let (stored_key, server_key) = compute_scram_sha256("secret", &salt, MIN_SCRAM_ITERATIONS);
    let mut mechanism =
        ScramSha256Mechanism::new("example.test".into()).with_nonce_entropy(&Counting::from(0));
    let initial = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "n,,n=alice,r=clientnonce",
    );
    assert!(matches!(
        mechanism.initial_response(&initial),
        SaslStep::NeedsCredentials(ref username) if username == "alice"
    ));
    let SaslStep::Challenge(server_first) =
        mechanism.provide_credentials(salt, MIN_SCRAM_ITERATIONS, stored_key, server_key)
    else {
        panic!("SCRAM did not produce a server-first challenge");
    };
    assert!(server_first.starts_with("r=clientnonceABCDEFGHIJKLMNOPQRSTUVWX,"));
}

#[test]
fn lifecycle_material_is_drawn_from_the_given_source_in_call_order() {
    let lifecycle = LifecycleEntropy::new(std::sync::Arc::new(Counting::from(0)));
    assert_eq!(lifecycle.account_id(), random_uuid(&Counting::from(0)));
    let invitation = lifecycle.invitation();
    assert_eq!(invitation.id, random_uuid(&Counting::from(16)));
    assert_eq!(invitation.token, alphanumeric(&Counting::from(32), 64));
    // The token took one 64-byte block, all of it below the rejection bound.
    assert_eq!(lifecycle.deletion_claim(), random_uuid(&Counting::from(96)));
}

#[test]
fn every_lifecycle_draw_takes_fresh_bytes() {
    let lifecycle = LifecycleEntropy::default();
    let (first, second) = (lifecycle.account_id(), lifecycle.account_id());
    assert_ne!(first, second);
    assert_eq!(first.get_version_num(), 4);
    assert_ne!(lifecycle.deletion_claim(), lifecycle.deletion_claim());
    let (left, right) = (lifecycle.invitation(), lifecycle.invitation());
    assert_ne!(left.id, right.id);
    assert_ne!(left.token, right.token);
    assert_eq!(left.token.len(), 64);
    assert!(left.token.bytes().all(|byte| byte.is_ascii_alphanumeric()));
}

#[test]
fn debug_output_never_shows_an_invitation_token() {
    let lifecycle = LifecycleEntropy::new(std::sync::Arc::new(Counting::from(0)));
    let invitation = lifecycle.invitation();
    let shown = format!("{invitation:?} {lifecycle:?}");
    assert!(!shown.contains(&invitation.token));
    assert!(shown.contains(&invitation.id.to_string()));
}

#[test]
fn issuance_material_is_drawn_from_the_given_source_in_call_order() {
    let issuance = IssuanceEntropy::new(std::sync::Arc::new(Counting::from(0)));
    let fast = issuance.fast_token();
    assert_eq!(fast.id, random_uuid(&Counting::from(0)));
    assert_eq!(fast.nonce.as_slice(), bytes(16..48));
    let session = issuance.api_session();
    assert_eq!(session.id, random_uuid(&Counting::from(48)));
    // The token took one 64-byte block, all of it below the rejection bound.
    assert_eq!(session.token, alphanumeric(&Counting::from(64), 64));
    assert_eq!(issuance.epoch_stage(), random_uuid(&Counting::from(128)));
}

#[test]
fn every_issuance_draw_takes_fresh_bytes() {
    let issuance = IssuanceEntropy::default();
    let (first, second) = (issuance.fast_token(), issuance.fast_token());
    assert_ne!(first.id, second.id);
    assert_ne!(*first.nonce, *second.nonce);
    assert_eq!(first.id.get_version_num(), 4);
    let (left, right) = (issuance.api_session(), issuance.api_session());
    assert_ne!(left.id, right.id);
    assert_ne!(left.token, right.token);
    assert_eq!(left.token.len(), 64);
    assert!(left.token.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_ne!(issuance.epoch_stage(), issuance.epoch_stage());
}

#[test]
fn debug_output_never_shows_an_issued_secret() {
    let issuance = IssuanceEntropy::new(std::sync::Arc::new(Counting::from(0)));
    let fast = issuance.fast_token();
    let session = issuance.api_session();
    let shown = format!("{fast:?} {session:?} {issuance:?}");
    assert!(!shown.contains(&session.token));
    assert!(!shown.contains("16, 17, 18"));
    assert!(shown.contains(&fast.id.to_string()));
    assert!(shown.contains(&session.id.to_string()));
}
