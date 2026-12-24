//! Passkey sign-ins against the database: what an accepted assertion may
//! change in the stored credential, what strangers can do to an account's
//! ceremonies, and what a start tells about an account.

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{future::Future, time::Duration};

const PASSWORD: &str = "passkey sign-in fixture password";
const ORIGIN: &str = "https://chat.example.test";
const USER_PRESENT_AND_VERIFIED: u8 = 0x05;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;

async fn within_a_minute(test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("the test waited for a lock");
}

struct Fixture {
    pool: sqlx::PgPool,
    service: PasskeyService<PostgresPasskeyRepository>,
}

struct Account {
    id: Uuid,
    username: String,
    generation: i64,
    token: String,
}

impl Account {
    fn actor(&self) -> PasskeyActor<'_> {
        PasskeyActor {
            id: self.id,
            username: &self.username,
            auth_generation: self.generation,
            session_token: &self.token,
        }
    }
}

impl Fixture {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();
        crate::support::migrate(&pool).await.unwrap();
        let secret = Arc::new(Zeroizing::new(vec![0x5a; 32]));
        let service = PasskeyService::new(
            PostgresPasskeyRepository::new(pool.clone(), Arc::clone(&secret)),
            PasskeyConfig {
                enabled: true,
                decoy_secret: secret,
                public_url: ORIGIN.to_owned(),
                domain: "chat.example.test".to_owned(),
                fast_token_ttl_days: 1,
                fast_strong_reauth_max_days: 1,
                session_ttl_hours: 1,
            },
        );
        Self { pool, service }
    }

    async fn account(&self) -> Account {
        let username = format!("signin{}", &Uuid::new_v4().simple().to_string()[..10]);
        let user = northstar_auth_postgres::users::create_user(
            &self.pool,
            &username,
            PASSWORD,
            false,
            false,
            northstar_auth_core::MIN_SCRAM_ITERATIONS,
            false,
        )
        .await
        .unwrap();
        let token = northstar_auth_postgres::users::create_api_session(&self.pool, user.id, 1)
            .await
            .unwrap();
        Account {
            id: user.id,
            username,
            generation: user.auth_generation,
            token,
        }
    }

    async fn enroll(&self, account: &Account, authenticator: &Authenticator) -> Uuid {
        let start = self
            .service
            .register_start(account.actor(), PASSWORD, "Laptop".to_owned())
            .await
            .unwrap();
        let options = serde_json::to_value(&start.options).unwrap();
        let created = authenticator.create(options["publicKey"]["challenge"].as_str().unwrap());
        self.service
            .register_finish(
                account.actor(),
                start.challenge_id,
                serde_json::from_value(created).unwrap(),
            )
            .await
            .unwrap()
    }

    /// Start a sign-in and return its challenge id and the browser options.
    async fn start(&self, username: &str) -> (Uuid, Value) {
        let start = self
            .service
            .login_start(username, Uuid::new_v4())
            .await
            .unwrap();
        let options = serde_json::to_value(&start.options).unwrap();
        (start.challenge_id, options["publicKey"].clone())
    }

    async fn finish(&self, challenge: Uuid, assertion: Value) -> Result<(), PasskeyError> {
        self.service
            .login_finish(challenge, serde_json::from_value(assertion).unwrap())
            .await
            .map(drop)
    }

    async fn stored_credential(&self, id: Uuid) -> (Value, i64) {
        sqlx::query_as("SELECT credential,sign_count FROM webauthn_credentials WHERE id=$1")
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn challenges(&self, account: &Account, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM webauthn_challenges WHERE user_id=$1 AND kind=$2")
            .bind(account.id)
            .bind(kind)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Issue a challenge as the runtime login can, with any stored state.
    async fn challenge(&self, account: &Account, kind: &str, state: &Value) -> ChallengeIssue {
        challenge(
            &self.pool,
            account.id,
            account.generation,
            kind,
            (kind == "register").then_some(account.token.as_str()),
            &snapshot(&self.pool, account.id).await,
            state,
        )
        .await
        .unwrap()
    }
}

/// A software authenticator with one ES256 key.
struct Authenticator {
    key: EcdsaKeyPair,
    id: Vec<u8>,
}

impl Authenticator {
    fn new() -> Self {
        let random = ring::rand::SystemRandom::new();
        let generated =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, generated.as_ref(), &random)
                .unwrap();
        let id = Sha256::digest(key.public_key().as_ref()).to_vec();
        Self { key, id }
    }

    fn data(flags: u8, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(b"chat.example.test").to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"type":kind,"challenge":challenge,"origin":ORIGIN,"crossOrigin":false}),
        )
        .unwrap()
    }

    fn create(&self, challenge: &str) -> Value {
        let public = self.key.public_key().as_ref();
        let mut data = Self::data(USER_PRESENT_AND_VERIFIED | 0x40, 0);
        data.extend_from_slice(&[0; 16]);
        data.extend_from_slice(&u16::try_from(self.id.len()).unwrap().to_be_bytes());
        data.extend_from_slice(&self.id);
        // COSE EC2 / ES256 public key.
        data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend_from_slice(&public[1..33]);
        data.extend_from_slice(&[0x22, 0x58, 0x20]);
        data.extend_from_slice(&public[33..65]);
        // CBOR {"fmt":"none","authData":data,"attStmt":{}}.
        let mut attestation = b"\xa3\x63fmt\x64none\x68authData\x58".to_vec();
        attestation.push(u8::try_from(data.len()).unwrap());
        attestation.extend_from_slice(&data);
        attestation.extend_from_slice(b"\x67attStmt\xa0");
        let id = URL_SAFE_NO_PAD.encode(&self.id);
        json!({"id":id,"rawId":id,"type":"public-key","extensions":{},"response":{
            "attestationObject":URL_SAFE_NO_PAD.encode(attestation),
            "clientDataJSON":URL_SAFE_NO_PAD.encode(Self::client_data("webauthn.create",challenge)),
            "transports":["internal"]}})
    }

    fn sign(&self, id: &[u8], challenge: &Value, flags: u8, counter: u32) -> Value {
        let data = Self::data(flags, counter);
        let client = Self::client_data("webauthn.get", challenge.as_str().unwrap());
        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let signature = self
            .key
            .sign(&ring::rand::SystemRandom::new(), &signed)
            .unwrap();
        let id = URL_SAFE_NO_PAD.encode(id);
        json!({"id":id,"rawId":id,"type":"public-key","extensions":{},"response":{
            "authenticatorData":URL_SAFE_NO_PAD.encode(data),
            "clientDataJSON":URL_SAFE_NO_PAD.encode(client),
            "signature":URL_SAFE_NO_PAD.encode(signature.as_ref()),"userHandle":null}})
    }

    /// The public key in the form of a stored credential.
    fn coordinates(&self) -> (String, String) {
        let public = self.key.public_key().as_ref();
        (
            URL_SAFE_NO_PAD.encode(&public[1..33]),
            URL_SAFE_NO_PAD.encode(&public[33..65]),
        )
    }
}

fn changed(credential: &Value, field: &str, value: Value) -> Value {
    let mut credential = credential.clone();
    *credential
        .pointer_mut(field)
        .unwrap_or_else(|| panic!("a stored credential has {field}")) = value;
    credential
}

fn with_key_of(credential: &Value, authenticator: &Authenticator) -> Value {
    let (x, y) = authenticator.coordinates();
    let credential = changed(credential, "/cred/cred/key/EC_EC2/x", x.into());
    changed(&credential, "/cred/cred/key/EC_EC2/y", y.into())
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_sign_in_changes_only_the_counter_and_backup_flags_of_its_passkey() {
    within_a_minute(async {
        let fixture = Fixture::new().await;
        let account = fixture.account().await;
        let owner = Authenticator::new();
        let id = fixture.enroll(&account, &owner).await;
        let (mut expected, _) = fixture.stored_credential(id).await;

        // Every change that the library makes after an assertion: the
        // passkey becomes eligible for backup, is backed up, starts to
        // count, and is no longer backed up.
        let eligible = USER_PRESENT_AND_VERIFIED | BACKUP_ELIGIBLE;
        for (flags, counter) in [
            (USER_PRESENT_AND_VERIFIED, 0),
            (eligible, 0),
            (eligible | BACKED_UP, 0),
            (eligible | BACKED_UP, 3),
            (eligible, 4),
        ] {
            let (challenge, options) = fixture.start(&account.username).await;
            let assertion = owner.sign(&owner.id, &options["challenge"], flags, counter);
            fixture.finish(challenge, assertion).await.unwrap();
            expected["cred"]["counter"] = counter.into();
            expected["cred"]["backup_eligible"] = (flags & BACKUP_ELIGIBLE != 0).into();
            expected["cred"]["backup_state"] = (flags & BACKED_UP != 0).into();
            assert_eq!(
                fixture.stored_credential(id).await,
                (expected.clone(), i64::from(counter))
            );
        }

        // Runtime SQL that passes anything else.
        let revision = credentials(&fixture.pool, account.id).await.unwrap()[0].revision;
        let next = changed(&expected, "/cred/counter", 5.into());
        let attacker = Authenticator::new();
        let mut enlarged = next.clone();
        enlarged["cred"]["unknown"] = Value::Null;
        for refused in [
            with_key_of(&next, &attacker),
            changed(&next, "/cred/cred_id", "AAAA".into()),
            changed(&next, "/cred/cred/type_", "ES384".into()),
            changed(&next, "/cred/registration_policy", "discouraged".into()),
            changed(&next, "/cred/user_verified", false.into()),
            changed(&next, "/cred/counter", 6.into()),
            changed(&next, "/cred/backup_eligible", false.into()),
            changed(&next, "/cred/backup_state", "true".into()),
            enlarged,
            json!({}),
            json!({"cred":null}),
        ] {
            let mut tx = fixture.pool.begin().await.unwrap();
            assert!(
                !accept(
                    &mut tx,
                    account.id,
                    account.generation,
                    id,
                    revision,
                    &refused,
                    5
                )
                .await
                .unwrap(),
                "{refused}"
            );
            tx.commit().await.unwrap();
        }
        assert_eq!(fixture.stored_credential(id).await, (expected.clone(), 4));

        // Runtime SQL can also store any state for a challenge. The key of
        // an attacker signs in neither next to the registered credential nor
        // in its place; the registered key does.
        let (challenge, _) = fixture.start(&account.username).await;
        let state: Value = sqlx::query_scalar("SELECT state FROM webauthn_challenges WHERE id=$1")
            .bind(challenge)
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
        let verified = "/state/ast/credentials/0";
        let listed = "/credentials/0/passkey";
        let forged = with_key_of(&expected, &attacker);
        let beside = changed(&state, verified, forged["cred"].clone());
        let replaced = changed(&beside, listed, forged);
        for (state, signer, accepted) in [
            (&beside, &attacker, false),
            (&replaced, &attacker, false),
            (&beside, &owner, true),
        ] {
            let challenge = issued(fixture.challenge(&account, "login", state).await);
            let assertion =
                signer.sign(&owner.id, &state["state"]["ast"]["challenge"], eligible, 5);
            let outcome = fixture.finish(challenge, assertion).await;
            if accepted {
                outcome.unwrap();
            } else {
                assert!(matches!(outcome, Err(PasskeyError::Unauthorized)));
            }
        }
        fixture.pool.close().await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn strangers_neither_block_nor_replace_the_ceremonies_of_an_account() {
    within_a_minute(async {
        let fixture = Fixture::new().await;
        let account = fixture.account().await;
        let session = northstar_auth_core::token_hash(&account.token);
        let state = json!({"fixture":"challenge limits"});
        let adding = issued(fixture.challenge(&account, "register", &state).await);

        // The owner's sign-in stays among the newest 128.
        let owner = issued(fixture.challenge(&account, "login", &state).await);
        for _ in 0..127 {
            issued(fixture.challenge(&account, "login", &state).await);
        }
        assert_eq!(fixture.challenges(&account, "login").await, 128);
        assert!(consume(&fixture.pool, owner, "login", None)
            .await
            .unwrap()
            .is_some());

        // Beyond that the oldest one is replaced and the new one issued.
        let oldest = issued(fixture.challenge(&account, "login", &state).await);
        for _ in 0..128 {
            issued(fixture.challenge(&account, "login", &state).await);
        }
        assert_eq!(fixture.challenges(&account, "login").await, 128);
        assert!(consume(&fixture.pool, oldest, "login", None)
            .await
            .unwrap()
            .is_none());

        // None of these sign-ins counts against adding a passkey.
        for _ in 0..3 {
            issued(fixture.challenge(&account, "register", &state).await);
        }
        assert_eq!(
            fixture.challenge(&account, "register", &state).await,
            ChallengeIssue::Refused
        );
        assert!(consume(&fixture.pool, adding, "register", Some(&session))
            .await
            .unwrap()
            .is_some());

        // A start in progress refuses no other one.
        let mut stranger = fixture.pool.begin().await.unwrap();
        sqlx::query("SELECT northstar_passkey_challenge($1,$2,'login',NULL,$3)")
            .bind(account.id)
            .bind(account.generation)
            .bind(&state)
            .execute(&mut *stranger)
            .await
            .unwrap();
        issued(fixture.challenge(&account, "login", &state).await);
        issued(fixture.challenge(&account, "register", &state).await);
        stranger.commit().await.unwrap();

        // Nor do sign-ins of other accounts at the limit of the deployment.
        let other = fixture.account().await;
        sqlx::query(
            "INSERT INTO webauthn_challenges(user_id,auth_generation,kind,state,expires_at)
             SELECT $1,$2,'login','{}',clock_timestamp()+INTERVAL '1 minute'
               FROM generate_series(1,4096)",
        )
        .bind(other.id)
        .bind(other.generation)
        .execute(&fixture.pool)
        .await
        .unwrap();
        let newest = issued(fixture.challenge(&account, "login", &state).await);
        let live: i64 =
            sqlx::query_scalar("SELECT count(*) FROM webauthn_challenges WHERE kind='login'")
                .fetch_one(&fixture.pool)
                .await
                .unwrap();
        assert!(live <= 4096, "{live}");
        assert!(consume(&fixture.pool, newest, "login", None)
            .await
            .unwrap()
            .is_some());
        sqlx::query("DELETE FROM webauthn_challenges WHERE user_id=ANY($1)")
            .bind(vec![account.id, other.id])
            .execute(&fixture.pool)
            .await
            .unwrap();
        fixture.pool.close().await;
    })
    .await;
}

/// The options without what differs between two starts of one account: the
/// challenge, and the ids and number of the credentials.
fn form(options: &Value) -> Value {
    let mut form = options.clone();
    let challenge = URL_SAFE_NO_PAD
        .decode(options["challenge"].as_str().unwrap())
        .unwrap();
    form["challenge"] = challenge.len().into();
    let mut credentials = options["allowCredentials"].as_array().unwrap().clone();
    for credential in &mut credentials {
        assert!(credential["id"].is_string());
        credential["id"] = Value::Null;
    }
    credentials.dedup();
    form["allowCredentials"] = credentials.into();
    form
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_start_answers_alike_for_accounts_with_and_without_passkeys() {
    within_a_minute(async {
        let fixture = Fixture::new().await;
        let with_passkey = fixture.account().await;
        let authenticator = Authenticator::new();
        fixture.enroll(&with_passkey, &authenticator).await;
        let (_, real) = fixture.start(&with_passkey.username).await;
        assert_eq!(
            real["allowCredentials"][0]["id"],
            URL_SAFE_NO_PAD.encode(&authenticator.id)
        );

        let without_passkey = fixture.account().await;
        let disabled = fixture.account().await;
        fixture.enroll(&disabled, &Authenticator::new()).await;
        sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
            .bind(disabled.id)
            .execute(&fixture.pool)
            .await
            .unwrap();
        let mut seen = vec![real["allowCredentials"].clone()];
        for username in [
            &without_passkey.username,
            &disabled.username,
            &format!("nobody{}", &Uuid::new_v4().simple().to_string()[..10]),
        ] {
            let (challenge, options) = fixture.start(username).await;
            assert_eq!(form(&options), form(&real), "{username}");
            assert_eq!(challenge.get_version_num(), 4);
            // The same credentials for every start and spelling of the name,
            // and others for another name.
            let (again, repeated) = fixture.start(&username.to_uppercase()).await;
            assert_ne!(again, challenge);
            assert_ne!(repeated["challenge"], options["challenge"]);
            assert_eq!(repeated["allowCredentials"], options["allowCredentials"]);
            assert!(!seen.contains(&options["allowCredentials"]));
            seen.push(options["allowCredentials"].clone());

            let named = options["allowCredentials"][0]["id"].as_str().unwrap();
            let id = URL_SAFE_NO_PAD.decode(named).unwrap();
            let assertion =
                authenticator.sign(&id, &options["challenge"], USER_PRESENT_AND_VERIFIED, 1);
            assert!(matches!(
                fixture.finish(challenge, assertion).await,
                Err(PasskeyError::Unauthorized)
            ));
        }
        assert_eq!(fixture.challenges(&without_passkey, "login").await, 0);
        fixture.pool.close().await;
    })
    .await;
}
