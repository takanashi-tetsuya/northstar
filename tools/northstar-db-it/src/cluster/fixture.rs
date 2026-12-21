//! Two claimed process instances of one domain over one isolated schema, the
//! real cluster admission bound to the message adapters, and an observer that
//! records which side of `COMMIT` the repository reached.

use futures::future::BoxFuture;
use northstar_abuse_policy::admission_execution::Correlation;
use northstar_auth_postgres::users::{create_user, User};
use northstar_cluster::ClusterAdmission;
use northstar_message_application::direct_commit::{
    DirectCommitObserver, ExecutionOutcome, PreparedCommit, Receipt, Rejected, TransactionOutcome,
};
use northstar_message_application::messaging::{ArchiveCandidate, ArchiveDirection, ArchiveWrite};
use northstar_message_core::{
    ActorGenerationFence, DirectMessagePolicy, DirectPersonalMessageAdmission,
    DirectPostCommitMode, DirectSpoolEligibility, IdentityAuthority, LocalDelivery,
    MessageIdentity, PersonalMessageDestination, ValidatedPersonalMessage,
};
use northstar_message_postgres::direct_cluster::{DirectCommitCluster, DirectCommitPermit};
use northstar_security::cluster_keys::{ClusterKeyDeploymentIdentity, ClusterReadinessAuthority};
use northstar_workflows::message_repository::PostgresMessageRepository;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Postgres, Transaction};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

pub(super) const DOMAIN: &str = "local.test";
pub(super) const FROM: &str = "alice@local.test/Phone";
pub(super) const TO: &str = "bob@local.test";

pub(super) struct Schema {
    pub(super) admin: PgPool,
    pub(super) pool: PgPool,
    pub(super) name: String,
}

fn search_path_pool(options: PgPoolOptions, schema: &str) -> PgPoolOptions {
    let statement = format!("SET search_path TO {schema}");
    options.after_connect(move |connection, _| {
        let statement = statement.clone();
        Box::pin(async move {
            sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                .execute(connection)
                .await?;
            Ok(())
        })
    })
}

fn database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database")
}

impl Schema {
    pub(super) async fn create(topic: &str) -> Self {
        let url = database_url();
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(60))
            .connect(&url)
            .await
            .unwrap();
        let name = format!("{topic}_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
            .execute(&admin)
            .await
            .unwrap();
        eprintln!("isolated_schema_created={name}");
        let pool = search_path_pool(PgPoolOptions::new().max_connections(8), &name)
            .acquire_timeout(Duration::from_secs(60))
            .connect(&url)
            .await
            .unwrap();
        crate::support::migrate(&pool).await.unwrap();
        crate::support::hosted_domain(&pool, DOMAIN).await;
        Self { admin, pool, name }
    }

    /// A one-connection pool of this schema whose backends carry
    /// `application_name`, optionally through a proxy (plaintext).
    pub(super) async fn pool_via(
        &self,
        application_name: &str,
        proxy: Option<std::net::SocketAddr>,
    ) -> PgPool {
        let mut options = PgConnectOptions::from_str(&database_url())
            .unwrap()
            .application_name(application_name);
        if let Some(proxy) = proxy {
            options = options
                .host(&proxy.ip().to_string())
                .port(proxy.port())
                .ssl_mode(PgSslMode::Disable);
        }
        search_path_pool(PgPoolOptions::new().max_connections(1), &self.name)
            .acquire_timeout(Duration::from_secs(30))
            .connect_with(options)
            .await
            .unwrap()
    }

    /// The database's own address, for a proxy in front of it.
    pub(super) fn upstream() -> std::net::SocketAddr {
        let options = PgConnectOptions::from_str(&database_url()).unwrap();
        let host = match options.get_host() {
            "localhost" => "127.0.0.1",
            host => host,
        };
        format!("{host}:{}", options.get_port()).parse().unwrap()
    }

    pub(super) async fn drop(self) {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {} CASCADE",
            self.name
        )))
        .execute(&self.admin)
        .await
        .unwrap();
    }
}

/// Reconcile the key deployment and claim the instance of `node_id`, as the
/// startup authority does; the returned authority is what admission fences.
pub(super) async fn claim_node(pool: &PgPool, node_id: &str) -> ClusterReadinessAuthority {
    use northstar_session_postgres::cluster_keys::{
        claim_cluster_node_instance, reconcile_cluster_key_deployment_before_instance_claim,
    };
    let key_identity = ClusterKeyDeploymentIdentity {
        xmpp_domain: DOMAIN.into(),
        node_id: node_id.into(),
        epoch: 1,
        current_key_id: "AAAAAAAAAAAAAAAA".into(),
        current_public_key_sha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        previous_key_id: None,
        previous_public_key_sha256: None,
        staged_next_key_id: None,
        staged_next_public_key_sha256: None,
    };
    reconcile_cluster_key_deployment_before_instance_claim(pool, &key_identity)
        .await
        .unwrap();
    let instance_uuid = Uuid::new_v4();
    let instance = claim_cluster_node_instance(
        pool,
        DOMAIN,
        node_id,
        instance_uuid,
        &key_identity.current_key_id,
        key_identity.epoch,
        Duration::from_secs(90),
    )
    .await
    .unwrap();
    ClusterReadinessAuthority {
        signing_key_id: key_identity.current_key_id.clone(),
        signing_key_epoch: key_identity.epoch,
        key_identity,
        instance_node_id: node_id.into(),
        instance_uuid,
        instance_epoch: instance.instance_epoch,
    }
}

/// The composition root's binding (src/node/adapters/cluster_direct_commit.rs)
/// of the cluster admission to the message adapters' port.
pub(super) struct RealCluster(pub(super) ClusterAdmission);

struct RealTurn(northstar_cluster::DirectCommitTurn);

impl DirectCommitPermit for RealTurn {
    fn admitted_mode(&self) -> DirectPostCommitMode {
        self.0.admitted_mode()
    }

    fn finish(self: Box<Self>) -> DirectPostCommitMode {
        let Self(turn) = *self;
        turn.finish()
    }
}

impl DirectCommitCluster for RealCluster {
    fn is_enabled(&self) -> bool {
        self.0.is_enabled()
    }

    fn direct_mode(&self) -> DirectPostCommitMode {
        self.0.direct_mode()
    }

    fn check_direct_eligibility(
        &self,
        eligibility: DirectSpoolEligibility,
    ) -> anyhow::Result<Option<&ClusterReadinessAuthority>> {
        self.0.check_direct_eligibility(eligibility)
    }

    fn begin_direct_commit_turn(
        &self,
        eligibility: DirectSpoolEligibility,
    ) -> anyhow::Result<(
        Box<dyn DirectCommitPermit>,
        Option<&ClusterReadinessAuthority>,
    )> {
        let (turn, authority) = self.0.begin_direct_commit_turn(eligibility)?;
        Ok((Box::new(RealTurn(turn)), authority))
    }

    fn fence_authority<'a>(
        &'a self,
        transaction: &'a mut Transaction<'_, Postgres>,
        authority: &'a ClusterReadinessAuthority,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(
            northstar_session_postgres::cluster_keys::fence_direct_message_authority_in_transaction(
                transaction,
                authority,
            ),
        )
    }
}

pub(super) fn repository(pool: &PgPool, admission: ClusterAdmission) -> PostgresMessageRepository {
    PostgresMessageRepository::new(
        pool.clone(),
        northstar_abuse_application::guard::test_personal_message_content_keyring(),
        DOMAIN,
        100,
        8_000_000,
        30,
    )
    .with_cluster_admission(RealCluster(admission))
}

pub(super) async fn user(pool: &PgPool, username: &str) -> User {
    create_user(
        pool,
        username,
        "Initial password for test!42",
        false,
        true,
        4096,
        false,
    )
    .await
    .unwrap()
}

/// Which side of `COMMIT` the repository reached, as the C2S workflow's
/// observer would record it.
#[derive(Default)]
pub(super) struct CommitWitness {
    prepared: Mutex<Option<PreparedCommit>>,
    received: Mutex<bool>,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum CommitKnowledge {
    NoCommitRequested,
    CommitCallEntered,
    ReceiptKnown,
}

impl CommitWitness {
    pub(super) fn knowledge(&self) -> CommitKnowledge {
        match (
            self.prepared.lock().unwrap().is_some(),
            *self.received.lock().unwrap(),
        ) {
            (false, _) => CommitKnowledge::NoCommitRequested,
            (true, false) => CommitKnowledge::CommitCallEntered,
            (true, true) => CommitKnowledge::ReceiptKnown,
        }
    }

    pub(super) fn admitted_mode(&self) -> Option<DirectPostCommitMode> {
        self.prepared
            .lock()
            .unwrap()
            .as_ref()
            .map(|prepared| prepared.admitted_mode)
    }

    pub(super) fn stored(&self) -> bool {
        matches!(
            self.prepared
                .lock()
                .unwrap()
                .as_ref()
                .map(|prepared| &prepared.outcome),
            Some(TransactionOutcome::Stored { .. })
        )
    }
}

impl DirectCommitObserver for CommitWitness {
    fn start(
        &self,
        _: &ValidatedPersonalMessage<'_>,
        _: DirectSpoolEligibility,
    ) -> Result<(), Rejected> {
        Ok(())
    }

    fn prepare(
        &self,
        outcome: TransactionOutcome,
        admitted_mode: DirectPostCommitMode,
    ) -> Result<PreparedCommit, Rejected> {
        let prepared = PreparedCommit {
            correlation: Correlation {
                operation: Uuid::nil(),
                effect: 1,
                generation: 0,
                attempt: 1,
            },
            outcome,
            admitted_mode,
        };
        *self.prepared.lock().unwrap() = Some(prepared.clone());
        Ok(prepared)
    }

    fn received(&self, _: PreparedCommit) -> Result<(), Rejected> {
        *self.received.lock().unwrap() = true;
        Ok(())
    }

    fn complete(
        &self,
        result: Option<DirectPersonalMessageAdmission>,
    ) -> Result<ExecutionOutcome, Rejected> {
        Ok(match (result, self.knowledge()) {
            (Some(result), _) => ExecutionOutcome::Completed(result),
            (None, CommitKnowledge::NoCommitRequested) => ExecutionOutcome::PreCommitFailure,
            (None, CommitKnowledge::CommitCallEntered) => ExecutionOutcome::Unknown,
            (None, CommitKnowledge::ReceiptKnown) => ExecutionOutcome::ReceiptPreserved(Receipt {
                prepared: self.prepared.lock().unwrap().clone().unwrap(),
            }),
        })
    }
}

/// One bare `chat` message from alice to bob, identified by `value`.
#[derive(Clone)]
pub(super) struct DirectMessage {
    pub(super) sender: Uuid,
    pub(super) sender_generation: i64,
    pub(super) recipient: Uuid,
    pub(super) delivery_id: Uuid,
    pub(super) value: String,
}

impl DirectMessage {
    pub(super) fn new(sender: &User, recipient: &User, value: &str) -> Self {
        Self {
            sender: sender.id,
            sender_generation: sender.auth_generation,
            recipient: recipient.id,
            delivery_id: Uuid::new_v4(),
            value: value.into(),
        }
    }

    pub(super) fn stanza(&self) -> String {
        format!(
            "<message from='{FROM}' to='{TO}' type='chat' id='{}'><body>hello</body></message>",
            self.value
        )
    }

    /// Commit through the observed C2S path; the outcome is the observer's.
    pub(super) async fn commit(
        &self,
        repository: PostgresMessageRepository,
        eligibility: DirectSpoolEligibility,
        witness: &CommitWitness,
    ) -> Result<DirectPersonalMessageAdmission, Option<ExecutionOutcome>> {
        let stanza = self.stanza();
        let fence = ActorGenerationFence {
            account_id: self.sender,
            auth_generation: self.sender_generation,
        };
        let archives = [ArchiveCandidate {
            direction: ArchiveDirection::Inbound,
            projection: ArchiveWrite {
                id: self.delivery_id,
                owner_id: self.recipient,
                peer_jid: FROM,
                stanza: &stanza,
                encrypted: false,
                stanza_id: None,
            },
        }];
        let request = ValidatedPersonalMessage {
            local_actor_id: Some(self.sender),
            local_actor_fence: Some(fence),
            policy: Some(DirectMessagePolicy {
                from: FROM,
                to: TO,
                sender: None,
                recipient_sessions: &[],
                remote_recipient_route: false,
            }),
            identity: Some(MessageIdentity {
                authority: IdentityAuthority::LocalOrigin,
                actor_scope_raw: "alice@local.test",
                actor_scope: "alice@local.test",
                target_scope: TO,
                value: &self.value,
                payload: &stanza,
            }),
            archives: &archives,
            destination: PersonalMessageDestination::Local(LocalDelivery {
                delivery_id: self.delivery_id,
                recipient_id: self.recipient,
                recipient_bare_jid: TO,
                sender_jid: FROM,
                stanza: &stanza,
                encrypted: false,
            }),
        };
        let application = northstar_message_application::MessageApplication::new(repository);
        application
            .commit_direct(&request, eligibility, Some(witness))
            .await
            .map_err(|error| match error {
                northstar_message_application::direct_commit::CommitError::Repository {
                    outcome,
                    ..
                } => outcome,
                other => panic!("direct commit was not attempted: {other:?}"),
            })
    }
}

/// Rows the message left in every durable projection of the recipient.
pub(super) async fn projections(pool: &PgPool, message: &DirectMessage) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM offline_messages WHERE id=$1),
                (SELECT count(*) FROM personal_message_admissions WHERE identity_value=$2),
                (SELECT count(*) FROM direct_spool_wake_outbox WHERE recipient_id=$3)",
    )
    .bind(message.delivery_id)
    .bind(&message.value)
    .bind(message.recipient)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The backend of a one-connection pool tagged `application_name`.
pub(super) async fn backend_of(pool: &PgPool, application_name: &str) -> i32 {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE application_name=$1 ORDER BY pid LIMIT 1",
            )
            .bind(application_name)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(pid) = pid {
                return pid;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("backend not found")
}

/// Wait until no backend tagged `application_name` remains.
pub(super) async fn backend_gone(pool: &PgPool, application_name: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let alive: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1)",
            )
            .bind(application_name)
            .fetch_one(pool)
            .await
            .unwrap();
            if !alive {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("backend did not end")
}
