use super::*;
use northstar_pubsub_application::is_pubsub_mutation_busy;

/// A statement that the database ended with one SQLSTATE.
#[derive(Debug)]
struct Ended(&'static str);

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Ended {}

impl sqlx::error::DatabaseError for Ended {
    fn message(&self) -> &str {
        self.0
    }
    fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
        Some(self.0.into())
    }
    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }
}

#[test]
fn a_lock_timeout_a_cancelled_statement_and_a_deadlock_are_retryable() {
    for (code, busy) in [
        ("55P03", true),
        ("57014", true),
        ("40P01", true),
        ("23505", false),
    ] {
        let error = map_database_busy(sqlx::Error::Database(Box::new(Ended(code))).into());
        assert_eq!(is_pubsub_mutation_busy(&error), busy, "{code}");
    }
}

#[test]
fn database_pressure_is_retryable_without_hiding_other_failures() {
    for error in [
        anyhow::Error::from(sqlx::Error::PoolTimedOut),
        anyhow::Error::from(northstar_pubsub_postgres::PubSubMutationBusy),
    ] {
        assert!(is_pubsub_mutation_busy(&map_database_busy(error)));
    }
    let closed = map_database_busy(sqlx::Error::PoolClosed.into());
    assert!(!is_pubsub_mutation_busy(&closed));
    assert!(closed.downcast_ref::<sqlx::Error>().is_some());
    let integrity = map_database_busy(anyhow::anyhow!("stored audience is corrupt"));
    assert!(!is_pubsub_mutation_busy(&integrity));
    assert_eq!(integrity.to_string(), "stored audience is corrupt");
}
