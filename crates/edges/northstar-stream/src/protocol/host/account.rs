use anyhow::Result;
use northstar_auth_application::account_teardown::FinalizeAccountDeletion;
use northstar_auth_application::authentication::Sasl2FastTokenPolicy;

/// Account services, registration policy, and account revocation.
pub trait SessionAccountHost: Send + Sync + 'static {
    /// The repository behind [`SessionAccountHost::account_service`].
    type AccountStore: northstar_auth_application::account::AccountRepository + 'static;
    /// The repository behind [`SessionAccountHost::authentication_service`].
    type AuthenticationStore: northstar_auth_application::authentication::AuthenticationRepository
        + 'static;
    /// The repository behind [`SessionAccountHost::challenge_issue_service`].
    type ChallengeStore: northstar_abuse_application::challenge::ChallengeIssueRepository + 'static;
    /// The repository behind [`SessionAccountHost::sasl_login_abuse_service`].
    type LoginAbuseStore: northstar_abuse_application::login::SaslLoginAbuseRepository + 'static;
    /// See `ServerNode::account_service`.
    fn account_service(
        &self,
    ) -> &northstar_auth_application::account::AccountService<Self::AccountStore>;
    /// See `ServerNode::authentication_service`.
    fn authentication_service(
        &self,
    ) -> &northstar_auth_application::authentication::AuthenticationService<Self::AuthenticationStore>;
    /// Effective XEP-0313 availability for inline Bind 2.
    fn mam_enabled(&self) -> bool;
    /// See `ServerNode::challenge_issue_service`.
    fn challenge_issue_service(
        &self,
    ) -> &northstar_abuse_application::challenge::ChallengeIssueService<Self::ChallengeStore>;
    /// This node's cached copy of the public-registration kill switch. It is
    /// a hint for forms, flow lists and feature advertisements only; another
    /// node may already have changed the setting (C9-09).
    fn registration_is_closed(&self) -> bool;
    /// The static dependency lock, the only registration veto a submission
    /// takes from this node. The repository reads the live setting.
    fn registration_is_locked(&self) -> bool;
    /// See `ServerNode::registration_requires_invitation`.
    fn registration_requires_invitation(&self) -> bool;
    /// See `ServerNode::sasl2_fast_token_policy`.
    fn sasl2_fast_token_policy(&self) -> Sasl2FastTokenPolicy;
    /// See `ServerNode::sasl_login_abuse_service`.
    fn sasl_login_abuse_service(
        &self,
    ) -> &northstar_abuse_application::login::SaslLoginAbuseService<Self::LoginAbuseStore>;
    /// Commits a XEP-0077 account deletion that the session's proof authorized.
    fn finalize_account_deletion(
        &self,
        user_id: uuid::Uuid,
    ) -> impl std::future::Future<Output = Result<FinalizeAccountDeletion>> + Send;
    /// Revoke the account's local routes and durable SM sessions below the
    /// committed authorization generation, then fence remote nodes at it
    /// over Redis, with the maintenance sweep as fallback while PostgreSQL
    /// remains available.
    /// Ask the authentication pool for a new stream credential for the live
    /// lease of exactly this connection, account and session key (migration
    /// 0240). `None` when it refused.
    fn issue_stream_credential(
        &self,
        connection_id: uuid::Uuid,
        user_id: uuid::Uuid,
        session_key: &str,
        auth_generation: i64,
    ) -> impl std::future::Future<
        Output = Result<Option<crate::protocol::stream_credential::StreamCredential>>,
    > + Send;
    fn teardown_account_before_generation(
        &self,
        user_id: uuid::Uuid,
        bare_account_jid: &str,
        auth_generation_exclusive: i64,
    ) -> impl std::future::Future<Output = ()> + Send;
}
