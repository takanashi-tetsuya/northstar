use super::*;

impl MucLiveAudienceRepository for Repository {
    async fn admit_live_discussion(&self, command: &MucDiscussion) -> Result<DiscussionCommit> {
        let outcome = self.admit_discussion(command).await?;
        Ok(DiscussionCommit {
            outcome,
            audience: None,
        })
    }

    async fn commit_live_retraction(
        &self,
        mutation: MucRetractionMutation<'_>,
    ) -> Result<RetractionCommit> {
        assert_eq!(
            (mutation.room_id, mutation.target_id),
            (ROOM_ID, MESSAGE_ID)
        );
        assert_eq!(
            (mutation.sender_jid, mutation.nick, mutation.actor_scope),
            (SENDER, "Alice", "alice@local.test")
        );
        assert_eq!(mutation.expected_stanza, input(false, true).1);
        assert_eq!(mutation.kind, MucRetractionKind::Author);
        assert_eq!(mutation.authority.expected_room_epoch, ROOM_EPOCH);
        self.0
            .record(Event::Retraction(mutation.action_stanza.to_owned()));
        let outcome = MucRetractionOutcome::Applied;
        Ok(RetractionCommit {
            outcome,
            audience: None,
        })
    }
}
