//! Who may create PubSub nodes: users of other domains only when configured.

use super::*;
use northstar_pubsub_application::PubSubService;
use northstar_pubsub_xmpp::pubsub::{handle_request, PubSubHost, PubSubOwnerLimits, PubSubReply};
use northstar_workflows::pubsub_repository::{test_pubsub_service, PostgresPubSubRepository};
use northstar_xep_0060::{NS_DATA, NS_PUBSUB};
use roxmltree::Document;

const REMOTE: &str = "stranger@remote.invalid/pc";
const REMOTE_BARE: &str = "stranger@remote.invalid";
const LOCAL: &str = "neighbour@example.test/pc";

struct Host {
    service: PubSubService<PostgresPubSubRepository>,
    federated_creation: bool,
}

impl PubSubHost for Host {
    fn pubsub_local_domain(&self) -> &str {
        "example.test"
    }

    fn pubsub_server_name(&self) -> &str {
        "PubSub creation tests"
    }

    fn pubsub_node_owner_limits(&self) -> PubSubOwnerLimits {
        PubSubOwnerLimits {
            max_nodes: 100,
            max_storage_bytes: 1_048_576,
        }
    }

    fn pubsub_federated_creation_enabled(&self) -> bool {
        self.federated_creation
    }

    fn pubsub_application_service(
        &self,
    ) -> &PubSubService<impl northstar_pubsub_xmpp::PubSubRepositories> {
        &self.service
    }
}

impl Host {
    fn new(pool: &PgPool, federated_creation: bool) -> Self {
        Self {
            service: test_pubsub_service(pool.clone(), "example.test"),
            federated_creation,
        }
    }

    async fn set(&self, requester: &str, operation: &str) -> PubSubReply {
        let xml = format!("<pubsub xmlns='{NS_PUBSUB}'>{operation}</pubsub>");
        let document = Document::parse(&xml).unwrap();
        handle_request(
            self,
            requester,
            "set",
            document.root_element(),
            crate::support::remote_peer(),
        )
        .await
        .unwrap()
    }
}

fn publish(node: &str, item: &str) -> String {
    format!(
        "<publish node='{node}'><item id='{item}'><entry xmlns='urn:northstar:test'/></item></publish>"
    )
}

async fn nodes_of(pool: &PgPool, creator: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pubsub_nodes WHERE creator_jid=$1")
        .bind(creator)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn users_of_other_domains_create_nodes_only_when_enabled() {
    let (_, pool) = integration_pool(4).await;
    let closed = Host::new(&pool, false);
    let open = Host::new(&pool, true);
    let suffix = Uuid::new_v4().simple().to_string();
    let named = format!("remote-named-{suffix}");
    let published = format!("remote-published-{suffix}");
    let collection = format!(
        "<create node='remote-collection-{suffix}'/><configure><x xmlns='{NS_DATA}' type='submit'>\
         <field var='FORM_TYPE'><value>http://jabber.org/protocol/pubsub#node_config</value></field>\
         <field var='pubsub#node_type'><value>collection</value></field></x></configure>"
    );
    let creations = [
        format!("<create node='{named}'/>"),
        "<create/>".to_owned(),
        collection,
        publish(&published, "first"),
    ];

    for creation in &creations {
        let reply = closed.set(REMOTE, creation).await;
        assert!(
            matches!(reply, PubSubReply::Error("forbidden")),
            "{creation}: {reply:?}"
        );
    }
    assert_eq!(nodes_of(&pool, REMOTE_BARE).await, 0);

    // The setting is about other domains only.
    let local = format!("<create node='local-named-{suffix}'/>");
    let reply = closed.set(LOCAL, &local).await;
    assert!(matches!(reply, PubSubReply::Result(_)), "{reply:?}");

    for creation in &creations {
        let reply = open.set(REMOTE, creation).await;
        assert!(
            matches!(reply, PubSubReply::Result(_)),
            "{creation}: {reply:?}"
        );
    }
    assert_eq!(nodes_of(&pool, REMOTE_BARE).await, 4);

    // What a remote user owns keeps working when creation is refused again.
    let reply = closed.set(REMOTE, &publish(&published, "second")).await;
    assert!(matches!(reply, PubSubReply::Result(_)), "{reply:?}");
    let stored: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pubsub_items item
                         JOIN pubsub_nodes node ON node.id=item.node_id
                        WHERE node.node=$1 AND item.item_id='second')",
    )
    .bind(&published)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stored);
    pool.close().await;
}
