//! Export account data from PostgreSQL into validated portable XML.

use super::*;
use northstar_archive_postgres::personal_display::{
    project_personal_archive_content, PERSONAL_DISPLAY_JOIN, PERSONAL_DISPLAY_SELECT,
};
use northstar_xml_builder::stream::XML_DECLARATION_UTF8;
use northstar_xml_builder::{ValidatedXmlFragment, XmlElement};
use sqlx::{Postgres, QueryBuilder};

/// Container elements whose children are written one row at a time: the
/// writer emits the builder's own open and close tags around them.
fn open_line(xml: &mut String, indent: &str, element: &XmlElement) {
    xml.push_str(indent);
    xml.push_str(&element.open());
    xml.push('\n');
}

fn close_line(xml: &mut String, indent: &str, element: &XmlElement) {
    xml.push_str(indent);
    xml.push_str(&element.close());
    xml.push('\n');
}

fn element_line(xml: &mut String, indent: &str, element: &XmlElement) {
    xml.push_str(indent);
    xml.push_str(&element.finish());
    xml.push('\n');
}

/// A stored payload that may be written verbatim: one well-formed element
/// within the stanza size bound, and free of comments, processing
/// instructions and DTDs (the structured boundary's fragment rules).
pub(super) fn stored_fragment(xml: &str, label: &str) -> Result<ValidatedXmlFragment> {
    validate_xml_fragment(xml, label)?;
    ValidatedXmlFragment::parse(xml)
        .with_context(|| format!("{label} is not an embeddable fragment"))
}

pub(super) fn server_data_open(domain: &str) -> (XmlElement, XmlElement) {
    (
        XmlElement::namespaced("server-data", PIE_NS),
        XmlElement::new("host").attr("jid", domain),
    )
}

pub(super) fn user_element(username: &str) -> XmlElement {
    XmlElement::new("user").attr("name", username)
}

pub(super) fn scram_element(
    iterations: i32,
    salt: &[u8],
    server: &[u8],
    stored: &[u8],
) -> XmlElement {
    XmlElement::namespaced("scram-credentials", SCRAM_NS)
        .attr("mechanism", "SCRAM-SHA-256")
        .child(XmlElement::new("iter-count").text(iterations.to_string()))
        .child(XmlElement::new("salt").text(BASE64.encode(salt)))
        .child(XmlElement::new("server-key").text(BASE64.encode(server)))
        .child(XmlElement::new("stored-key").text(BASE64.encode(stored)))
}

pub(super) fn roster_item_element(
    jid: &str,
    subscription: &str,
    name: Option<&str>,
    ask: Option<&str>,
    approved: bool,
    groups: &[String],
) -> XmlElement {
    let mut item = XmlElement::new("item")
        .attr("jid", jid)
        .attr("subscription", subscription)
        .optional_attr("name", name)
        .optional_attr("ask", ask)
        .optional_attr("approved", approved.then_some("true"));
    for group in groups {
        item.push_child(XmlElement::new("group").text(group.as_str()));
    }
    item
}

pub(super) fn blocklist_element(blocked: &[String]) -> XmlElement {
    let mut list = XmlElement::new("list").attr("name", "northstar-blocklist");
    for (index, jid) in blocked.iter().enumerate() {
        list.push_child(
            XmlElement::new("item")
                .attr("type", "jid")
                .attr("value", jid)
                .attr("action", "deny")
                .attr("order", index + 1),
        );
    }
    list.push_child(
        XmlElement::new("item")
            .attr("action", "allow")
            .attr("order", "2147483647"),
    );
    XmlElement::namespaced("query", PRIVACY_NS)
        .child(XmlElement::new("default").attr("name", "northstar-blocklist"))
        .child(list)
}

pub(super) fn pep_item_element(item_id: &str, payload: &str) -> Result<XmlElement> {
    let fragment = stored_fragment(payload, "stored PEP payload")?;
    XmlElement::new("item")
        .attr("id", item_id)
        .validated_fragment(fragment.as_str())
}

pub(super) fn mam_result_element(id: Uuid, stamp: &str, stanza: &str) -> Result<XmlElement> {
    validate_client_message_fragment(stanza, "stored MAM stanza")?;
    let fragment = stored_fragment(stanza, "stored MAM stanza")?;
    let forwarded = XmlElement::namespaced("forwarded", "urn:xmpp:forward:0")
        .child(XmlElement::namespaced("delay", "urn:xmpp:delay").attr("stamp", stamp))
        .validated_fragment(fragment.as_str())?;
    Ok(XmlElement::namespaced("result", "urn:xmpp:mam:2")
        .attr("id", id)
        .child(forwarded))
}

pub(super) async fn export(
    pool: &PgPool,
    configured_domain: &str,
    output: &Path,
    include_mam: bool,
) -> Result<()> {
    let domain = jid::prepare_domainpart(configured_domain)?;
    let users = sqlx::query(
        "SELECT id,username,scram_sha256_salt,scram_sha256_iterations,
                scram_sha256_stored_key,scram_sha256_server_key
           FROM users ORDER BY username LIMIT $1",
    )
    .bind((MAX_USERS + 1) as i64)
    .fetch_all(pool)
    .await?;
    if users.len() > MAX_USERS {
        bail!("PIE export exceeds the {MAX_USERS} user safety limit");
    }
    let mut xml = String::with_capacity(64 * 1024);
    xml.push_str(XML_DECLARATION_UTF8);
    xml.push('\n');
    let (server_data, host) = server_data_open(&domain);
    open_line(&mut xml, "", &server_data);
    open_line(&mut xml, "  ", &host);
    let mut item_count = 0_usize;
    let user_count = users.len();
    let mut auth_omissions = Vec::new();
    for row in users {
        let user_id: Uuid = row.get("id");
        let username: String = row.get("username");
        let user = user_element(&username);
        open_line(&mut xml, "    ", &user);
        let scram = (
            row.get::<Option<Vec<u8>>, _>("scram_sha256_salt"),
            row.get::<Option<i32>, _>("scram_sha256_iterations"),
            row.get::<Option<Vec<u8>>, _>("scram_sha256_stored_key"),
            row.get::<Option<Vec<u8>>, _>("scram_sha256_server_key"),
        );
        match scram {
            (Some(salt), Some(iterations), Some(stored), Some(server))
                if (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS)
                    .contains(&(iterations as u32))
                    && !salt.is_empty()
                    && stored.len() == 32
                    && server.len() == 32 =>
            {
                element_line(
                    &mut xml,
                    "      ",
                    &scram_element(iterations, &salt, &server, &stored),
                );
            }
            _ => auth_omissions.push(username.clone()),
        }
        export_roster(pool, user_id, &mut xml, &mut item_count).await?;
        export_offline(pool, user_id, &mut xml, &mut item_count).await?;
        export_private(pool, user_id, &mut xml, &mut item_count).await?;
        export_vcard(pool, user_id, &mut xml, &mut item_count).await?;
        export_blocklist(pool, user_id, &mut xml, &mut item_count).await?;
        export_pending(pool, user_id, &domain, &mut xml, &mut item_count).await?;
        export_pep(pool, user_id, &mut xml, &mut item_count).await?;
        if include_mam {
            export_mam(pool, user_id, &mut xml, &mut item_count).await?;
        }
        close_line(&mut xml, "    ", &user);
        enforce_items(item_count)?;
        if xml.len() > MAX_TOTAL_BYTES as usize {
            bail!(
                "PIE export exceeds the {} MiB output safety limit",
                MAX_TOTAL_BYTES / 1024 / 1024
            );
        }
    }
    close_line(&mut xml, "  ", &host);
    close_line(&mut xml, "", &server_data);
    validate_xml_document(&xml, "generated PIE export")?;
    write_secret_file(output, xml.as_bytes())?;
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append(NULL,'operator.pie.export',$1,$2,NULL,NULL)",
    )
    .bind(
        output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("[non-utf8]"),
    )
    .bind(serde_json::json!({
        "domain":domain,
        "users": user_count,
        "items": item_count,
        "mam_included":include_mam,
        "credential_omissions":auth_omissions.len()
    }))
    .fetch_one(pool)
    .await
    .and_then(northstar_postgres::audit_log_appended)
    .context("PIE export file was written, but its database audit record failed")?;
    for username in auth_omissions {
        eprintln!(
            "warning: {username}@{domain} had no valid portable SCRAM-SHA-256 verifier; the exported account cannot authenticate after import until an operator resets its password"
        );
    }
    eprintln!(
        "PIE export created {} with owner-only creation semantics; apply external authenticated encryption before transport or long-term storage",
        output.display()
    );
    Ok(())
}

pub(super) async fn export_roster(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let rows = sqlx::query("SELECT contact_jid,display_name,subscription,ask,groups,approved FROM roster_items WHERE owner_id=$1 ORDER BY contact_jid")
        .bind(user_id).fetch_all(pool).await?;
    if rows.is_empty() {
        return Ok(());
    }
    let query = XmlElement::namespaced("query", ROSTER_NS);
    open_line(xml, "      ", &query);
    for row in rows {
        *count += 1;
        let jid: String = row.get("contact_jid");
        let name: Option<String> = row.get("display_name");
        let subscription: String = row.get("subscription");
        let ask: Option<String> = row.get("ask");
        let approved: bool = row.get("approved");
        let groups: Vec<String> = serde_json::from_value(row.get("groups"))?;
        element_line(
            xml,
            "        ",
            &roster_item_element(
                &jid,
                &subscription,
                name.as_deref(),
                ask.as_deref(),
                approved,
                &groups,
            ),
        );
    }
    close_line(xml, "      ", &query);
    Ok(())
}

pub(super) async fn export_offline(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let rows = sqlx::query(
        "SELECT stanza FROM offline_messages WHERE recipient_id=$1 ORDER BY created_at,id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let container = XmlElement::new("offline-messages");
    open_line(xml, "      ", &container);
    for row in rows {
        *count += 1;
        let stanza: String = row.get("stanza");
        validate_client_message_fragment(&stanza, "stored offline message")?;
        let fragment = stored_fragment(&stanza, "stored offline message")?;
        xml.push_str("        ");
        xml.push_str(fragment.as_str());
        xml.push('\n');
    }
    close_line(xml, "      ", &container);
    Ok(())
}

pub(super) async fn export_private(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let rows = sqlx::query(
        "SELECT xml_data FROM private_xml WHERE user_id=$1 ORDER BY element_ns,element_name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let query = XmlElement::namespaced("query", PRIVATE_NS);
    open_line(xml, "      ", &query);
    for row in rows {
        *count += 1;
        let data: String = row.get("xml_data");
        let fragment = stored_fragment(&data, "stored private XML")?;
        xml.push_str("        ");
        xml.push_str(fragment.as_str());
        xml.push('\n');
    }
    close_line(xml, "      ", &query);
    Ok(())
}

pub(super) async fn export_vcard(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let payload: Option<String> = sqlx::query_scalar("SELECT payload FROM vcards WHERE user_id=$1")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    if let Some(payload) = payload {
        *count += 1;
        let fragment = stored_fragment(&payload, "stored vCard")?;
        let document = Document::parse(&payload)?;
        let root = document.root_element();
        if root.tag_name().name() != "vCard" || root.tag_name().namespace() != Some("vcard-temp") {
            bail!("stored vCard does not use the vcard-temp root element");
        }
        xml.push_str("      ");
        xml.push_str(fragment.as_str());
        xml.push('\n');
    }
    Ok(())
}

pub(super) async fn export_blocklist(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT blocked_jid FROM blocked_jids WHERE owner_id=$1 ORDER BY blocked_jid",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    *count += rows.len();
    element_line(xml, "      ", &blocklist_element(&rows));
    Ok(())
}

pub(super) async fn export_pending(
    pool: &PgPool,
    user_id: Uuid,
    domain: &str,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let local = sqlx::query("SELECT u.username,p.stanza,p.created_at FROM pending_presence_subscriptions p JOIN users u ON u.id=p.requester_id WHERE p.recipient_id=$1 ORDER BY p.created_at,u.username")
        .bind(user_id).fetch_all(pool).await?;
    let remote = sqlx::query("SELECT from_jid,stanza,created_at FROM federated_presence_pending WHERE recipient_id=$1 ORDER BY created_at,from_jid")
        .bind(user_id).fetch_all(pool).await?;
    for row in local {
        *count += 1;
        let from = format!("{}@{domain}", row.get::<String, _>("username"));
        let stanza: Option<String> = row.get("stanza");
        append_pending_presence(xml, &from, stanza.as_deref())?;
    }
    for row in remote {
        *count += 1;
        let from: String = row.get("from_jid");
        let stanza: Option<String> = row.get("stanza");
        append_pending_presence(xml, &from, stanza.as_deref())?;
    }
    Ok(())
}

pub(super) fn append_pending_presence(
    xml: &mut String,
    from: &str,
    stanza: Option<&str>,
) -> Result<()> {
    if let Some(stanza) = stanza {
        let fragment = stored_fragment(stanza, "stored pending presence")?;
        xml.push_str("      ");
        xml.push_str(fragment.as_str());
        xml.push('\n');
    } else {
        element_line(
            xml,
            "      ",
            &XmlElement::namespaced("presence", CLIENT_NS)
                .attr("type", "subscribe")
                .attr("from", from),
        );
    }
    Ok(())
}

pub(super) async fn export_pep(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let nodes = sqlx::query("SELECT node,access_model,max_items,persist_items,send_last_published_item,deliver_notifications,roster_groups_allowed,access_whitelist FROM pep_nodes WHERE owner_id=$1 ORDER BY node")
        .bind(user_id).fetch_all(pool).await?;
    if nodes.is_empty() {
        return Ok(());
    }
    let owner = XmlElement::namespaced("pubsub", PUBSUB_OWNER_NS);
    open_line(xml, "      ", &owner);
    for row in &nodes {
        *count += 1;
        let node: String = row.get("node");
        let form = pep_node_form(
            &row.get::<String, _>("access_model"),
            row.get::<i32, _>("max_items"),
            row.get("persist_items"),
            &row.get::<String, _>("send_last_published_item"),
            row.get("deliver_notifications"),
            &row.get::<Vec<String>, _>("roster_groups_allowed"),
            &row.get::<Vec<String>, _>("access_whitelist"),
        );
        element_line(
            xml,
            "        ",
            &XmlElement::new("configure").attr("node", &node).child(form),
        );
        let subscriptions = sqlx::query("SELECT subscriber_jid,subid,state FROM pep_subscriptions WHERE owner_id=$1 AND node=$2 ORDER BY subscriber_jid")
            .bind(user_id).bind(&node).fetch_all(pool).await?;
        if !subscriptions.is_empty() {
            let mut list = XmlElement::new("subscriptions").attr("node", &node);
            for subscription in subscriptions {
                *count += 1;
                list.push_child(
                    XmlElement::new("subscription")
                        .attr("jid", subscription.get::<String, _>("subscriber_jid"))
                        .attr("subscription", subscription.get::<String, _>("state"))
                        .attr("subid", subscription.get::<String, _>("subid")),
                );
            }
            element_line(xml, "        ", &list);
        }
    }
    close_line(xml, "      ", &owner);
    let pubsub = XmlElement::namespaced("pubsub", PUBSUB_NS);
    open_line(xml, "      ", &pubsub);
    for row in nodes {
        let node: String = row.get("node");
        let items = sqlx::query("SELECT item_id,payload FROM pep_items WHERE owner_id=$1 AND node=$2 ORDER BY updated_at,item_id")
            .bind(user_id).bind(&node).fetch_all(pool).await?;
        let mut list = XmlElement::new("items").attr("node", &node);
        for item in items {
            *count += 1;
            list.push_child(pep_item_element(
                &item.get::<String, _>("item_id"),
                &item.get::<String, _>("payload"),
            )?);
        }
        element_line(xml, "        ", &list);
    }
    close_line(xml, "      ", &pubsub);
    Ok(())
}

pub(super) async fn export_mam(
    pool: &PgPool,
    user_id: Uuid,
    xml: &mut String,
    count: &mut usize,
) -> Result<()> {
    let mut query = QueryBuilder::<Postgres>::new(PERSONAL_DISPLAY_SELECT);
    query
        .push(
            "(SELECT id,stanza,encrypted,created_at,source_by,source_stanza_id
                 FROM message_archive WHERE owner_id=",
        )
        .push_bind(user_id)
        .push(")")
        .push(PERSONAL_DISPLAY_JOIN)
        .push(" ORDER BY page.created_at,page.id");
    let rows = query.build().fetch_all(pool).await?;
    if rows.is_empty() {
        return Ok(());
    }
    let archive = XmlElement::namespaced("archive", MAM_PIE_NS);
    open_line(xml, "      ", &archive);
    for row in rows {
        *count += 1;
        let (stanza, _) = project_personal_archive_content(&row);
        let id: Uuid = row.get("id");
        let stamp: DateTime<Utc> = row.get("created_at");
        element_line(
            xml,
            "        ",
            &mam_result_element(id, &stamp.to_rfc3339(), &stanza)?,
        );
    }
    close_line(xml, "      ", &archive);
    Ok(())
}
