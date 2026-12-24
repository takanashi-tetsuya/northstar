//! XEP-0045 owner IQ handlers and the room configuration form.

use super::*;
use northstar_room_application::muc_service::{MucManagementViewer, MucReadPrincipal};

pub fn muc_xdata_option(value: &'static str, label: Option<&'static str>) -> XmlElement {
    XmlElement::new("option")
        .optional_attr("label", label)
        .child(XmlElement::new("value").text(value))
}

/// One option of the form with the text that clients show for it. Without a
/// label they show the name of the field.
fn config_field(
    variable: &'static str,
    label: &'static str,
    kind: &'static str,
    value: impl ToString,
) -> XmlElement {
    xdata_value_field(variable, kind, value).attr("label", label)
}

pub fn muc_room_configuration_form(room: &MucRoom, whois: &str) -> String {
    let allow_private_messages = if room.allow_private_messages {
        "anyone"
    } else {
        "none"
    };
    let allow_pm = config_field(
        "muc#roomconfig_allowpm",
        "Private messages between occupants",
        "list-single",
        allow_private_messages,
    )
    .child(muc_xdata_option("anyone", Some("Allowed")))
    .child(muc_xdata_option("none", Some("Not allowed")));
    let whois_field = config_field(
        "muc#roomconfig_whois",
        "Who may see the addresses of the occupants",
        "list-single",
        whois,
    )
    .child(muc_xdata_option("anyone", Some("Anyone")))
    .child(muc_xdata_option("moderators", Some("Moderators only")));
    let mut max_users = config_field(
        "muc#roomconfig_maxusers",
        "Maximum number of occupants",
        "list-single",
        room.max_occupants,
    );
    for value in ["10", "20", "50", "100", "500", "1000"] {
        max_users.push_child(muc_xdata_option(value, None));
    }
    let form = XmlElement::namespaced("x", "jabber:x:data")
        .attr("type", "form")
        .child(XmlElement::new("title").text("Room configuration"))
        .child(xdata_value_field(
            "FORM_TYPE",
            "hidden",
            "http://jabber.org/protocol/muc#roomconfig",
        ))
        .child(config_field(
            "muc#roomconfig_roomname",
            "Name",
            "text-single",
            room.title.as_deref().unwrap_or(&room.localpart),
        ))
        .child(config_field(
            "muc#roomconfig_roomdesc",
            "Description",
            "text-single",
            room.description.as_deref().unwrap_or_default(),
        ))
        .child(config_field(
            "muc#roomconfig_persistentroom",
            "Keep the room when everybody has left",
            "boolean",
            bool_value(room.persistent),
        ))
        .child(config_field(
            "muc#roomconfig_membersonly",
            "Only members may enter",
            "boolean",
            bool_value(room.members_only),
        ))
        .child(config_field(
            "muc#roomconfig_publicroom",
            "List the room in the public directory",
            "boolean",
            bool_value(room.public),
        ))
        .child(config_field(
            "muc#roomconfig_moderatedroom",
            "Only occupants with voice may write",
            "boolean",
            bool_value(room.moderated),
        ))
        .child(config_field(
            "muc#roomconfig_changesubject",
            "Everybody may change the subject",
            "boolean",
            bool_value(room.allow_subject_change),
        ))
        .child(config_field(
            "muc#roomconfig_allowinvites",
            "Members may invite others",
            "boolean",
            bool_value(room.allow_invites),
        ))
        .child(allow_pm)
        .child(config_field(
            "muc#roomconfig_enablearchiving",
            "Keep message history for the members",
            "boolean",
            bool_value(room.logging_enabled),
        ))
        .child(config_field(
            "muc#roomconfig_allowregister",
            "Users may register with the room",
            "boolean",
            bool_value(room.allow_registration),
        ))
        .child(whois_field)
        .child(max_users)
        .child(config_field(
            "muc#roomconfig_passwordprotectedroom",
            "A password is required to enter",
            "boolean",
            bool_value(room.password_hash.is_some()),
        ))
        .child(config_field(
            "muc#roomconfig_roomsecret",
            "Password",
            "text-private",
            "",
        ));
    XmlElement::namespaced("query", "http://jabber.org/protocol/muc#owner")
        .child(form)
        .finish()
}

pub async fn muc_owner_get(
    session: &impl MucSession,
    id: &str,
    iq: Node<'_, '_>,
) -> Result<MucAction> {
    let Some(user) = session.user() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some(full_jid) = session.full_jid() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some((room_jid_owned, room_localpart)) = iq
        .attribute("to")
        .and_then(|value| canonical_local_muc_room(value, &muc_domain(session)))
    else {
        return Ok(MucAction::Send(iq_error(id, "jid-malformed")));
    };
    let room_jid = room_jid_owned.as_str();
    let bare_jid = canonical_bare_key(full_jid)?;
    let room = match session
        .host()
        .muc_service()
        .owner_form(
            &room_localpart,
            MucManagementViewer {
                principal: MucReadPrincipal::Local {
                    user_id: user.id,
                    bare_jid: &bare_jid,
                },
                full_jid,
                occupancy: None,
            },
        )
        .await?
    {
        MucAdminSnapshot::Authorized(view) => view.room,
        MucAdminSnapshot::Unauthorized => {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")))
        }
        MucAdminSnapshot::Stale => {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "item-not-found",
            )))
        }
    };
    let whois = if room.non_anonymous {
        "anyone"
    } else {
        "moderators"
    };
    let form = muc_room_configuration_form(&room, whois);
    Ok(MucAction::Send(iq_result_from(id, room_jid, &form)))
}

pub async fn muc_owner_set(
    session: &impl MucSession,
    id: &str,
    iq: Node<'_, '_>,
    query: Node<'_, '_>,
) -> Result<MucAction> {
    let Some(user) = session.user() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some(full_jid) = session.full_jid() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some((room_jid_owned, room_localpart)) = iq
        .attribute("to")
        .and_then(|value| canonical_local_muc_room(value, &muc_domain(session)))
    else {
        return Ok(MucAction::Send(iq_error(id, "jid-malformed")));
    };
    let room_jid = room_jid_owned.as_str();
    let Some(room) = session
        .host()
        .muc_service()
        .local_room_snapshot(&room_localpart)
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    };
    let gated_room_id = room.id;
    let gated_room_epoch = room.room_epoch;
    let Some(view) = session
        .host()
        .muc_service()
        .room_for_command(&room_localpart)
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    };
    let room = &view.room;
    if room.id != gated_room_id || room.room_epoch != gated_room_epoch {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    }
    if view.configuration_expired {
        let _ = session
            .host()
            .muc_service()
            .delete_expired_locked_room(room.id)
            .await?;
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    }
    if room.is_locked() && !view.can_configure_locked_room(full_jid) {
        return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
    }
    if session
        .host()
        .muc_service()
        .local_affiliation(room.id, user.id)
        .await?
        .as_deref()
        != Some("owner")
    {
        return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
    }

    if let Some(destroy) = query.children().find(|node| {
        node.is_element()
            && node.tag_name().name() == "destroy"
            && node.tag_name().namespace() == Some("http://jabber.org/protocol/muc#owner")
    }) {
        let alternate = match destroy.attribute("jid") {
            Some(jid) => match CanonicalJid::parse_bare(jid) {
                Ok(jid) => Some(jid.to_string()),
                Err(_) => {
                    return Ok(MucAction::Send(iq_error_from(
                        id,
                        room_jid,
                        "jid-malformed",
                    )));
                }
            },
            None => None,
        };
        let reason = child_text(destroy, "reason");
        if reason.is_some_and(|value| value.len() > 4096) {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "not-acceptable",
            )));
        }
        let occupants = session.host().muc_occupants_for(room_jid);

        session.host().admit_muc_pg_mutation()?;
        let Some(actor) = authorized_muc_occupant(session, room_jid).await? else {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
        };
        let Some(target) = session
            .host()
            .muc_service()
            .local_cluster_occupancy_target(room.id, actor.cluster_epoch, actor.connection_id)
            .await?
        else {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
        };
        let Some(actor_credential) = session.muc_stream_credential().await? else {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "resource-constraint",
            )));
        };
        let operation_id = session.host().muc_time_sources().new_uuid();
        let cluster_destroy_operation = match session
            .host()
            .muc_service()
            .destroy_local_cluster_room(
                operation_id,
                room.id,
                room.room_epoch,
                Some(&target),
                "local_database",
                Some(full_jid),
                alternate.as_deref(),
                reason,
                Some(&actor_credential),
            )
            .await?
        {
            ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {
                Some(operation_id)
            }
            ClusterMucTransitionOutcome::Unauthorized => {
                return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
            }
            ClusterMucTransitionOutcome::Stale
            | ClusterMucTransitionOutcome::Destroyed
            | ClusterMucTransitionOutcome::Conflict => {
                return Ok(MucAction::Send(iq_error_from(id, room_jid, "conflict")));
            }
        };
        let mut direct_destroy_deliveries = Vec::new();
        for (_, occupant) in occupants {
            let Some(occupant) = session
                .host()
                .remove_local_muc_occupant_exact((&occupant).into())
            else {
                continue;
            };
            let serializable =
                northstar_room_application::muc_service::SerializableMucOccupant::from(&occupant);
            session.host().remove_live_muc_membership(&serializable);
            if cluster_destroy_operation.is_none() {
                let unavailable = muc_destroy_presence(&serializable, alternate.as_deref(), reason);
                direct_destroy_deliveries.push((occupant, unavailable));
            }
        }
        for (occupant, unavailable) in direct_destroy_deliveries {
            let _ = session
                .host()
                .deliver_to_muc_occupant(&occupant, unavailable)
                .await;
        }
        if let Some(operation_id) = cluster_destroy_operation {
            if let Err(error) = session
                .host()
                .wake_committed_muc_operation(operation_id)
                .await
            {
                tracing::warn!(?error, room=%room_jid, %operation_id,
                        "room destruction committed; signed wake will be recovered by polling");
            }
        }
        return Ok(MucAction::Send(iq_result_from(id, room_jid, "")));
    }

    let form = query.children().find(|node| {
        node.is_element()
            && node.tag_name().name() == "x"
            && node.tag_name().namespace() == Some("jabber:x:data")
    });
    if form.is_some_and(|form| form.attribute("type") == Some("cancel")) {
        let Some(actor_credential) = session.muc_stream_credential().await? else {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "resource-constraint",
            )));
        };
        let retirement = if room.is_locked() {
            session
                .host()
                .muc_service()
                .cancel_locked_room(room.id, full_jid, Some(&actor_credential))
                .await?
        } else {
            None
        };
        if let Some(retirement) = retirement {
            let direct_cancel_deliveries = Vec::new();
            for occupant in crate::locked_room_expiry::take_retired_occupants(
                &retirement,
                room_jid,
                |identity| session.host().remove_local_muc_occupant_exact(identity),
            ) {
                let serializable =
                    northstar_room_application::muc_service::SerializableMucOccupant::from(
                        &occupant,
                    );
                session.host().remove_live_muc_membership(&serializable);
                session.joined_rooms().remove_if(room_jid, |_, membership| {
                    membership.cluster_epoch == occupant.cluster_epoch
                });
            }
            for (occupant, unavailable) in direct_cancel_deliveries {
                let _ = session
                    .host()
                    .deliver_to_muc_occupant(&occupant, unavailable)
                    .await;
            }
        }
        return Ok(MucAction::Send(iq_result_from(id, room_jid, "")));
    }
    if let Some(form) = form {
        if !matches!(form.attribute("type"), None | Some("submit"))
            || xdata_field(form, "FORM_TYPE")
                .is_some_and(|value| value != "http://jabber.org/protocol/muc#roomconfig")
        {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request")));
        }
        let title = xdata_field(form, "muc#roomconfig_roomname")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(room.title.as_deref().unwrap_or(&room.localpart));
        if title.len() > 255 {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "not-acceptable",
            )));
        }
        let description = xdata_field(form, "muc#roomconfig_roomdesc")
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if description.is_some_and(|value| value.len() > 4096) {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "not-acceptable",
            )));
        }
        let persistent = match xdata_bool(form, "muc#roomconfig_persistentroom") {
            Ok(value) => value.unwrap_or(room.persistent),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let members_only = match xdata_bool(form, "muc#roomconfig_membersonly") {
            Ok(value) => value.unwrap_or(room.members_only),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let public = match xdata_bool(form, "muc#roomconfig_publicroom") {
            Ok(value) => value.unwrap_or(room.public),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let moderated = match xdata_bool(form, "muc#roomconfig_moderatedroom") {
            Ok(value) => value.unwrap_or(room.moderated),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let non_anonymous = match xdata_field(form, "muc#roomconfig_whois") {
            None => room.non_anonymous,
            Some("anyone") => true,
            Some("moderators") => false,
            Some(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let max_occupants = match xdata_field(form, "muc#roomconfig_maxusers") {
            None => room.max_occupants,
            Some(value) => match value.parse::<i32>() {
                Ok(value @ 2..=1000) => value,
                _ => {
                    return Ok(MucAction::Send(iq_error_from(
                        id,
                        room_jid,
                        "not-acceptable",
                    )))
                }
            },
        };
        let password_protected = match xdata_bool(form, "muc#roomconfig_passwordprotectedroom") {
            Ok(value) => value.unwrap_or(room.password_hash.is_some()),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let allow_subject_change = match xdata_bool(form, "muc#roomconfig_changesubject") {
            Ok(value) => value.unwrap_or(room.allow_subject_change),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let allow_invites = match xdata_bool(form, "muc#roomconfig_allowinvites") {
            Ok(value) => value.unwrap_or(room.allow_invites),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let allow_private_messages = match xdata_field(form, "muc#roomconfig_allowpm") {
            None => room.allow_private_messages,
            Some("anyone") => true,
            Some("none") => false,
            Some(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        // Not `muc#roomconfig_enablelogging`, which publishes a room on a web
        // page. Clients switch that off in every private room they create,
        // and a room without an archive loses the messages of absent members.
        let logging_enabled = match xdata_bool(form, "muc#roomconfig_enablearchiving") {
            Ok(value) => value.unwrap_or(room.logging_enabled),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let allow_registration = match xdata_bool(form, "muc#roomconfig_allowregister") {
            Ok(value) => value.unwrap_or(room.allow_registration),
            Err(_) => return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request"))),
        };
        let supplied_room_secret = xdata_field(form, "muc#roomconfig_roomsecret")
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let replacement_password_hash = if password_protected {
            if let Some(secret) = supplied_room_secret {
                let secret = zeroize::Zeroizing::new(secret.to_owned());
                // Argon2 is intentionally outside the room writer gate.
                // Reacquire and validate the exact room/config/owner
                // snapshot before committing the prepared hash.
                let password_hash = match northstar_security::password_work::run_room(move || {
                    northstar_room_application::muc_service::hash_room_password(&secret)
                })
                .await
                {
                    Ok(hash) => hash,
                    Err(error) if error.is_overloaded() => {
                        return Ok(MucAction::Send(iq_error_from(
                            id,
                            room_jid,
                            "resource-constraint",
                        )));
                    }
                    Err(northstar_security::password_work::PasswordWorkError::Computation(_)) => {
                        return Ok(MucAction::Send(iq_error_from(
                            id,
                            room_jid,
                            "not-acceptable",
                        )));
                    }
                    Err(error) => {
                        return Err(anyhow::anyhow!(
                            "room password hashing task failed: {error}"
                        ));
                    }
                };
                Some(password_hash)
            } else if let Some(existing) = room.password_hash.clone() {
                Some(existing)
            } else {
                return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request")));
            }
        } else {
            None
        };
        let configuration_outcome = {
            session.host().admit_muc_pg_mutation()?;
            let Some(actor) = authorized_muc_occupant(session, room_jid).await? else {
                return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
            };
            let Some(actor_target) = session
                .host()
                .muc_service()
                .local_cluster_occupancy_target(room.id, actor.cluster_epoch, actor.connection_id)
                .await?
            else {
                return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
            };
            let Some(actor_credential) = session.muc_stream_credential().await? else {
                return Ok(MucAction::Send(iq_error_from(
                    id,
                    room_jid,
                    "resource-constraint",
                )));
            };
            let operation_id = session.host().muc_time_sources().new_uuid();
            let outcome = session
                .host()
                .muc_service()
                .update_local_cluster_config(
                    operation_id,
                    room.id,
                    room.room_epoch,
                    room.config_version,
                    &actor_target,
                    &ClusterMucPrincipal::Local {
                        user_id: user.id,
                        bare_jid: bare_jid(full_jid).to_owned(),
                    },
                    full_jid,
                    MucConfigUpdate {
                        title: Some(title),
                        description,
                        persistent,
                        members_only,
                        public,
                        moderated,
                        non_anonymous,
                        max_occupants,
                        password_hash: replacement_password_hash.as_deref(),
                        allow_subject_change,
                        allow_invites,
                        allow_private_messages,
                        logging_enabled,
                        allow_registration,
                    },
                    Some(&actor_credential),
                )
                .await?;
            match outcome {
                ClusterMucConfigurationOutcome::Applied
                | ClusterMucConfigurationOutcome::Replay => {
                    if let Err(error) = session
                        .host()
                        .wake_committed_muc_operation(operation_id)
                        .await
                    {
                        tracing::warn!(?error, %operation_id, room=%room_jid,
                                "durable MUC config committed; signed wake will be recovered by polling");
                    }
                    MucConfigurationOutcome::Applied
                }
                ClusterMucConfigurationOutcome::LockedByAnother
                | ClusterMucConfigurationOutcome::Unauthorized => {
                    MucConfigurationOutcome::LockedByAnother
                }
                ClusterMucConfigurationOutcome::Expired => MucConfigurationOutcome::Expired,
                ClusterMucConfigurationOutcome::Missing
                | ClusterMucConfigurationOutcome::Stale
                | ClusterMucConfigurationOutcome::Destroyed => MucConfigurationOutcome::Missing,
            }
        };
        match configuration_outcome {
            MucConfigurationOutcome::Applied => {}
            MucConfigurationOutcome::LockedByAnother => {
                return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")));
            }
            MucConfigurationOutcome::Expired | MucConfigurationOutcome::Missing => {
                let _ = session
                    .host()
                    .muc_service()
                    .delete_expired_locked_room(room.id)
                    .await;
                return Ok(MucAction::Send(iq_error_from(
                    id,
                    room_jid,
                    "item-not-found",
                )));
            }
        }
        // The immutable PostgreSQL audience/outbox owns every
        // clustered consequence, including members-only eviction and
        // role/privacy refresh. Returning here prevents the legacy
        // Redis mutation messages below from becoming a second,
        // unauthorised control plane.
        return Ok(MucAction::Send(iq_result_from(id, room_jid, "")));
    }
    Ok(MucAction::Send(iq_result_from(id, room_jid, "")))
}

#[cfg(test)]
mod cancel_retirement_tests;
