//! Staging of the volatile MUC replay suffix behind the durable SM FIFO.

use northstar_xml_builder::XmlElement;
use std::collections::VecDeque;

/// Stage the complete session FIFO without taking ownership from the suspended
/// endpoint. Capacity and byte accounting include the durable unacked prefix,
/// so one disconnect cannot obtain an independent per-room overflow budget.
pub(super) fn stage_muc_replay_suffix(
    unacked: &VecDeque<crate::outbound::SmUnackedStanza>,
    outbound_h: u32,
    suffix: Vec<String>,
    max_stanzas: usize,
    max_bytes: usize,
) -> Option<(VecDeque<crate::outbound::SmUnackedStanza>, u32)> {
    let total_stanzas = unacked.len().checked_add(suffix.len())?;
    let existing_bytes = unacked
        .iter()
        .try_fold(0usize, |total, entry| total.checked_add(entry.stanza.len()))?;
    let total_bytes = suffix.iter().try_fold(existing_bytes, |total, stanza| {
        total.checked_add(stanza.len())
    })?;
    if total_stanzas > max_stanzas || total_bytes > max_bytes {
        return None;
    }
    let mut staged = unacked.clone();
    let mut staged_h = outbound_h;
    for stanza in suffix {
        staged_h = staged_h.wrapping_add(1);
        staged.push_back(crate::outbound::SmUnackedStanza {
            stanza,
            source: None,
        });
    }
    Some((staged, staged_h))
}

pub(super) fn muc_resume_failure_stanza(
    full_jid: &str,
    membership: &northstar_session_application::sm::SmMucMembership,
) -> String {
    XmlElement::namespaced("presence", "jabber:client")
        .attr(
            "from",
            format!("{}/{}", membership.room_jid, membership.nick),
        )
        .attr("to", full_jid)
        .attr("type", "unavailable")
        .child(
            XmlElement::namespaced("x", "http://jabber.org/protocol/muc#user")
                .child(XmlElement::new("status").attr("code", "332")),
        )
        .finish()
}
