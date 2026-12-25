//! How much other servers may send to the accounts of this one.
//!
//! A message takes room in the archive of its recipient for as long as the
//! archive lasts, and nobody on this server answers for a sender of another
//! one. So every message is counted before anything is stored, and what does
//! not fit is refused until the hour is over.
//!
//! The counters live in this process and are bounded. Each node of a cluster
//! counts what its own streams bring.

use crate::ports::FederatedMessageHost;
use anyhow::Result;
use northstar_xml_builder::message_policy::{is_archive_result, is_signal_only_message};
use northstar_xmpp_types::jid::CanonicalJid;
use northstar_xmpp_types::jid_text::bare_jid;
use roxmltree::Node;
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// How long a message counts, from the first one of its counter.
const WINDOW: Duration = Duration::from_secs(60 * 60);

/// What a message weighs. Receipts, chat states and errors are sent by
/// programs, several for each message that somebody writes, so ten of them
/// weigh as much as one message. One that asks to be stored weighs as much as
/// what else is stored.
const MESSAGE_WEIGHT: u64 = 10;
const SIGNAL_WEIGHT: u64 = 1;

const MIB: u64 = 1024 * 1024;

/// What fits into one window.
#[derive(Clone, Copy)]
struct Limit {
    messages: u64,
    bytes: u64,
}

/// All senders together with whom the recipient shares no presence. Nobody
/// asked for these messages, but a first contact has to be possible.
const STRANGERS: Limit = Limit {
    messages: 200,
    bytes: 8 * MIB,
};
/// The part of it for those of one domain, so that one hostile server leaves
/// room for the first message of somebody else. Whoever has several domains
/// has several parts.
const STRANGERS_FROM_ONE_DOMAIN: Limit = Limit {
    messages: 150,
    bytes: 6 * MIB,
};
/// The same senders of one domain to all recipients together. Their size is
/// limited for each recipient already.
const STRANGERS_OF_DOMAIN: Limit = Limit {
    messages: 2_000,
    bytes: u64::MAX,
};
/// One contact to one recipient. A server that was offline sends its whole
/// queue at once, and nothing that a person writes by hand may reach this.
const CONTACT: Limit = Limit {
    messages: 3_600,
    bytes: 64 * MIB,
};
/// PubSub notifications of the services of one domain that the recipient does
/// not know. This server does not learn what its users subscribe to elsewhere.
const SERVICES: Limit = Limit {
    messages: 3_600,
    bytes: 16 * MIB,
};
/// The same of all domains together. They are stored, so this is not much more
/// than what one domain may send.
const ALL_SERVICES: Limit = Limit {
    messages: 7_200,
    bytes: 32 * MIB,
};
/// Group chat for a client on another node of the cluster, from the rooms of
/// one domain. Only that node knows which rooms the client has joined.
const DISTANT_ROOMS: Limit = Limit {
    messages: 36_000,
    bytes: 64 * MIB,
};
/// Pages of the archives of one domain that a client reads. They are not
/// stored here, and somebody who comes back to a busy room reads thousands of
/// messages at once.
const ARCHIVES: Limit = Limit {
    messages: 36_000,
    bytes: 64 * MIB,
};
/// Rooms and archives of all domains together. The ones of a room that the
/// client has joined and of a contact do not count here.
const ALL_UNSTORED: Limit = Limit {
    messages: 144_000,
    bytes: 256 * MIB,
};

/// Counters of one table. Contacts, accounts and domains have a table each:
/// other servers can invent names for the last one only, and those must not
/// push out the counters of contacts and accounts.
const MAX_COUNTERS: usize = 65_536;

/// At most one log line in this time says how many messages were refused.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Who sends a message, as far as the account of the recipient tells.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Sender<'a> {
    /// The bare address of somebody the recipient shares presence with.
    Contact(&'a str),
    Stranger {
        domain: &'a str,
    },
    Service {
        domain: &'a str,
    },
    DistantRoom {
        domain: &'a str,
    },
    /// The archive of an address. `known` is one that a client of the
    /// recipient has joined or that the recipient shares presence with.
    Archive {
        domain: &'a str,
        known: bool,
    },
}

#[derive(Clone, Copy)]
struct Cost {
    weight: u64,
    bytes: u64,
}

impl Cost {
    fn of(root: Node<'_, '_>, bytes: usize) -> Self {
        let signal = root.attribute("type") == Some("error")
            || is_signal_only_message(root) && !asks_to_be_stored(root);
        Self {
            weight: if signal {
                SIGNAL_WEIGHT
            } else {
                MESSAGE_WEIGHT
            },
            bytes: bytes as u64,
        }
    }
}

#[derive(Clone, Copy)]
enum Table {
    Contacts,
    Accounts,
    Domains,
}

/// One counter that a message has to fit into.
struct Charge {
    table: Table,
    key: u64,
    limit: Limit,
}

#[derive(Clone, Copy)]
struct Counter {
    weight: u64,
    bytes: u64,
    until: Instant,
}

#[derive(Default)]
struct Counters {
    tables: [HashMap<u64, Counter>; 3],
    refused: u64,
    logged_at: Option<Instant>,
}

/// The counters of one node; see the module text.
pub struct FederatedMessageAllowance {
    /// Counters are found by a keyed hash, which keeps long addresses out of
    /// memory and cannot be aimed at the counter of somebody else.
    hasher: RandomState,
    counters: Mutex<Counters>,
    capacity: usize,
}

impl Default for FederatedMessageAllowance {
    fn default() -> Self {
        Self::with_capacity(MAX_COUNTERS)
    }
}

impl FederatedMessageAllowance {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            counters: Mutex::default(),
            capacity,
        }
    }

    /// Counts the message if it fits everywhere. A refused one costs nothing.
    fn admit(&self, recipient: Uuid, sender: Sender<'_>, cost: Cost, now: Instant) -> bool {
        let charges = self.charges(recipient, sender);
        let mut counters = self.lock();
        if !charges
            .iter()
            .all(|charge| counters.fits(charge, cost, now))
        {
            return false;
        }
        for charge in &charges {
            counters.add(charge, cost, now, self.capacity);
        }
        true
    }

    fn charges(&self, recipient: Uuid, sender: Sender<'_>) -> Vec<Charge> {
        let account = |kind: &str, limit| Charge {
            table: Table::Accounts,
            key: self.hasher.hash_one((recipient, kind)),
            limit,
        };
        // What one server may take of it.
        let part = |kind: &str, domain: &str, limit| Charge {
            table: Table::Domains,
            key: self.hasher.hash_one((recipient, kind, domain)),
            limit,
        };
        match sender {
            Sender::Contact(address) => vec![Charge {
                table: Table::Contacts,
                key: self.hasher.hash_one((recipient, address)),
                limit: CONTACT,
            }],
            Sender::Stranger { domain } => vec![
                account("strangers", STRANGERS),
                part("strangers", domain, STRANGERS_FROM_ONE_DOMAIN),
                Charge {
                    table: Table::Domains,
                    key: self.hasher.hash_one(domain),
                    limit: STRANGERS_OF_DOMAIN,
                },
            ],
            Sender::Service { domain } => vec![
                account("services", ALL_SERVICES),
                part("services", domain, SERVICES),
            ],
            Sender::DistantRoom { domain } => vec![
                account("rooms", ALL_UNSTORED),
                part("rooms", domain, DISTANT_ROOMS),
            ],
            Sender::Archive { domain, known } => {
                let mut charges = vec![part("archives", domain, ARCHIVES)];
                if !known {
                    charges.push(account("archives", ALL_UNSTORED));
                }
                charges
            }
        }
    }

    /// Notes a refused message. When a log line is due, this is the number of
    /// messages it has to report.
    fn note_refusal(&self, now: Instant) -> Option<u64> {
        let mut counters = self.lock();
        counters.refused += 1;
        if counters
            .logged_at
            .is_some_and(|logged_at| now < logged_at + LOG_INTERVAL)
        {
            return None;
        }
        counters.logged_at = Some(now);
        Some(std::mem::take(&mut counters.refused))
    }

    fn lock(&self) -> MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Counters {
    fn fits(&self, charge: &Charge, cost: Cost, now: Instant) -> bool {
        let (weight, bytes) = self.tables[charge.table as usize]
            .get(&charge.key)
            .filter(|counter| counter.until > now)
            .map_or((0, 0), |counter| (counter.weight, counter.bytes));
        weight + cost.weight <= charge.limit.messages * MESSAGE_WEIGHT
            && bytes.saturating_add(cost.bytes) <= charge.limit.bytes
    }

    fn add(&mut self, charge: &Charge, cost: Cost, now: Instant, capacity: usize) {
        let table = &mut self.tables[charge.table as usize];
        if !table.contains_key(&charge.key) {
            make_room(table, now, capacity);
        }
        let fresh = Counter {
            weight: 0,
            bytes: 0,
            until: now + WINDOW,
        };
        let counter = table.entry(charge.key).or_insert(fresh);
        if counter.until <= now {
            *counter = fresh;
        }
        counter.weight += cost.weight;
        counter.bytes = counter.bytes.saturating_add(cost.bytes);
    }
}

/// Drops the counters whose time is over, or else the one that limits least:
/// a flood of new names replaces its own counters and not the full ones.
fn make_room(table: &mut HashMap<u64, Counter>, now: Instant, capacity: usize) {
    if table.len() < capacity {
        return;
    }
    table.retain(|_, counter| counter.until > now);
    if table.len() < capacity {
        return;
    }
    let least = table
        .iter()
        .min_by_key(|(_, counter)| (counter.weight, counter.until))
        .map(|(key, _)| *key);
    if let Some(least) = least {
        table.remove(&least);
    }
}

/// Whether a message of another server for `recipient` is within the
/// allowance. It is counted by this call.
pub(super) async fn admits<H: FederatedMessageHost>(
    state: &H,
    root: Node<'_, '_>,
    bytes: usize,
    from: &CanonicalJid,
    to: &str,
    recipient: Uuid,
) -> Result<bool> {
    let address = from.to_string();
    let Some(sender) = identify(
        state,
        root,
        bare_jid(&address),
        from.domainpart(),
        to,
        recipient,
    )
    .await?
    else {
        return Ok(true);
    };
    let allowance = state.federated_message_allowance();
    let now = Instant::now();
    if allowance.admit(recipient, sender, Cost::of(root, bytes), now) {
        return Ok(true);
    }
    state.record_s2s_message_refused();
    if let Some(refused) = allowance.note_refusal(now) {
        tracing::warn!(
            refused,
            domain = from.domainpart(),
            "refused messages of other servers that exceed their allowance; the domain is that of the last one"
        );
    }
    Ok(false)
}

/// Who the sender is to the recipient; `None` for a room that a client of the
/// recipient has joined, whose traffic is not limited here.
async fn identify<'a, H: FederatedMessageHost>(
    state: &H,
    root: Node<'_, '_>,
    address: &'a str,
    domain: &'a str,
    to: &str,
    recipient: Uuid,
) -> Result<Option<Sender<'a>>> {
    let sessions = state.session_entries_for(to);
    // Joining a room is directed presence to an address in it, and a client
    // can show its presence to somebody else in the same way.
    let shown_presence = sessions.iter().any(|(_, session)| {
        session
            .directed_presence
            .iter()
            .any(|target| bare_jid(target.key()) == address)
    });
    if is_archive_result(root) {
        let known = shown_presence || state.shares_presence(recipient, address).await?;
        return Ok(Some(Sender::Archive { domain, known }));
    }
    if root.attribute("type") == Some("groupchat") {
        if shown_presence {
            return Ok(None);
        }
        if sessions.is_empty() {
            return Ok(Some(Sender::DistantRoom { domain }));
        }
    }
    Ok(Some(
        if shown_presence || state.shares_presence(recipient, address).await? {
            Sender::Contact(address)
        } else if is_pubsub_notification(root) {
            Sender::Service { domain }
        } else {
            Sender::Stranger { domain }
        },
    ))
}

/// A signal with this hint waits for a recipient who is offline.
fn asks_to_be_stored(root: Node<'_, '_>) -> bool {
    root.children()
        .any(|node| node.has_tag_name(("urn:xmpp:hints", "store")))
}

/// An XEP-0060 event and what a service adds to it, with nothing in it that a
/// client would show as a message.
fn is_pubsub_notification(root: Node<'_, '_>) -> bool {
    let mut event = false;
    for node in root.children().filter(Node::is_element) {
        match node.tag_name().namespace().unwrap_or_default() {
            "http://jabber.org/protocol/pubsub#event" => event = true,
            "http://jabber.org/protocol/shim"
            | "http://jabber.org/protocol/address"
            | "urn:xmpp:delay"
            | "urn:xmpp:hints"
            | "urn:xmpp:sid:0" => {}
            _ => return false,
        }
    }
    event
}

#[cfg(test)]
mod tests;
