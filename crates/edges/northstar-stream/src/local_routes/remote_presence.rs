//! Contacts on other cluster nodes whose available presence this resource
//! received last (ARCH-CLU-VOLATILE, design 4.6). A lost unavailable
//! broadcast left such a contact shown as online until one side logged in
//! again; the node's presence-liveness worker now checks the contact's
//! session lease and sends the missing unavailable presence.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// Contacts watched per resource; beyond it a new contact is not watched.
pub const MAX_WATCHED_CONTACTS: usize = 1_000;
/// Rounds a contact must be missing before its unavailable is synthesized.
pub const MISSES_BEFORE_UNAVAILABLE: u8 = 2;

#[derive(Default)]
pub struct RemotePresenceWatch {
    watched: Mutex<HashMap<String, u8>>,
}

impl RemotePresenceWatch {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, u8>> {
        self.watched
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A contact's available presence from another node reached this resource.
    pub fn available(&self, contact_full_jid: &str) {
        let mut watched = self.lock();
        if let Some(misses) = watched.get_mut(contact_full_jid) {
            *misses = 0;
        } else if watched.len() < MAX_WATCHED_CONTACTS {
            watched.insert(contact_full_jid.to_owned(), 0);
        }
    }

    /// A contact's unavailable presence reached this resource.
    pub fn unavailable(&self, contact_full_jid: &str) {
        self.lock().remove(contact_full_jid);
    }

    pub fn contacts(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Apply one liveness round: contacts in `alive` are reset; the others
    /// count a miss, and those missing `MISSES_BEFORE_UNAVAILABLE` rounds in a
    /// row are removed and returned. Contacts added after `checked` was taken
    /// are left alone.
    pub fn observe(&self, checked: &[String], alive: &HashSet<String>) -> Vec<String> {
        let mut watched = self.lock();
        let mut gone = Vec::new();
        for contact in checked {
            let Some(misses) = watched.get_mut(contact) else {
                continue;
            };
            if alive.contains(contact) {
                *misses = 0;
                continue;
            }
            *misses = misses.saturating_add(1);
            if *misses >= MISSES_BEFORE_UNAVAILABLE {
                watched.remove(contact);
                gone.push(contact.clone());
            }
        }
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contact_missing_two_rounds_is_returned_once() {
        let watch = RemotePresenceWatch::default();
        watch.available("alice@example.test/laptop");
        watch.available("alice@example.test/tablet");
        let checked = watch.contacts();
        let alive = HashSet::from(["alice@example.test/laptop".to_owned()]);
        assert!(watch.observe(&checked, &alive).is_empty());
        assert_eq!(
            watch.observe(&checked, &alive),
            vec!["alice@example.test/tablet".to_owned()]
        );
        assert!(
            watch.observe(&checked, &alive).is_empty(),
            "removed after the first time"
        );
        assert_eq!(
            watch.contacts(),
            vec!["alice@example.test/laptop".to_owned()]
        );
    }

    #[test]
    fn a_fresh_available_or_an_unavailable_resets_the_contact() {
        let watch = RemotePresenceWatch::default();
        watch.available("bob@example.test/phone");
        let checked = watch.contacts();
        let none = HashSet::new();
        assert!(watch.observe(&checked, &none).is_empty());
        watch.available("bob@example.test/phone");
        assert!(
            watch.observe(&checked, &none).is_empty(),
            "the miss count restarted"
        );
        watch.unavailable("bob@example.test/phone");
        assert!(watch.is_empty());
        assert!(watch.observe(&checked, &none).is_empty());
    }

    #[test]
    fn the_watch_is_bounded_per_resource() {
        let watch = RemotePresenceWatch::default();
        for n in 0..=MAX_WATCHED_CONTACTS {
            watch.available(&format!("c{n}@example.test/r"));
        }
        assert_eq!(watch.len(), MAX_WATCHED_CONTACTS);
    }
}
