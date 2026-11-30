//! Account-incarnation binding of explicit PEP subscriptions (C9-06).
//!
//! A subscription made by a local account references that account
//! (`pep_subscriptions.subscriber_user_id`, cascading on account deletion),
//! so an account recreated at the same address does not inherit it.
//! Federated subscribers keep address-scoped rows. Rows written before
//! migration 0168 carry no reference; the database does not know the local
//! domain, so readers classify them here: an unbound row of a local address
//! counts only while the account holding that address was created no later
//! than the subscription.

/// SQL condition that the `pep_subscriptions` row aliased `$alias` belongs
/// to its subscriber's current incarnation. `$domain` is the statement
/// placeholder bound to the canonical local XMPP domain. A macro, not a
/// function, so composed statements stay static SQL.
#[macro_export]
macro_rules! pep_subscription_is_current {
    ($alias:literal, $domain:literal) => {
        concat!(
            "(",
            $alias,
            ".subscriber_user_id IS NOT NULL OR split_part(split_part(",
            $alias,
            ".subscriber_jid, '/', 1), '@', 2) <> ",
            $domain,
            " OR EXISTS (SELECT 1 FROM users incarnation WHERE incarnation.username = split_part(split_part(",
            $alias,
            ".subscriber_jid, '/', 1), '@', 1) AND incarnation.created_at <= ",
            $alias,
            ".created_at))"
        )
    };
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_condition_names_the_alias_and_the_domain_placeholder() {
        assert_eq!(
            crate::pep_subscription_is_current!("p", "$3"),
            "(p.subscriber_user_id IS NOT NULL OR split_part(split_part(p.subscriber_jid, '/', 1), '@', 2) <> $3 \
             OR EXISTS (SELECT 1 FROM users incarnation WHERE incarnation.username = \
             split_part(split_part(p.subscriber_jid, '/', 1), '@', 1) AND incarnation.created_at <= p.created_at))"
        );
    }
}
