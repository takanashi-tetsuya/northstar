//! The account authentication generation as a type (C10-14).

use serde::{Deserialize, Serialize};
use std::fmt;

/// An account's authentication generation.
///
/// A password change, credential revocation, disable or deletion advances
/// the account's generation, and every session, resume claim or route that
/// carries an earlier value is no longer authorised. Session ports pass this
/// type so a generation cannot be confused with an epoch, a counter or a
/// recovery generation. It serialises as the bare integer, so durable
/// records keep their format.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct AuthGeneration(i64);

impl AuthGeneration {
    /// The value an account row or credential record stores.
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// The integer to bind into a query or compare with a stored column.
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl From<i64> for AuthGeneration {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

impl fmt::Display for AuthGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generation_keeps_its_integer_and_order() {
        let generation = AuthGeneration::new(17);
        assert_eq!(generation.get(), 17);
        assert_eq!(AuthGeneration::from(17), generation);
        assert_eq!(generation.to_string(), "17");
        assert!(AuthGeneration::new(16) < generation);
    }
}
