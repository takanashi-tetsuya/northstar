//! The terminal binding conditions of XEP-0124 section 17.2, and how the
//! response to one request ends.

use northstar_stream::transport_parsing::BoshFrameRejection;

/// A terminal binding condition of XEP-0124 section 17.2.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BoshCondition {
    BadRequest,
    HostGone,
    HostUnknown,
    ImproperAddressing,
    InternalServerError,
    ItemNotFound,
    OtherRequest,
    PolicyViolation,
    RemoteConnectionFailed,
    RemoteStreamError,
    SeeOtherUri,
    SystemShutdown,
    UndefinedCondition,
}

impl BoshCondition {
    pub const ALL: [Self; 13] = [
        Self::BadRequest,
        Self::HostGone,
        Self::HostUnknown,
        Self::ImproperAddressing,
        Self::InternalServerError,
        Self::ItemNotFound,
        Self::OtherRequest,
        Self::PolicyViolation,
        Self::RemoteConnectionFailed,
        Self::RemoteStreamError,
        Self::SeeOtherUri,
        Self::SystemShutdown,
        Self::UndefinedCondition,
    ];

    /// The value of the body's `condition` attribute.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad-request",
            Self::HostGone => "host-gone",
            Self::HostUnknown => "host-unknown",
            Self::ImproperAddressing => "improper-addressing",
            Self::InternalServerError => "internal-server-error",
            Self::ItemNotFound => "item-not-found",
            Self::OtherRequest => "other-request",
            Self::PolicyViolation => "policy-violation",
            Self::RemoteConnectionFailed => "remote-connection-failed",
            Self::RemoteStreamError => "remote-stream-error",
            Self::SeeOtherUri => "see-other-uri",
            Self::SystemShutdown => "system-shutdown",
            Self::UndefinedCondition => "undefined-condition",
        }
    }
}

impl std::fmt::Display for BoshCondition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl From<BoshFrameRejection> for BoshCondition {
    fn from(rejection: BoshFrameRejection) -> Self {
        match rejection {
            BoshFrameRejection::BadRequest => Self::BadRequest,
            BoshFrameRejection::PolicyViolation => Self::PolicyViolation,
        }
    }
}

/// How the response to one request ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseEnd {
    /// The session continues: the response carries the pending output and
    /// may be cached for replay.
    Continue,
    /// The pending output ends the session with `remote-stream-error`
    /// (XEP-0206 section 8), because it holds a stream error.
    StreamError,
    /// The client terminated the session: a terminate body without a
    /// condition (XEP-0124 section 13).
    Terminated,
    /// A terminal binding condition, without output.
    Terminal(BoshCondition),
}

impl ResponseEnd {
    /// Whether the response carries the session's pending output.
    pub(crate) fn selects_output(self) -> bool {
        matches!(self, Self::Continue | Self::StreamError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_condition_has_its_xep_0124_name() {
        let names: Vec<_> = BoshCondition::ALL
            .into_iter()
            .map(BoshCondition::as_str)
            .collect();
        assert_eq!(
            names,
            [
                "bad-request",
                "host-gone",
                "host-unknown",
                "improper-addressing",
                "internal-server-error",
                "item-not-found",
                "other-request",
                "policy-violation",
                "remote-connection-failed",
                "remote-stream-error",
                "see-other-uri",
                "system-shutdown",
                "undefined-condition",
            ]
        );
        assert_eq!(
            BoshCondition::from(BoshFrameRejection::BadRequest),
            BoshCondition::BadRequest
        );
        assert_eq!(
            BoshCondition::from(BoshFrameRejection::PolicyViolation),
            BoshCondition::PolicyViolation
        );
        assert!(ResponseEnd::Continue.selects_output());
        assert!(ResponseEnd::StreamError.selects_output());
        assert!(!ResponseEnd::Terminated.selects_output());
        assert!(!ResponseEnd::Terminal(BoshCondition::PolicyViolation).selects_output());
    }
}
