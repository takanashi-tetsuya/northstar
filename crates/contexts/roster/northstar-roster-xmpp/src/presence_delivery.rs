//! Presence fan-out for the presence handlers: delivery to the local sessions of an account and routing to the
//! other cluster nodes, over the node's [`crate::PresenceDeliveryHost`].

mod current;
mod directed;
mod directed_ports;
mod subscription;
mod withdrawal;

pub(crate) use self::current::render_current;
pub use self::current::{answer_local_probe, replay_to_captured_routes, send_current_availability};
pub use self::directed::{
    deliver_directed_presence, deliver_exact_directed, DirectedDelivery, DirectedDeliveryResult,
    DirectedEnqueue,
};
pub use self::directed_ports::{
    DirectedPresenceHost, DirectedPresenceSession, DirectedPresenceTransport,
};
pub use self::subscription::{deliver_subscription_approval, deliver_subscription_presence};
pub use self::withdrawal::withdraw_presence;
