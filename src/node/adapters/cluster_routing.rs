//! Authoritative room occupants for client discovery.

use crate::node::ServerNode;
use anyhow::Result;
use northstar_room_application::muc_service::{
    MucReadPrincipal, MucRoomView, MucRoomViewKind, MucRoomViewer,
};
use uuid::Uuid;

impl ServerNode {
    pub(crate) async fn discovery_room_occupants(
        &self,
        localpart: &str,
        viewer_full_jid: Option<&str>,
        viewer_account: Option<Uuid>,
    ) -> Result<MucRoomView> {
        let bare_jid = viewer_full_jid
            .map(northstar_xmpp_types::jid_text::bare_jid)
            .unwrap_or_default();
        self.room
            .muc_service()
            .room_view(
                localpart,
                MucRoomViewer {
                    full_jid: viewer_full_jid,
                    principal: viewer_account
                        .map(|user_id| MucReadPrincipal::Local { user_id, bare_jid }),
                    federated: false,
                    occupancy: None,
                },
                MucRoomViewKind::Items,
            )
            .await
    }
}
