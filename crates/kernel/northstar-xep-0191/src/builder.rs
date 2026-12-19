//! Safe XEP-0191 payload builders.

use crate::model::{BlockPattern, BlockingCommand, BlockingMutation};
use northstar_xml_builder::XmlElement;

const BLOCKING_NS: &str = "urn:xmpp:blocking";

pub fn build_payload(command: &BlockingCommand) -> String {
    match command {
        BlockingCommand::GetBlocklist => XmlElement::namespaced("blocklist", BLOCKING_NS).finish(),
        BlockingCommand::Mutate(BlockingMutation::Block(items)) => build_items("block", items),
        BlockingCommand::Mutate(BlockingMutation::Unblock(items)) => build_items("unblock", items),
        BlockingCommand::Mutate(BlockingMutation::UnblockAll) => {
            XmlElement::namespaced("unblock", BLOCKING_NS).finish()
        }
    }
}

pub fn build_blocklist_result(items: &[BlockPattern]) -> String {
    build_items("blocklist", items)
}

fn build_items(name: &'static str, items: &[BlockPattern]) -> String {
    let mut element = XmlElement::namespaced(name, BLOCKING_NS);
    for item in items {
        element.push_child(XmlElement::new("item").attr("jid", item.jid()));
    }
    if items.is_empty() {
        // An empty list keeps its explicit open and close tags, as before.
        return format!("{}{}", element.open(), element.close());
    }
    element.finish()
}
