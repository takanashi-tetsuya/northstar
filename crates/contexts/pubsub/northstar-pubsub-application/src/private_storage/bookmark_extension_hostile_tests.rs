//! Hostile-input regressions for `preserve_bookmark_extensions`
//! (`ARCH-XML`): the previous `<extensions/>` must land inside the new
//! conference element, keep its namespaces, and never duplicate.

use super::preserve_bookmark_extensions;

const STATE: &str = "<extensions><state xmlns='urn:example:state' minimized='true'/></extensions>";

fn previous_with(extensions: &str) -> String {
    format!("<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'>{extensions}</conference></item>")
}

fn preserve(new_item: &str, previous_item: &str) -> String {
    let mut items = vec![("room@conference.test".to_owned(), new_item.to_owned())];
    preserve_bookmark_extensions(
        &mut items,
        &[("room@conference.test".to_owned(), previous_item.to_owned())],
    );
    let output = items.remove(0).1;
    roxmltree::Document::parse(&output).expect("well-formed bookmark item");
    output
}

#[test]
fn self_closing_conference_receives_the_extensions() {
    // The modern item built from a legacy bookmark without nick or password
    // is `<conference .../>`; the old `rfind("</conference>")` dropped the
    // extensions for it.
    assert_eq!(
        preserve(
            "<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1' name='Room'/></item>",
            &previous_with(STATE),
        ),
        format!("<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1' name='Room'>{STATE}</conference></item>")
    );
    assert_eq!(
        preserve(
            "<conference xmlns='urn:xmpp:bookmarks:1' />",
            &previous_with(STATE)
        ),
        format!("<conference xmlns='urn:xmpp:bookmarks:1' >{STATE}</conference>")
    );
}

#[test]
fn closing_tag_text_in_cdata_comments_text_and_attributes_is_not_an_insertion_point() {
    let new_item = concat!(
        "<item id='room@conference.test'>",
        "<conference xmlns='urn:xmpp:bookmarks:1' name='&lt;/conference&gt; a>b'>",
        "<nick>&lt;/conference&gt;</nick></conference>",
        "<note xmlns='urn:example:note'><![CDATA[</conference>]]></note>",
        "<!-- </conference> -->",
        "</item>"
    );
    assert_eq!(
        preserve(new_item, &previous_with(STATE)),
        new_item.replace(
            "</nick></conference>",
            &format!("</nick>{STATE}</conference>")
        )
    );
}

#[test]
fn previous_extensions_with_cdata_comments_and_closing_tag_text_are_copied_whole() {
    let extensions = concat!(
        "<extensions><state xmlns='urn:example:state' note='&lt;/extensions&gt; a>b'>",
        "<![CDATA[</conference></extensions>]]>&lt;/conference&gt;<!-- </item> --></state></extensions>"
    );
    assert_eq!(
        preserve(
            "<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'><nick>a</nick></conference></item>",
            &previous_with(extensions),
        ),
        format!("<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'><nick>a</nick>{extensions}</conference></item>")
    );
}

#[test]
fn only_the_first_direct_extensions_go_to_the_first_conference() {
    let previous = previous_with(&format!(
        "<nick><extensions>nested</extensions></nick>{STATE}<extensions><second xmlns='urn:x'/></extensions>"
    ));
    let new_item = concat!(
        "<item id='room@conference.test'>",
        "<conference xmlns='urn:xmpp:bookmarks:1'/>",
        "<conference xmlns='urn:xmpp:bookmarks:1'/>",
        "</item>"
    );
    assert_eq!(
        preserve(new_item, &previous),
        format!("<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'>{STATE}</conference><conference xmlns='urn:xmpp:bookmarks:1'/></item>")
    );
}

/// The previous item had no default namespace, so the copy also resets the
/// new conference's default: unprefixed payload names keep their meaning.
#[test]
fn inherited_prefixes_are_declared_on_the_copied_extensions() {
    let previous = concat!(
        "<item id='room@conference.test' xmlns:s='urn:example:state'>",
        "<b:conference xmlns:b='urn:xmpp:bookmarks:1'><b:extensions><s:state s:on='1'/></b:extensions></b:conference>",
        "</item>"
    );
    assert_eq!(
        preserve(
            "<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'/></item>",
            previous,
        ),
        "<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'><b:extensions xmlns:b='urn:xmpp:bookmarks:1' xmlns:s='urn:example:state' xmlns=''><s:state s:on='1'/></b:extensions></conference></item>"
    );
}

#[test]
fn items_with_extensions_or_without_a_conference_are_left_unchanged() {
    for new_item in [
        "<item id='room@conference.test'><conference xmlns='urn:xmpp:bookmarks:1'><extensions/></conference></item>".to_owned(),
        "<item id='room@conference.test'><conference xmlns='urn:other'/></item>".to_owned(),
        "<item id='room@conference.test'/>".to_owned(),
    ] {
        assert_eq!(preserve(&new_item, &previous_with(STATE)), new_item);
    }
    let mut malformed = vec![(
        "room@conference.test".to_owned(),
        "<item><conference xmlns='urn:xmpp:bookmarks:1'>".to_owned(),
    )];
    let before = malformed.clone();
    preserve_bookmark_extensions(
        &mut malformed,
        &[("room@conference.test".to_owned(), previous_with(STATE))],
    );
    assert_eq!(malformed, before);
}
