//! Hostile-input regressions for `replace_vcard_temp_photo` (`ARCH-XML`):
//! the new `PHOTO` must land inside the vCard root element, whatever closing
//! tag text appears elsewhere in the stored card.

use super::replace_vcard_temp_photo;

const PHOTO: &str = "<PHOTO><TYPE>image/png</TYPE><BINVAL>new</BINVAL></PHOTO>";

fn replaced(existing: &str) -> String {
    let output = replace_vcard_temp_photo(existing, Some("image/png"), Some("new"));
    let document = roxmltree::Document::parse(&output).expect("well-formed vCard");
    let photos = document
        .root_element()
        .children()
        .filter(|child| {
            child.is_element()
                && child.tag_name().name() == "PHOTO"
                && child.tag_name().namespace() == Some("vcard-temp")
        })
        .collect::<Vec<_>>();
    assert_eq!(photos.len(), 1, "{output}");
    assert_eq!(
        photos[0]
            .children()
            .find(|child| child.has_tag_name(("vcard-temp", "BINVAL")))
            .and_then(|binval| binval.text()),
        Some("new"),
        "{output}"
    );
    output
}

#[test]
fn closing_tag_text_after_the_root_does_not_receive_the_photo() {
    // The old `rfind("</")` inserted the photo into this trailing comment.
    assert_eq!(
        replaced("<vCard xmlns='vcard-temp'><FN>a</FN></vCard><!-- </vCard> -->"),
        format!("<vCard xmlns='vcard-temp'><FN>a</FN>{PHOTO}</vCard><!-- </vCard> -->")
    );
    assert_eq!(
        replaced("<!-- <vCard> --><vCard xmlns='vcard-temp'><FN>a</FN></vCard>\n<?pi </vCard>?>"),
        format!(
            "<!-- <vCard> --><vCard xmlns='vcard-temp'><FN>a</FN>{PHOTO}</vCard>\n<?pi </vCard>?>"
        )
    );
}

#[test]
fn cdata_comments_text_and_attribute_values_are_copied_unchanged() {
    let existing = concat!(
        "<vCard xmlns='vcard-temp' version='&lt;/vCard&gt; a>b'>",
        "<NOTE><![CDATA[</vCard><PHOTO>fake</PHOTO>]]></NOTE>",
        "<!-- </vCard> -->",
        "<FN>&lt;/vCard&gt;</FN>",
        "</vCard>"
    );
    assert_eq!(
        replaced(existing),
        format!(
            "{}{PHOTO}</vCard>",
            existing.strip_suffix("</vCard>").unwrap()
        )
    );
}

#[test]
fn self_closing_root_keeps_its_attributes() {
    assert_eq!(
        replaced("<vCard xmlns='vcard-temp' version='3.0' xml:lang='en' />"),
        format!("<vCard xmlns='vcard-temp' version='3.0' xml:lang='en' >{PHOTO}</vCard>")
    );
    let cleared = "<vCard xmlns='vcard-temp' version='3.0'/>";
    assert_eq!(replace_vcard_temp_photo(cleared, None, None), cleared);
}

#[test]
fn every_direct_photo_is_replaced_and_other_children_stay_in_order() {
    let existing = concat!(
        "<vCard xmlns='vcard-temp'>",
        "<PHOTO><BINVAL>a</BINVAL></PHOTO><FN>1</FN><PHOTO/><FN>2</FN>",
        "<x:PHOTO xmlns:x='urn:other'/><ADR><PHOTO>nested</PHOTO></ADR>",
        "</vCard>"
    );
    assert_eq!(
        replaced(existing),
        format!(
            "<vCard xmlns='vcard-temp'><FN>1</FN><FN>2</FN><x:PHOTO xmlns:x='urn:other'/><ADR><PHOTO>nested</PHOTO></ADR>{PHOTO}</vCard>"
        )
    );
    assert_eq!(
        replace_vcard_temp_photo(existing, None, None),
        "<vCard xmlns='vcard-temp'><FN>1</FN><FN>2</FN><x:PHOTO xmlns:x='urn:other'/><ADR><PHOTO>nested</PHOTO></ADR></vCard>"
    );
}

#[test]
fn prefixed_root_gets_a_photo_in_the_vcard_namespace() {
    // The old insertion wrote an unqualified PHOTO, which is in no namespace
    // under a prefixed root.
    let photo = "<PHOTO xmlns='vcard-temp'><TYPE>image/png</TYPE><BINVAL>new</BINVAL></PHOTO>";
    assert_eq!(
        replaced("<v:vCard xmlns:v='vcard-temp'><v:FN>a</v:FN></v:vCard>"),
        format!("<v:vCard xmlns:v='vcard-temp'><v:FN>a</v:FN>{photo}</v:vCard>")
    );
    assert_eq!(
        replaced("<v:vCard xmlns:v='vcard-temp' xmlns='urn:other'/>"),
        format!("<v:vCard xmlns:v='vcard-temp' xmlns='urn:other'>{photo}</v:vCard>")
    );
}

#[test]
fn photo_values_are_escaped() {
    let output = replace_vcard_temp_photo(
        "<vCard xmlns='vcard-temp'/>",
        Some("image/png'><x/>"),
        Some("</vCard>&"),
    );
    assert_eq!(
        output,
        "<vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png'&gt;&lt;x/&gt;</TYPE><BINVAL>&lt;/vCard&gt;&amp;</BINVAL></PHOTO></vCard>"
    );
}
