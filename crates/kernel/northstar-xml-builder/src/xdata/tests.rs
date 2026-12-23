use super::*;

#[test]
fn test_strict_xdata_submit() {
    let allowed = &["username", "password"];

    // Valid form
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field><field var='username'><value>user1</value></field></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert!(res.is_ok());

    // Adjacent text/CDATA nodes are concatenated, never silently
    // truncated to the first XML text node.
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field><field var='username'><value>us<![CDATA[er1]]></value></field></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert_eq!(
        res.unwrap().get("username").map(String::as_str),
        Some("user1")
    );

    // Wrong FORM_TYPE
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>wrong</value></field><field var='username'><value>user1</value></field></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert!(res.is_err());

    // Multivalue
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field><field var='username'><value>user1</value><value>user2</value></field></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert!(res.is_err());

    // Duplicate field
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field><field var='username'><value>user1</value></field><field var='username'><value>user2</value></field></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert!(res.is_err());

    // XEP-0004 requires unknown submitted fields to be ignored.
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field><field var='unknown'><value>user1</value></field></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert!(res.is_ok_and(|values| !values.contains_key("unknown")));

    // Mixed namespace
    let xml = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field><bad xmlns='other'/></x>";
    let doc = roxmltree::Document::parse(xml).unwrap();
    let res = strict_xdata_submit(doc.root_element(), "jabber:iq:register", allowed);
    assert!(res.is_err());
}

fn submit(fields: &str) -> Result<HashMap<String, String>, InvalidForm> {
    let xml = format!("<x xmlns='jabber:x:data' type='submit'>{fields}</x>");
    let document = roxmltree::Document::parse(&xml).unwrap();
    strict_xdata_submit(
        document.root_element(),
        "jabber:iq:register",
        &["username", "password", "invite"],
    )
}

const FORM_TYPE: &str =
    "<field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field>";

/// Gajim (nbxmpp) turns the offered form into its submission, so the
/// `required` markers stay and a blank optional field has no value.
#[test]
fn a_filled_in_copy_of_the_offered_form_is_a_submission() {
    let values = submit(&format!(
        "<title>Account</title><instructions>Choose a name.</instructions>{FORM_TYPE}\
         <field var='username' type='text-single' label='Username'><value>alice</value><required/></field>\
         <field var='password' type='text-private' label='Password'><required/><desc>Secret</desc><value>long enough</value></field>\
         <field var='invite' type='text-private' label='Invitation (optional)'/>"
    ))
    .unwrap();
    assert_eq!(values.get("username").map(String::as_str), Some("alice"));
    assert_eq!(
        values.get("password").map(String::as_str),
        Some("long enough")
    );
    assert!(!values.contains_key("invite"));
}

#[test]
fn a_submitted_form_type_may_omit_its_field_type() {
    let untyped = "<field var='FORM_TYPE'><value>jabber:iq:register</value></field>";
    assert!(submit(untyped).is_ok());
    let visible =
        "<field var='FORM_TYPE' type='text-single'><value>jabber:iq:register</value></field>";
    assert_eq!(submit(visible), Err(InvalidForm));
    assert_eq!(
        submit("<field var='FORM_TYPE' type='hidden'/>"),
        Err(InvalidForm)
    );
}

#[test]
fn the_tolerated_form_parts_do_not_relax_the_submission() {
    for fields in [
        // A blank field and a filled one are still the same field twice.
        "<field var='username'/><field var='username'><value>alice</value></field>",
        "<field var='username'><value>alice</value><required/><value>bob</value></field>",
        "<field var='username'><value>al<b/>ice</value></field>",
        "<field var='username'><value>alice</value><required xmlns='other'/></field>",
        "<field var='username'><value>alice</value><unknown/></field>",
        "<title xmlns='other'>Account</title>",
        "<reported/>",
    ] {
        assert_eq!(
            submit(&format!("{FORM_TYPE}{fields}")),
            Err(InvalidForm),
            "{fields}"
        );
    }
    let oversized = "a".repeat(4_097);
    assert_eq!(
        submit(&format!(
            "{FORM_TYPE}<field var='unknown'><value>{oversized}</value></field>"
        )),
        Err(InvalidForm)
    );
}
