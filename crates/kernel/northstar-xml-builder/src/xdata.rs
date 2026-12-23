//! Submitted XEP-0004 data forms as strict input.

use crate::XmlElement;
use roxmltree::Node;
use std::collections::{HashMap, HashSet};

const XDATA_NS: &str = "jabber:x:data";

/// A form that is not a strict submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidForm;

/// Reads a submission of single-valued fields.
///
/// Interactive clients fill in the form they were offered and send it back,
/// so the parts that only describe the offered form are skipped: the form's
/// `title` and `instructions`, and a field's `required`, `desc` and `option`.
/// A field without a `value` was left blank and counts as absent. Everything
/// else is refused: a repeated field, a second value, markup inside a value,
/// foreign elements and oversized input.
pub fn strict_xdata_submit(
    form: Node<'_, '_>,
    expected_form_type: &str,
    allowed_fields: &[&str],
) -> Result<HashMap<String, String>, InvalidForm> {
    if form.tag_name().name() != "x"
        || form.tag_name().namespace() != Some(XDATA_NS)
        || form.attribute("type") != Some("submit")
        || form
            .attributes()
            .any(|attribute| attribute.name() != "type")
        || form.children().any(|child| {
            !child.is_element() && child.text().is_some_and(|text| !text.trim().is_empty())
        })
    {
        return Err(InvalidForm);
    }
    let mut values = HashMap::new();
    let mut seen = HashSet::new();
    for field in form.children().filter(|child| child.is_element()) {
        if field.tag_name().namespace() != Some(XDATA_NS) {
            return Err(InvalidForm);
        }
        match field.tag_name().name() {
            "field" => {}
            "title" | "instructions" => continue,
            _ => return Err(InvalidForm),
        }
        let variable = field.attribute("var").ok_or(InvalidForm)?;
        if variable.is_empty()
            || variable.len() > 256
            || field
                .attributes()
                .any(|attribute| !matches!(attribute.name(), "var" | "type" | "label"))
            || field.children().any(|child| {
                !child.is_element() && child.text().is_some_and(|text| !text.trim().is_empty())
            })
        {
            return Err(InvalidForm);
        }
        let value = submitted_value(field)?;
        // XEP-0004 ignores unknown fields; validate their shape and size first
        // so they remain subject to the same input limits.
        if variable != "FORM_TYPE" && !allowed_fields.contains(&variable) {
            continue;
        }
        if !seen.insert(variable) {
            return Err(InvalidForm);
        }
        // A submitted field may omit its type; a FORM_TYPE that names one must
        // still be the hidden field the form offered.
        if variable == "FORM_TYPE" && !matches!(field.attribute("type"), None | Some("hidden")) {
            return Err(InvalidForm);
        }
        if let Some(value) = value {
            values.insert(variable.to_owned(), value);
        }
    }
    if values.get("FORM_TYPE").map(String::as_str) != Some(expected_form_type) {
        return Err(InvalidForm);
    }
    Ok(values)
}

/// The one value of a submitted field, or `None` when it was left blank.
fn submitted_value(field: Node<'_, '_>) -> Result<Option<String>, InvalidForm> {
    let mut submitted = None;
    for child in field.children().filter(|child| child.is_element()) {
        if child.tag_name().namespace() != Some(XDATA_NS) {
            return Err(InvalidForm);
        }
        match child.tag_name().name() {
            "required" | "desc" | "option" => continue,
            "value" if submitted.is_none() => {}
            _ => return Err(InvalidForm),
        }
        if child.attributes().len() != 0 || child.children().any(|child| child.is_element()) {
            return Err(InvalidForm);
        }
        let value = child
            .children()
            .filter_map(|child| child.text())
            .collect::<String>();
        if value.len() > 4_096 {
            return Err(InvalidForm);
        }
        submitted = Some(value);
    }
    Ok(submitted)
}

pub fn xdata_field<'a, 'input>(form: Node<'a, 'input>, name: &str) -> Option<&'a str> {
    form.children()
        .find(|node| {
            node.is_element()
                && node.tag_name().name() == "field"
                && node.tag_name().namespace() == Some("jabber:x:data")
                && node.attribute("var") == Some(name)
        })
        .and_then(|node| crate::stanza::child_text(node, "value"))
}

/// An XEP-0004 boolean field holds neither `0`, `1`, `false` nor `true`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidXdataBool;

pub fn xdata_bool(
    form: Node<'_, '_>,
    name: &str,
) -> std::result::Result<Option<bool>, InvalidXdataBool> {
    match xdata_field(form, name) {
        None => Ok(None),
        Some("1" | "true") => Ok(Some(true)),
        Some("0" | "false") => Ok(Some(false)),
        Some(_) => Err(InvalidXdataBool),
    }
}

pub fn xdata_value_field(
    variable: &'static str,
    kind: &'static str,
    value: impl ToString,
) -> XmlElement {
    XmlElement::new("field")
        .attr("var", variable)
        .attr("type", kind)
        .child(XmlElement::new("value").text(value.to_string()))
}

pub fn bool_value(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

#[cfg(test)]
mod tests;
