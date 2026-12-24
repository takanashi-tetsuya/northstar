//! XMPP adapter of the upload context: XEP-0363 slot requests from client sessions.

#![forbid(unsafe_code)]

pub use self::protocol_session::UploadHandlers;
pub use self::session_host::UploadSessionHost;

mod protocol_session;
mod session_host;

use northstar_upload_application::{
    UploadSlotAdmission, UploadSlotLimits, UploadSlotRequestCommand,
};
use northstar_xml_builder::stanza::{iq_error, iq_error_from, iq_result_from};
use northstar_xml_builder::XmlElement;

/// What a client session provides to the XEP-0363 slot handler.
pub trait UploadSlotSession: Sync {
    /// The authenticated account's user id, or `None` before authentication.
    fn upload_user_id(&self) -> Option<uuid::Uuid>;
    /// The upload service's domain (`upload.<local domain>`).
    fn upload_service_domain(&self) -> String;
    /// The public base URL slots are built on.
    fn upload_public_url(&self) -> &str;
    /// The configured limits a slot request is admitted against.
    fn upload_slot_limits(&self) -> UploadSlotLimits;
    /// The storage backend new slots are recorded with.
    fn upload_storage_backend(&self) -> &'static str;
    /// Reserves a slot through the upload application service.
    fn reserve_upload_slot(
        &self,
        command: UploadSlotRequestCommand<'_>,
    ) -> impl std::future::Future<Output = anyhow::Result<UploadSlotAdmission>> + Send;
}

/// The upload service domain of the node serving `local_domain`.
pub fn upload_service_domain(local_domain: &str) -> String {
    northstar_xmpp_types::jid::prepare_domainpart(&format!("upload.{local_domain}"))
        .expect("configured XMPP domain must form a valid upload service domain")
}

fn file_too_large(id: &str, from: &str, maximum: u64) -> String {
    XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "error")
        .attr("id", id)
        .attr("from", from)
        .child(
            XmlElement::new("error")
                .attr("type", "modify")
                .child(XmlElement::namespaced(
                    "not-acceptable",
                    "urn:ietf:params:xml:ns:xmpp-stanzas",
                ))
                .child(
                    XmlElement::namespaced("file-too-large", northstar_xep_0363::NAMESPACE)
                        .child(XmlElement::new("max-file-size").text(maximum.to_string())),
                ),
        )
        .finish()
}

/// Answers one XEP-0363 slot request with the reply stanza.
pub async fn http_upload_slot<S: UploadSlotSession>(
    session: &S,
    id: &str,
    to: Option<&str>,
    request: roxmltree::Node<'_, '_>,
) -> anyhow::Result<String> {
    let Some(user_id) = session.upload_user_id() else {
        return Ok(iq_error(id, "not-authorized"));
    };
    let upload_domain = session.upload_service_domain();
    if !to.is_some_and(|value| {
        northstar_xmpp_types::jid::CanonicalJid::parse_bare(value).is_ok_and(|target| {
            target.localpart().is_none() && target.domainpart() == upload_domain
        })
    }) {
        return Ok(iq_error(id, "service-unavailable"));
    }
    let upload = match northstar_xep_0363::parse_request(request) {
        Ok(upload) => upload,
        Err(error) => {
            let condition = match error {
                northstar_xep_0363::ValidationError::UnsupportedChild => "feature-not-implemented",
                northstar_xep_0363::ValidationError::InvalidMetadata => "not-acceptable",
                northstar_xep_0363::ValidationError::UnexpectedElement
                | northstar_xep_0363::ValidationError::MalformedRequest
                | northstar_xep_0363::ValidationError::InvalidResponseValue => "bad-request",
            };
            return Ok(iq_error_from(id, &upload_domain, condition));
        }
    };
    let limits = session.upload_slot_limits();
    if upload.size > limits.max_file_bytes {
        return Ok(file_too_large(id, &upload_domain, limits.max_file_bytes));
    }
    let (slot_id, token) = match session
        .reserve_upload_slot(UploadSlotRequestCommand {
            user_id,
            filename: upload.filename,
            content_type: upload.content_type,
            size: upload.size,
            max_files_per_user: limits.max_files_per_user,
            max_bytes_per_user: limits.max_bytes_per_user,
            storage_backend: session.upload_storage_backend(),
            max_retained_files: limits.max_retained_files,
            max_retained_bytes: limits.max_retained_bytes,
            max_pending_jobs: limits.max_pending_jobs,
        })
        .await?
    {
        UploadSlotAdmission::Reserved { id, bearer_token } => (id, bearer_token),
        UploadSlotAdmission::CapacityExceeded => {
            return Ok(iq_error_from(id, &upload_domain, "resource-constraint"));
        }
        UploadSlotAdmission::Busy => {
            // Same wait-type answer as exhaustion; only the log differs so
            // operators can tell contention from a full deployment.
            tracing::debug!("upload slot reservation contended; asked client to retry");
            return Ok(iq_error_from(id, &upload_domain, "resource-constraint"));
        }
        UploadSlotAdmission::OwnerInactive => {
            return Ok(iq_error_from(id, &upload_domain, "forbidden"));
        }
    };
    let put_url = format!("{}/api/v1/upload/{}", session.upload_public_url(), slot_id);
    let mut get_url = format!("{}/uploads/{}", session.upload_public_url(), slot_id);
    if let Some(name) = url_file_name(upload.filename) {
        get_url.push('/');
        get_url.push_str(&name);
    }
    let slot = match northstar_xep_0363::build_slot(&put_url, &token, &get_url) {
        Ok(slot) => slot,
        Err(error) => {
            tracing::error!(?error, "refused to build an invalid XEP-0363 upload slot");
            return Ok(iq_error_from(id, &upload_domain, "internal-server-error"));
        }
    };
    Ok(iq_result_from(id, &upload_domain, &slot))
}

/// The requested file name as the last segment of the download address, as
/// other servers have it. Applications take the name and the kind of the file
/// from there; for an encrypted file they have nothing else to go by. The
/// server finds the file by its ID alone.
fn url_file_name(filename: &str) -> Option<String> {
    use std::fmt::Write;
    let filename = filename.trim();
    // Clients resolve these two as directions, not as names.
    if matches!(filename, "" | "." | "..") {
        return None;
    }
    let mut encoded = String::with_capacity(filename.len());
    for byte in filename.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to a string cannot fail");
        }
    }
    Some(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use roxmltree::Document;

    #[test]
    fn download_address_ends_with_the_requested_file_name() {
        for (filename, segment) in [
            ("IMG_2026-12-24.jpg", Some("IMG_2026-12-24.jpg")),
            (
                "tr\u{e8}s cool?#&<'.png",
                Some("tr%C3%A8s%20cool%3F%23%26%3C%27.png"),
            ),
            ("100%.txt", Some("100%25.txt")),
            (".", None),
            ("..", None),
        ] {
            assert_eq!(url_file_name(filename).as_deref(), segment, "{filename}");
        }
    }

    fn parse(xml: &str) -> std::result::Result<(String, String, u64), &'static str> {
        let document = Document::parse(xml).unwrap();
        northstar_xep_0363::parse_request(document.root_element())
            .map_err(|error| match error {
                northstar_xep_0363::ValidationError::UnsupportedChild => "feature-not-implemented",
                northstar_xep_0363::ValidationError::InvalidMetadata => "not-acceptable",
                _ => "bad-request",
            })
            .map(|request| {
                (
                    request.filename.to_owned(),
                    request.content_type.to_owned(),
                    request.size,
                )
            })
    }

    #[test]
    fn upload_request_is_strict_and_size_is_positive() {
        assert_eq!(
            parse("<request xmlns='urn:xmpp:http:upload:0' filename='cipher.bin' size='12'/>"),
            Ok((
                "cipher.bin".to_owned(),
                "application/octet-stream".to_owned(),
                12,
            ))
        );
        for xml in [
            "<request xmlns='urn:xmpp:http:upload:0' filename='a' size='0'/>",
            "<request xmlns='urn:xmpp:http:upload:0' filename='a' size='-1'/>",
            "<request xmlns='urn:xmpp:http:upload:0' filename='a' size='1' unknown='x'/>",
            "<request xmlns='urn:xmpp:http:upload:0' xmlns:x='urn:example' filename='a' size='1' x:content-type='text/plain'/>",
            "<request xmlns='urn:xmpp:http:upload:0' filename='a' size='1'>text</request>",
            "<request xmlns='urn:xmpp:http:upload:0' filename='a/b' size='1'/>",
            "<request xmlns='urn:xmpp:http:upload:0' filename='a' size='1' content-type=' text/plain'/>",
        ] {
            assert!(parse(xml).is_err(), "{xml}");
        }
        assert_eq!(
            parse(
                "<request xmlns='urn:xmpp:http:upload:0' filename='a' size='1'><profile xmlns='urn:xmpp:http:upload:purpose:0'/></request>"
            ),
            Err("feature-not-implemented")
        );
    }

    struct AdmissionSession(UploadSlotAdmission);

    impl UploadSlotSession for AdmissionSession {
        fn upload_user_id(&self) -> Option<uuid::Uuid> {
            Some(uuid::Uuid::nil())
        }
        fn upload_service_domain(&self) -> String {
            "upload.example.test".to_owned()
        }
        fn upload_public_url(&self) -> &str {
            "https://example.test"
        }
        fn upload_slot_limits(&self) -> UploadSlotLimits {
            UploadSlotLimits {
                max_file_bytes: 1024,
                max_files_per_user: 10,
                max_bytes_per_user: 4096,
                max_retained_files: 100,
                max_retained_bytes: 40960,
                max_pending_jobs: 128,
            }
        }
        fn upload_storage_backend(&self) -> &'static str {
            "local"
        }
        async fn reserve_upload_slot(
            &self,
            _command: UploadSlotRequestCommand<'_>,
        ) -> anyhow::Result<UploadSlotAdmission> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn every_denied_admission_has_its_own_stanza_condition() {
        let request = Document::parse(
            "<request xmlns='urn:xmpp:http:upload:0' filename='cipher.bin' size='12'/>",
        )
        .unwrap();
        for (admission, condition, error_type) in [
            (
                UploadSlotAdmission::CapacityExceeded,
                "resource-constraint",
                "wait",
            ),
            (UploadSlotAdmission::Busy, "resource-constraint", "wait"),
            (UploadSlotAdmission::OwnerInactive, "forbidden", "auth"),
        ] {
            let reply = http_upload_slot(
                &AdmissionSession(admission.clone()),
                "slot-1",
                Some("upload.example.test"),
                request.root_element(),
            )
            .await
            .unwrap();
            let document = Document::parse(&reply).unwrap();
            let error = document
                .root_element()
                .children()
                .find(|child| child.has_tag_name("error"))
                .unwrap_or_else(|| panic!("{admission:?} must answer with an error: {reply}"));
            assert_eq!(error.attribute("type"), Some(error_type), "{admission:?}");
            assert!(
                error.children().any(|child| child.has_tag_name(condition)),
                "{admission:?} must answer {condition}: {reply}"
            );
        }
    }

    #[test]
    fn oversized_error_exposes_the_advertised_limit() {
        let xml = file_too_large("slot-1", "upload.example.test", 25_000_000);
        assert!(xml.contains("<file-too-large xmlns='urn:xmpp:http:upload:0'>"));
        assert!(xml.contains("<max-file-size>25000000</max-file-size>"));
        assert!(xml.contains("from='upload.example.test'"));
    }

    #[test]
    fn upload_slot_escapes_urls_and_authorization_text_structurally() {
        let put = "https://example.test/put?a='&b=<evil>";
        let token = "token<&already-&amp;";
        let get = "https://example.test/get?'&x=1";
        let xml = northstar_xep_0363::build_slot(put, token, get).unwrap();
        let document = Document::parse(&xml).unwrap();
        let slot = document.root_element();
        let put_element = slot
            .children()
            .find(|child| child.has_tag_name("put"))
            .unwrap();
        let header = put_element
            .children()
            .find(|child| child.has_tag_name("header"))
            .unwrap();
        let get_element = slot
            .children()
            .find(|child| child.has_tag_name("get"))
            .unwrap();
        let expected_authorization = format!("Bearer {token}");
        assert_eq!(put_element.attribute("url"), Some(put));
        assert_eq!(header.text(), Some(expected_authorization.as_str()));
        assert_eq!(get_element.attribute("url"), Some(get));
        assert_eq!(
            slot.descendants()
                .filter(|node| node.has_tag_name("evil"))
                .count(),
            0
        );
    }
}
