// SPDX-License-Identifier: AGPL-3.0-only
//! Root-resource AJP context using shared strict HTTP authentication/metadata parsers.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
pub fn authentication(status: u16, fields: &[(String, String)]) -> Option<ResultRow> {
    let mut row = crate::native_http_metadata::authentication_scope(status, fields)?;
    row.id = "native-ajp-auth".into();
    row.title = "AJP selected-root authentication advertisements".into();
    row.evidence="Origin/proxy authentication schemes from the existing completely framed root-path AJP HEAD response. Shared challenge parsing excludes realm/nonce/token parameters and rejects malformed framing. Schemes, including status401/407 challenges, are advertisements only; absence outside this resource, connector-secret requirements, credential acceptance and effective enforcement are not inferred. No credential, new request, request attribute, secret guessing, bypass, realm retention or returned URL occurs".into();
    Some(row)
}
fn mime(fields: &[(String, String)]) -> Option<&str> {
    let types = fields
        .iter()
        .filter(|(name, _)| name == "content-type")
        .collect::<Vec<_>>();
    if types.len() != 1
        || fields.iter().any(|(name, value)| {
            name == "content-encoding" && !value.eq_ignore_ascii_case("identity")
        })
    {
        return None;
    }
    Some(types[0].1.split(';').next()?.trim())
}
pub fn permits_get(status: u16, fields: &[(String, String)]) -> bool {
    status == 200
        && mime(fields).is_some_and(|m| {
            matches!(
                m.to_ascii_lowercase().as_str(),
                "text/html" | "text/plain" | "application/json" | "text/xml" | "application/xml"
            )
        })
}
pub fn unavailable() -> ResultRow {
    ResultRow{id:"native-ajp-request".into(),title:"Selected AJP root representation metadata".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported selected-root representation within the shared AJP budget; content, effective access and vulnerability status remain unassessed".into(),..Default::default()}
}
pub fn representation(status: u16, fields: &[(String, String)], body: &[u8]) -> ResultRow {
    let mut row = unavailable();
    let result = (|| {
        if body.len() > 32768 || !permits_get(status, fields) {
            return None;
        }
        let mime = mime(fields)?.to_ascii_lowercase();
        let summary = match mime.as_str() {
            "application/json" => {
                let value = crate::native_json::parse(body)?;
                if let Some(object) = value.as_object() {
                    format!(
                        "JSON object; {} immediate fields; names/values discarded",
                        object.len()
                    )
                } else if let Some(array) = value.as_array() {
                    format!(
                        "JSON array; {} immediate values; contents discarded",
                        array.len()
                    )
                } else {
                    "JSON scalar; value discarded".into()
                }
            }
            "text/xml" | "application/xml" => {
                let root = crate::native_xml::parse(body)?;
                format!(
                    "Complete bounded XML; {} immediate child elements; names/values discarded",
                    root.children.len()
                )
            }
            "text/html" | "text/plain" => {
                let text = std::str::from_utf8(body).ok()?;
                if text
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
                {
                    return None;
                }
                format!(
                    "UTF-8 text; {} line fragments; arbitrary content discarded",
                    text.lines().count()
                )
            }
            _ => return None,
        };
        Some(BTreeMap::from([
            ("Selected response status".into(), vec![status.to_string()]),
            ("Representation media type".into(), vec![mime]),
            (
                "Representation measurement".into(),
                vec![format!("{} bytes; {summary}", body.len())],
            ),
        ]))
    })();
    if let Some(details) = result {
        row.status = "observed".into();
        row.details = details;
        row.evidence="A successful current root-path HEAD with one supported media-type advertisement gates one root-only AJP GET. Complete bounded SEND_HEADERS, body-frame lengths and END_RESPONSE are required; body bytes and shared connection deadline are capped. Only type/size/shape measurements are retained; arbitrary response content, JSON/XML names/values and secrets are discarded. No request attributes, include/file path, query, credentials, connector secret, redirect, returned resource, write method, method tampering or proxy/bypass operation occurs. This one root response is not a general access-control, trust, product, OS or vulnerability conclusion".into();
    }
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn challenge_parameters_are_discarded_and_malformed_schemes_remain_unassessed() {
        let fields = vec![(
            "www-authenticate".into(),
            "Digest realm=\"PRIVATE\", nonce=\"SECRET\", Basic realm=\"PRIVATE\"".into(),
        )];
        let row = authentication(401, &fields).unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Origin challenge schemes"], ["Digest", "Basic"]);
        let json = serde_json::to_string(&row).unwrap();
        assert!(!json.contains("PRIVATE"));
        assert!(!json.contains("SECRET"));
        assert!(authentication(200, &[]).is_none());
    }
    #[test]
    fn root_representation_keeps_only_shape_and_rejects_denials_duplicates_and_executable_xml() {
        let fields = vec![("content-type".into(), "application/json".into())];
        let row = representation(200, &fields, br#"{"PRIVATE_KEY":"SECRET"}"#);
        assert_eq!(row.status, "observed");
        assert!(!serde_json::to_string(&row).unwrap().contains("SECRET"));
        assert_eq!(representation(401, &fields, b"{}").status, "not_assessed");
        assert_eq!(
            representation(200, &fields, br#"{"x":1,"x":2}"#).status,
            "not_assessed"
        );
        let mut duplicate = fields.clone();
        duplicate.extend(fields);
        assert!(!permits_get(200, &duplicate));
        assert_eq!(
            representation(
                200,
                &[("content-type".into(), "text/xml".into())],
                b"<!DOCTYPE root SYSTEM 'http://invalid'><root/>"
            )
            .status,
            "not_assessed"
        );
    }
}
