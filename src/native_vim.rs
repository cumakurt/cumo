// SPDX-License-Identifier: AGPL-3.0-only
//! Anonymous service-content about metadata only; no login or inventory traversal.
use crate::{native_xml, protocol_checks::ResultRow};
pub const BODY: &str = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><RetrieveServiceContent xmlns=\"urn:vim25\"><_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent></s:Body></s:Envelope>";
pub fn selected(path: &str) -> bool {
    matches!(path, "/sdk" | "/sdk/")
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    selected(path).then(|| {
        crate::native_wire::failed(
            "native-vmware-version",
            "Virtualization API version advertisements",
            crate::native_wire::Error::InvalidResponse,
        )
    })
}
pub fn assess(path: &str, status: u16, body: &[u8]) -> Option<ResultRow> {
    let mut row = unavailable(path)?;
    row.details
        .insert("HTTP status".into(), vec![status.to_string()]);
    let details = (|| {
        if status != 200 {
            return None;
        }
        let root = native_xml::parse(body)?;
        if root.name != "Envelope"
            || ![
                "http://schemas.xmlsoap.org/soap/envelope/",
                "http://www.w3.org/2003/05/soap-envelope",
            ]
            .contains(&root.uri.as_str())
        {
            return None;
        }
        let body = root.child(&root.uri, "Body")?;
        let result = body
            .child("urn:vim25", "RetrieveServiceContentResponse")?
            .child("urn:vim25", "returnval")?;
        let about = result.child("urn:vim25", "about")?;
        let mut fields = std::collections::BTreeMap::new();
        for name in [
            "name",
            "fullName",
            "vendor",
            "version",
            "build",
            "apiType",
            "apiVersion",
            "osType",
            "licenseProductName",
            "licenseProductVersion",
            "localeVersion",
            "localeBuild",
        ] {
            let values: Vec<_> = about
                .children
                .iter()
                .filter(|node| node.uri == "urn:vim25" && node.name == name)
                .collect();
            if values.len() > 1 {
                return None;
            }
            if let Some(node) = values.first() {
                let raw = node.scalar()?;
                if raw.chars().any(|c| c.is_control() && !c.is_whitespace()) {
                    return None;
                }
                let value = raw.split_whitespace().collect::<Vec<_>>().join(" ");
                if value.len() > 380 {
                    return None;
                }
                if !value.is_empty() {
                    fields.insert(name.into(), vec![value]);
                }
            }
        }
        for required in ["name", "version", "apiVersion", "apiType"] {
            if !fields.contains_key(required) {
                return None;
            }
        }
        let api_type = fields.get("apiType")?.first()?;
        if !matches!(api_type.as_str(), "HostAgent" | "VirtualCenter") {
            return None;
        }
        Some(fields)
    })();
    if let Some(details) = details {
        row.status = "observed".into();
        row.details.extend(details);
        row.evidence="One pinned anonymous RetrieveServiceContent SOAP POST using the public urn:vim25 API 6.5 wire profile. A complete bounded namespace-correct SOAP response and required about fields were validated; faults, malformed XML and ambiguous fields remain unassessed. Names, software/API versions, build and OS type are advertisements, not verified installed product/OS or CVE proof. Instance UUIDs, raw XML and returned manager/object references were discarded. No login, VM/datastore/user inventory traversal, object operation, configuration write, credential or returned-target request was performed".into();
        row.recommendation="Review intended anonymous API metadata exposure and independently validate software/version applicability and authorization".into();
    }
    Some(row)
}
#[cfg(test)]
#[path = "native_vim_tests.rs"]
mod tests;
