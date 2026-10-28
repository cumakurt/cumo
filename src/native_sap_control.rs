// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit fixed read-only SAPControl SOAP operations.
use crate::{
    native_metadata::{Identity, Inventory, row, text},
    native_wire::{Endpoint, Error},
    native_xml::Element,
};
use std::{collections::BTreeMap, time::Duration};
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SAP: &str = "urn:SAPControl";
fn child<'a>(element: &'a Element, name: &str) -> Result<&'a Element, Error> {
    let mut matches = element
        .children
        .iter()
        .filter(|c| c.name == name && (c.uri.is_empty() || c.uri == SAP));
    let result = matches.next().ok_or(Error::InvalidResponse)?;
    if matches.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    Ok(result)
}
fn scalar(element: &Element, name: &str) -> Result<String, Error> {
    text(
        child(element, name)?
            .scalar()
            .ok_or(Error::InvalidResponse)?,
    )
}
pub(crate) fn parse(action: &str, body: &[u8]) -> Result<Inventory, Error> {
    let root = crate::native_xml::parse(body).ok_or(Error::InvalidResponse)?;
    if root.uri != SOAP || root.name != "Envelope" {
        return Err(Error::InvalidResponse);
    }
    let body = root.child(SOAP, "Body").ok_or(Error::InvalidResponse)?;
    if body.children.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let response = &body.children[0];
    let mut result = row(
        &format!("native-sapcontrol-{}", action.to_ascii_lowercase()),
        &format!("SAPControl {action} metadata"),
    );
    if response.uri == SOAP && response.name == "Fault" {
        result.row.evidence="The selected SOAP operation returned a Fault; no successful metadata or authorization outcome was inferred".into();
        return Ok(result);
    }
    if response.uri != SAP || response.name != format!("{action}Response") {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::new();
    let mut identity = Identity {
        source: format!("sapcontrol:{action}"),
        protocol: "SAPControl SOAP".into(),
        product: "SAP Start Service".into(),
        ..Default::default()
    };
    let container = match action {
        "GetVersionInfo" => "version",
        "GetInstanceProperties" => "properties",
        "GetProcessList" => "process",
        _ => return Err(Error::InvalidResponse),
    };
    let container = child(response, container)?;
    if container.children.len() > 32 {
        return Err(Error::ByteLimit);
    }
    let mut rows = Vec::new();
    let mut properties = std::collections::BTreeSet::new();
    for item in &container.children {
        if item.name != "item" || (!item.uri.is_empty() && item.uri != SAP) {
            return Err(Error::InvalidResponse);
        }
        match action {
            "GetVersionInfo" => {
                let filename = scalar(item, "Filename")?;
                let basename = filename
                    .rsplit(['\\', '/'])
                    .next()
                    .ok_or(Error::InvalidResponse)?;
                rows.push(format!(
                    "{}: {}",
                    text(basename)?,
                    scalar(item, "VersionInfo")?
                ));
            }
            "GetInstanceProperties" => {
                let property = scalar(item, "property")?;
                if !properties.insert(property.clone()) {
                    return Err(Error::InvalidResponse);
                }
                if [
                    "SAPSYSTEM",
                    "SAPSYSTEMNAME",
                    "SAPLOCALHOST",
                    "INSTANCE_NAME",
                    "CentralServices",
                ]
                .contains(&property.as_str())
                {
                    let value = scalar(item, "value")?;
                    if property == "SAPLOCALHOST" {
                        identity.hostname = Some(value.clone());
                    }
                    rows.push(format!("{property}={value}"));
                }
            }
            "GetProcessList" => {
                let name = scalar(item, "name")?;
                let status = scalar(item, "dispstatus")?;
                if !["GREEN", "YELLOW", "RED", "GRAY"].contains(&status.as_str()) {
                    return Err(Error::InvalidResponse);
                }
                rows.push(format!("{name}: {status}; {}", scalar(item, "textstatus")?));
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    fields.insert("Selected metadata advertisements".into(), rows);
    fields.insert("Coverage".into(),vec!["Returned entries only; process state and component version strings are advertisements. No installed SAP application release or effective access policy was verified".into()]);
    result.observed(identity, fields)?;
    Ok(result)
}
pub fn run(
    endpoint: Endpoint<'_>,
    path: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Inventory> {
    let deadline = crate::native_wire::deadline(timeout);
    ["GetVersionInfo", "GetInstanceProperties", "GetProcessList"]
        .into_iter()
        .map(|action| {
            (|| {
                let response = crate::native_http::sap_control_resource(
                    endpoint, path, action, deadline, active,
                )?;
                if ![200, 500].contains(&response.status) {
                    return Err(Error::InvalidResponse);
                }
                parse(action, &response.body)
            })()
            .unwrap_or_else(|error: Error| {
                let mut r = row(
                    &format!("native-sapcontrol-{}", action.to_ascii_lowercase()),
                    &format!("SAPControl {action} outcome"),
                );
                r.row.evidence = error.reason().into();
                r
            })
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn envelope(body: &str) -> Vec<u8> {
        format!("<s:Envelope xmlns:s='{SOAP}'><s:Body>{body}</s:Body></s:Envelope>").into_bytes()
    }
    #[test]
    fn version_and_process_items_preserve_component_scope_and_reject_duplicate_scalars() {
        let version = envelope(
            "<a:GetVersionInfoResponse xmlns:a='urn:SAPControl'><version><item><Filename>/private/sapstartsrv</Filename><VersionInfo>753, patch 123</VersionInfo></item></version></a:GetVersionInfoResponse>",
        );
        let result = parse("GetVersionInfo", &version).unwrap();
        assert!(
            result.row.details["Selected metadata advertisements"][0].contains("753, patch 123")
        );
        assert!(!format!("{:?}", result.row).contains("/private/"));
        assert!(result.identity.unwrap().version.is_none());
        let process = envelope(
            "<GetProcessListResponse xmlns='urn:SAPControl'><process><item><name>disp+work</name><dispstatus>GREEN</dispstatus><textstatus>Running</textstatus></item></process></GetProcessListResponse>",
        );
        assert_eq!(
            parse("GetProcessList", &process).unwrap().row.status,
            "observed"
        );
        let duplicate = envelope(
            "<GetProcessListResponse xmlns='urn:SAPControl'><process><item><name>one</name><name>two</name><dispstatus>GREEN</dispstatus><textstatus>Running</textstatus></item></process></GetProcessListResponse>",
        );
        assert!(parse("GetProcessList", &duplicate).is_err());
    }
    #[test]
    fn soap_namespaces_faults_duplicates_and_sensitive_properties_are_handled() {
        let response = envelope(
            "<GetInstancePropertiesResponse xmlns='urn:SAPControl'><properties><item><property>SAPLOCALHOST</property><value>fixture</value></item><item><property>DB_PASSWORD</property><value>SECRET</value></item></properties></GetInstancePropertiesResponse>",
        );
        let result = parse("GetInstanceProperties", &response).unwrap();
        assert_eq!(
            result.identity.unwrap().hostname.as_deref(),
            Some("fixture")
        );
        assert!(!format!("{:?}", result.row).contains("SECRET"));
        assert_eq!(
            parse(
                "GetVersionInfo",
                &envelope("<s:Fault><faultstring>Denied</faultstring></s:Fault>")
            )
            .unwrap()
            .row
            .status,
            "not_assessed"
        );
        assert!(parse("GetVersionInfo", &response).is_err());
        assert!(parse("GetVersionInfo", b"<!DOCTYPE x><x/>").is_err());
    }
}
