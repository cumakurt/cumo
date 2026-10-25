// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{finish, run as fixture};
use std::io::Write;
const XML: &str = "<GANGLIA_XML VERSION='3.7.2' SOURCE='gmond'><CLUSTER NAME='example' OWNER='PRIVATE' URL='https://ignored.invalid/PRIVATE'><HOST NAME='node.invalid' IP='192.0.2.1'><METRIC NAME='os_name' VAL='Example OS' TYPE='string'/><METRIC NAME='cpu_num' VAL='2' TYPE='uint16' UNITS='CPUs'/><METRIC NAME='load_one' VAL='0.25' TYPE='float'/><METRIC NAME='secret' VAL='PRIVATE' TYPE='string'/></HOST></CLUSTER></GANGLIA_XML>";
#[test]
fn passive_monitoring_xml_decodes_latin1_and_inert_dtd_without_entity_or_returned_host_access() {
    let mut response=b"<?xml version='1.0' encoding='ISO-8859-1' standalone='yes'?>\n<!DOCTYPE GANGLIA_XML [<!ELEMENT GANGLIA_XML (CLUSTER)*><!ATTLIST GANGLIA_XML VERSION CDATA #REQUIRED>]>\n".to_vec();
    response.extend(
        XML.replace("Example OS", "Exemplé OS")
            .chars()
            .map(|ch| ch as u8),
    );
    let rows = fixture("Ganglia", move |mut socket| {
        socket.write_all(&response).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Selected metric advertisements"][0].contains("Exemplé OS"));
    assert!(rows[0].details["Snapshot coverage"][0].contains("3 selected typed metrics"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Ganglia")
    );
}
#[test]
fn monitoring_xml_rejects_entities_external_dtd_duplicate_metrics_and_invalid_numeric_types() {
    for text in [
        format!("<!DOCTYPE GANGLIA_XML SYSTEM 'https://ignored.invalid/dtd'>{XML}"),
        format!("<!DOCTYPE GANGLIA_XML [<!ENTITY leak SYSTEM 'file:///ignored'>]>{XML}"),
        format!("<!DOCTYPE GANGLIA_XML [<!ATTLIST X Y CDATA '&leak;'>]>{XML}"),
        XML.replace("NAME='secret'", "NAME='cpu_num'"),
        XML.replace("VAL='2'", "VAL='65536'"),
        XML.replace("VAL='0.25'", "VAL='NaN'"),
        XML.replace("IP='192.0.2.1'", "IP='outside.invalid'"),
        XML.replace("SOURCE='gmond'", "SOURCE='unknown'"),
        format!("<?xml version='1.0' encoding='UTF-16'?>{XML}"),
    ] {
        assert!(
            parse(text.as_bytes()).is_err(),
            "accepted unsupported snapshot"
        );
    }
    assert!(document(b"<!DOCTYPE GANGLIA_XML [<!ELEMENT X (Y)>]><GANGLIA_XML/>").is_ok());
    let mut incomplete = XML.as_bytes().to_vec();
    incomplete.pop();
    assert!(parse(&incomplete).is_err());
}

#[test]
fn monitoring_snapshot_display_limits_are_explicit_and_preserve_saved_schema_bounds() {
    let mut xml =
        String::from("<GANGLIA_XML VERSION='3.7.2' SOURCE='gmond'><CLUSTER NAME='example'>");
    for index in 1..=100 {
        xml.push_str(&format!("<HOST NAME='node{index}.invalid' IP='192.0.2.{index}'><METRIC NAME='cpu_num' VAL='2' TYPE='uint16'/></HOST>"));
    }
    xml.push_str("</CLUSTER></GANGLIA_XML>");
    let details = parse(xml.as_bytes()).unwrap();
    assert_eq!(details["Host advertisements"].len(), 16);
    assert_eq!(details["Selected metric advertisements"].len(), 96);
    assert!(details["Display limit"][0].starts_with("88 "));
    assert!(details["Snapshot coverage"][0].contains("100 host records"));
    assert!(details.values().flatten().all(|value| value.len() <= 512));
    assert!(
        details
            .iter()
            .map(|(key, values)| key.len() + values.iter().map(String::len).sum::<usize>())
            .sum::<usize>()
            < crate::protocol_checks::DETAIL_BUDGET
    );
}
