// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn xml_namespaces_cdata_entities_and_attribute_scopes_are_preserved() {
    let root=parse(br#"<?xml version="1.0" encoding="UTF-8"?><s:root xmlns:s="urn:r" xmlns="urn:default" plain="x&amp;y"><node><![CDATA[a<b]]>&#x20;&quot;end&quot;</node><s:node xmlns="">other</s:node></s:root>"#).unwrap();
    assert_eq!(root.uri, "urn:r");
    assert_eq!(root.attributes[&(String::new(), "plain".into())], "x&y");
    assert_eq!(
        root.child("urn:default", "node").unwrap().scalar(),
        Some("a<b \"end\"")
    );
    assert!(root.child("urn:r", "node").is_some());
}
#[test]
fn xml_rejects_external_entities_duplicate_attributes_unbound_prefixes_and_truncation() {
    for text in [
        "<!DOCTYPE a SYSTEM 'file:///private'><a/>",
        "<!DOCTYPE a [<!ENTITY x 'secret'>]><a>&x;</a>",
        "<a x='1' x='2'/>",
        "<p:a/>",
        "<a xmlns:x='urn:same' xmlns:y='urn:same' x:k='1' y:k='2'/>",
        "<a><b></a>",
        "<a/ ><b/>",
        "< a/>",
        "<a>&unknown;</a>",
        "<a>&#0;</a>",
        "<a/><a/>",
        "<a><!--bad--comment--></a>",
        "<a>]]></a>",
        "<a><!--bad\0comment--></a>",
    ] {
        assert!(parse(text.as_bytes()).is_none(), "{text}");
    }
    let good = b"<root xmlns='urn:r'><name>value</name></root>";
    for size in 0..good.len() {
        assert!(parse(&good[..size]).is_none());
    }
}
#[test]
fn xml_size_depth_node_and_unsupported_encoding_limits_do_not_resolve_resources() {
    assert!(parse(&vec![b' '; 32769]).is_none());
    assert!(parse(format!("{}{}", "<a>".repeat(17), "</a>".repeat(17)).as_bytes()).is_none());
    assert!(parse(format!("<a>{}</a>", "<b/>".repeat(513)).as_bytes()).is_none());
    assert!(parse(b"<?xml version='1.0' encoding='UTF-16'?><a/>").is_none());
    assert!(parse(b"<a>&#xD800;</a>").is_none());
}
#[test]
fn qname_values_use_their_own_element_namespace_scope_and_preserve_sibling_bindings() {
    let root = super::parse(br#"<root xmlns:p="urn:parent"><first xmlns:p="urn:first" xmlns="urn:default">p:Device</first><second>p:Device</second></root>"#).unwrap();
    let first = &root.children[0];
    let second = &root.children[1];
    assert_eq!(
        first.expanded_name("p:Device"),
        Some(("urn:first", "Device"))
    );
    assert_eq!(
        second.expanded_name("p:Device"),
        Some(("urn:parent", "Device"))
    );
    assert_eq!(
        first.expanded_name("Device"),
        Some(("urn:default", "Device"))
    );
    assert_eq!(second.expanded_name("Device"), Some(("", "Device")));
    assert_eq!(
        root.expanded_name("p:Device"),
        Some(("urn:parent", "Device"))
    );
    for invalid in ["missing:Device", "p:x:y", ":Device", "p:Device/other"] {
        assert!(first.expanded_name(invalid).is_none());
    }
}
