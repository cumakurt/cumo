// SPDX-License-Identifier: AGPL-3.0-only
//! Offline selected XML feed advertisements. Links and item bodies stay inert.
use crate::{
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::BTreeMap;
const ATOM: &str = "http://www.w3.org/2005/Atom";
fn text(node: &Element) -> Option<String> {
    let value = node.scalar()?;
    (!value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}
fn scalar_present(node: &Element, namespace: &str, name: &str) -> Option<()> {
    let value = node.child(namespace, name)?.scalar()?;
    (!value.is_empty() && value.len() <= 2048).then_some(())
}
pub fn assess(body: &[u8]) -> Option<ResultRow> {
    let root = native_xml::parse(body)?;
    let (container, namespace, item, format) = match (root.uri.as_str(), root.name.as_str()) {
        ("", "rss")
            if root
                .attributes
                .get(&(String::new(), "version".into()))
                .map(String::as_str)
                == Some("2.0") =>
        {
            if root.children.len() != 1 || !root.text.trim().is_empty() {
                return None;
            }
            let channel = root.child("", "channel")?;
            scalar_present(channel, "", "link")?;
            // RSS descriptions may contain inert CDATA, but aren't retained.
            channel.child("", "description")?.scalar()?;
            (channel, "", "item", "RSS 2.0")
        }
        (ATOM, "feed") => {
            scalar_present(&root, ATOM, "id")?;
            scalar_present(&root, ATOM, "updated")?;
            (&root, ATOM, "entry", "Atom namespace profile")
        }
        _ => return None,
    };
    if !container.text.trim().is_empty() {
        return None;
    }
    let title_node = container.child(namespace, "title")?;
    if namespace == ATOM
        && title_node
            .attributes
            .get(&(String::new(), "type".into()))
            .is_some_and(|kind| kind != "text")
    {
        return None;
    }
    let title = text(title_node)?;
    let count = container
        .children
        .iter()
        .filter(|node| node.uri == namespace && node.name == item)
        .count();
    if count > 64 {
        return None;
    }
    let generators = container
        .children
        .iter()
        .filter(|node| node.uri == namespace && node.name == "generator")
        .collect::<Vec<_>>();
    if generators.len() > 1 {
        return None;
    }
    let mut details = BTreeMap::from([
        ("Feed format advertisement".into(), vec![format.into()]),
        ("Feed title advertisement".into(), vec![title]),
        ("Direct entry element count".into(), vec![count.to_string()]),
    ]);
    if let Some(generator) = generators.first() {
        details.insert("Generator advertisement".into(), vec![text(generator)?]);
    }
    Some(ResultRow { id: "native-http-feed".into(), title: "Selected syndication feed advertisements".into(), status: "observed".into(), severity: "info".into(), details,
        evidence: "Offline interpretation of an existing complete selected HTTP 200 XML response: RSS 2.0 channel markers or the Atom feed namespace with unique title/id/updated markers. Strict bounded XML rejects DTD/entities, malformed namespaces and duplicate attributes; title/generator text and at most 64 direct item/entry elements are summarized. Counts describe returned element advertisements, not distinct, valid, current or complete publications. Full feed schema, identifier/date semantics, signatures, authorship, access control, product/version/OS and vulnerability applicability are not verified. Entry content, descriptions, identifiers, dates, authors/emails, URLs, generator attributes and extension payloads are discarded. No additional request, feed subscription, HTML alternate-link follow-up, crawling, pagination, returned URI resolution, external entity fetch or script execution occurs. Other versions, customized and unsupported formats remain unassessed".into(),
        recommendation: "Review intended feed metadata exposure and independently verify publication access and generator maintenance from trusted inventory".into() })
}
#[cfg(test)]
#[path = "native_feed_tests.rs"]
mod tests;
