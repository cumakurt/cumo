// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const RSS: &str = "<rss version='2.0'><channel><title>Public &amp; notices</title><link>https://outside.invalid/?private=redacted</link><description><![CDATA[<script>PRIVATE</script>]]></description><generator>Example Publisher</generator><item><title>PRIVATE entry</title><description>PRIVATE contents</description></item></channel></rss>";
const ATOM_XML: &str = "<a:feed xmlns:a='http://www.w3.org/2005/Atom'><a:title type='text'>Public notices</a:title><a:id>urn:private:id</a:id><a:updated>2026-10-24T12:00:00Z</a:updated><a:author><a:email>private@example.invalid</a:email></a:author><a:entry><a:title>PRIVATE entry</a:title></a:entry></a:feed>";
#[test]
fn feeds_summarize_direct_markers_without_retaining_contents_or_returned_targets() {
    for (body, format, title) in [
        (RSS, "RSS 2.0", "Public & notices"),
        (ATOM_XML, "Atom namespace profile", "Public notices"),
    ] {
        let row = assess(body.as_bytes()).unwrap();
        assert_eq!(row.details["Feed format advertisement"], [format]);
        assert_eq!(row.details["Feed title advertisement"], [title]);
        assert_eq!(row.details["Direct entry element count"], ["1"]);
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        let serialized = serde_json::to_string(&row).unwrap();
        for private in [
            "PRIVATE",
            "private=",
            "urn:private",
            "private@example",
            "outside.invalid",
        ] {
            assert!(!serialized.contains(private));
        }
    }
}
#[test]
fn feed_unsupported_versions_namespaces_duplicates_and_entities_do_not_produce_success() {
    for bad in [
        RSS.replace("version='2.0'", "version='0.91'"),
        RSS.replace("<rss ", "<rss xmlns='urn:fake' "),
        RSS.replace("</channel>", "<title>duplicate</title></channel>"),
        RSS.replace("<link>", "<foreign:link xmlns:foreign='urn:fake'>")
            .replace("</link>", "</foreign:link>"),
        RSS.replace("</channel>", "<generator>duplicate</generator></channel>"),
        RSS.replace(
            "<title>Public &amp; notices</title>",
            "<title>&secret;</title>",
        ),
        format!("<!DOCTYPE rss [<!ENTITY secret SYSTEM 'file:///private'>]>{RSS}"),
        ATOM_XML.replace(ATOM, "urn:fake"),
        ATOM_XML.replace("type='text'", "type='html'"),
        ATOM_XML.replace("<a:id>urn:private:id</a:id>", ""),
        ATOM_XML.replace("</a:feed>", "<a:updated>duplicate</a:updated></a:feed>"),
        RSS.replace("</channel>", ""),
    ] {
        assert!(assess(bad.as_bytes()).is_none(), "{bad}");
    }
}
#[test]
fn feed_limits_empty_returned_entries_and_extensions_remain_explicit() {
    let empty = RSS.replace(
        "<item><title>PRIVATE entry</title><description>PRIVATE contents</description></item>",
        "",
    );
    assert_eq!(
        assess(empty.as_bytes()).unwrap().details["Direct entry element count"],
        ["0"]
    );
    let foreign = empty.replace(
        "</channel>",
        "<x:item xmlns:x='urn:extension'><x:title>ignored</x:title></x:item></channel>",
    );
    assert_eq!(
        assess(foreign.as_bytes()).unwrap().details["Direct entry element count"],
        ["0"]
    );
    let many = empty.replace("</channel>", &format!("{}</channel>", "<item/>".repeat(65)));
    assert!(assess(many.as_bytes()).is_none());
    let long = empty.replace("Public &amp; notices", &"x".repeat(257));
    assert!(assess(long.as_bytes()).is_none());
    assert!(assess(format!("{}{}", empty, " ".repeat(32768)).as_bytes()).is_none());
    assert!(assess(b"<feed/>").is_none());
}
