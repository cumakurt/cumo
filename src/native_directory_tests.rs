// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn page(container: &str, contents: &str) -> String {
    format!(
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\"><html><head><title>Index of /scope/</title></head><body><h1>Index of /scope/</h1><{container}>{contents}</{container}><address>private footer discarded</address></body></html>"
    )
}
#[test]
fn directory_profiles_keep_only_immediate_encoded_advertisements() {
    for container in ["pre", "ul", "table"] {
        let body = page(
            container,
            "<a href='../'>Parent Directory</a><a href='readme.txt'>Readme</a><a href='docs/'>Docs</a><a href='report%20one.txt'>Report</a><a href='a&amp;b'>A</a><a href='readme.txt'>Again</a>",
        );
        let row = assess("/scope/?private=redacted", &body).unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(
            row.details["Advertised file segments"],
            ["a&b", "readme.txt", "report%20one.txt"]
        );
        assert_eq!(row.details["Advertised directory segments"], ["docs/"]);
        let serialized = serde_json::to_string(&row).unwrap();
        for private in ["private=", "private footer", "Parent Directory"] {
            assert!(!serialized.contains(private));
        }
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
#[test]
fn directory_cross_scope_delimiters_and_double_encoding_are_excluded() {
    let excluded = [
        "../",
        "./",
        "/private",
        "https://outside.invalid/file",
        "//outside.invalid/",
        "?C=N;O=D",
        "file?token=private",
        "file#fragment",
        "sub/file",
        "..%2fprivate",
        "%2E%2E/",
        "%252e%252e",
        "file%3Fprivate",
        "file%5cprivate",
        "%00",
        "%ff",
        "bad%",
        "bad%1",
        "bad%xx",
        "file:stream",
        "%3a",
        "user@host:port",
        "file\\path",
    ];
    let links = excluded
        .iter()
        .map(|href| format!("<a href='{href}'>ignored</a>"))
        .collect::<String>();
    let row = assess("/scope/", &page("pre", &links)).unwrap();
    assert!(!row.details.contains_key("Advertised file segments"));
    assert!(!row.details.contains_key("Advertised directory segments"));
    assert!(row.details["Scope and limits"][0].contains("0 distinct file"));
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn directory_ambiguous_inert_truncated_and_mismatched_markup_remains_unassessed() {
    let good = page("pre", "<a href='one'>one</a>");
    for bad in [
        good.replace("<head>", "<head><base href='https://outside.invalid/'>"),
        good.replace("<body>", "<body><script>document.write('private')</script>"),
        good.replace("<pre>", "<pre><template>"),
        good.replace("</pre>", ""),
        good.replace("<h1>", "<h1><span>"),
        good.replace("</h1>", "</span></h1>"),
        good.replace("<h1>Index of /scope/</h1>", "<h1>Index of /other/</h1>"),
        good.replace("href='one'", "href='one' href='two'"),
        good.replace("<pre>", "<pre><a href='outer'>"),
        good.replace("<!DOCTYPE", "<!DOCTYPE ["),
        good.replace("<pre>", "<div>"),
        good.replace("<title>", "<title>fake "),
        good.replace(
            "<h1>Index of /scope/</h1>",
            "<!-- <h1>Index of /scope/</h1> -->",
        ),
    ] {
        assert!(assess("/scope/", &bad).is_none(), "{bad}");
    }
    assert!(assess("/different/", &good).is_none());
    assert!(assess("/scope", &good).is_none());
    assert!(assess("/scope/", &format!("{good}{}", " ".repeat(32768))).is_none());
    let too_many = page("pre", &"<a href='one'>one</a>".repeat(129));
    assert!(assess("/scope/", &too_many).is_none());
}
#[test]
fn directory_display_caps_preserve_advertisement_counts_and_empty_semantics() {
    let links = (0..32)
        .map(|n| format!("<a href='file{n:02}'>entry</a><a href='dir{n:02}/'>entry</a>"))
        .collect::<String>();
    let row = assess("/scope/", &page("table", &links)).unwrap();
    assert_eq!(row.details["Advertised file segments"].len(), 16);
    assert_eq!(row.details["Advertised directory segments"].len(), 16);
    assert!(row.details["Scope and limits"][0].starts_with("32 distinct file"));
    assert!(crate::protocol_checks::validate(&[row]));
    let empty = assess("/scope/", &page("pre", "<a href='../'>Parent</a>")).unwrap();
    assert_eq!(empty.status, "observed");
    assert!(empty.evidence.contains("do not verify filesystem"));
}
