// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const HTML:&[u8]=br#"<!DOCTYPE html><html><body><a href="/irj/go/km/navigation?Uri=%2FPRIVATE_FOLDER&amp;StartUri=%2F">PRIVATE_FOLDER_LABEL</a><a href="?Uri=/PRIVATE_SECOND">PRIVATE_LDAP_LABEL</a><a href="?Uri=/PRIVATE_SECOND">duplicate</a><a href="?Uri=/">root</a><a href="http://unselected.example/never-fetch">external</a><!--<a href="?Uri=/private_comment">ignored</a>--><script>var x='<a href="?Uri=/private_script">ignored</a>';</script></body></html>"#;
#[test]
fn inert_navigation_counts_discard_link_targets_labels_people_and_raw_content() {
    let counts = parse(HTML).unwrap();
    assert_eq!(
        counts,
        Counts {
            anchors: 5,
            matched: 3,
            distinct: 2,
            roots: 1
        }
    );
    assert!(!format!("{counts:?}").contains("PRIVATE"));
    assert_eq!(
        navigation_uri("/irj/go/km/navigation?Uri=%2Fdocuments&amp=x").unwrap(),
        Some("/documents".into())
    );
    assert!(
        navigation_uri("http://other.example/irj/go/km/navigation?Uri=/x")
            .unwrap()
            .is_none()
    );
    assert!(selected(PATH));
    assert!(selected("/irj/go/km/navigation/"));
    assert!(!selected("/irj/go/km/navigation?Uri=/"));
    assert!(!selected("/irj/go/km/navigation-extra"));
}
#[test]
fn ambiguous_uri_parameters_unsupported_contexts_and_generic_text_classes_do_not_establish_navigation()
 {
    for href in [
        "?Uri=/first&Uri=/second",
        "?Uri=/first&uri=/second",
        "?Uri=//other.example/x",
        "?Uri=/../private",
        "?Uri=%2F..%2Fprivate",
        "?Uri=/folder+space",
        "?Uri=/first&StartUri=//other.example",
        "?Uri=%xx",
        "?Uri=/x&bad",
    ] {
        assert!(navigation_uri(href).is_err(), "{href}");
    }
    for body in [
        b"<span class=urTxtStd>PRIVATE_FOLDER</span>".as_slice(),
        b"<a href='?Uri=/only_one'>one</a>".as_slice(),
        b"<!--<a href='?Uri=/one'>one</a><a href='?Uri=/two'>two</a>-->".as_slice(),
        b"<script><a href='?Uri=/one'>one</a><a href='?Uri=/two'>two</a></script>".as_slice(),
        b"<base href='http://other.example'><a href='?Uri=/one'>one</a><a href='?Uri=/two'>two</a>"
            .as_slice(),
        b"<template><a href='?Uri=/one'>one</a><a href='?Uri=/two'>two</a></template>".as_slice(),
    ] {
        assert!(parse(body).is_err());
    }
    assert!(parse(&vec![b'x'; 32769]).is_err());
}
#[test]
fn private_wire_peer_receives_only_the_exact_explicit_no_query_route_and_no_link_followup() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "GET"] {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 4096);
            }
            let text = String::from_utf8(head).unwrap();
            assert!(text.starts_with(&format!("{method} {PATH} HTTP/1.1\r\n")));
            assert!(!text.contains("Authorization:"));
            assert!(!text.contains("Cookie:"));
            let body = if method == "GET" { HTML } else { b"" };
            write!(peer,"HTTP/1.1 200 Fixture\r\nContent-Type: text/html\r\nContent-Length: {}\r\nSet-Cookie: PRIVATE_COOKIE=secret\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            peer.write_all(body).unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &[PATH.into(), "/other".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    assert!(!serialized.contains("unselected.example"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn no_explicit_route_and_cancelled_queries_do_not_claim_repository_access() {
    let endpoint = Endpoint {
        address: "127.0.0.1:9".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(
        run(
            endpoint,
            &["/other".into()],
            Duration::from_secs(1),
            &mut || panic!("unselected scope")
        )
        .is_empty()
    );
    let rows = run(
        endpoint,
        &[PATH.into()],
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(
        !rows[0]
            .details
            .contains_key("Selected navigation response counts")
    );
}

#[test]
fn root_listing_requires_actual_label_tags_not_comment_or_script_markers() {
    assert!(listing_marker(
        "<span class='urTxtStd other'>private label</span>"
    ));
    for html in [
        "<!--<span class='urTxtStd'>fake</span>-->",
        "<script>\"<span class='urTxtStd'>fake</span>\"</script>",
        "<span class='different'>urTxtStd</span>",
    ] {
        assert!(!listing_marker(html), "{html}");
    }
}
