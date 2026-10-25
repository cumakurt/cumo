// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn negotiation_signals_are_typed_same_origin_and_discard_returned_urls_or_queries() {
    let headers = BTreeMap::from([
        ("vary".into(), "Accept-Language, negotiate".into()),
        ("tcn".into(), "choice".into()),
        (
            "content-location".into(),
            "https://selected.invalid:8443/index.en.html?PRIVATE".into(),
        ),
        ("alternates".into(), "PRIVATE".into()),
    ]);
    let row = assess(
        "/index",
        200,
        &headers,
        &BTreeSet::new(),
        "selected.invalid",
        8443,
        "https",
    )
    .unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Negotiation signals"].len(), 3);
    assert!(row.details["Negotiation signals"][2].ends_with("en.html"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    for value in [
        "http://outside.invalid/index.html",
        "https://selected.invalid/index.html",
        "/index/hidden.html",
        "/index...html",
        "/index.%2fprivate",
        "/other.html",
        "//outside.invalid/index.html",
        "https://user:PRIVATE@selected.invalid:8443/index.html",
    ] {
        assert!(
            variant(value, "/index", "selected.invalid", 8443, "https").is_none(),
            "{value}"
        );
    }
    assert_eq!(
        variant(
            "index.html?PRIVATE",
            "/index",
            "selected.invalid",
            8443,
            "https"
        ),
        Some("html".into())
    );
    assert_eq!(
        assess(
            "/index",
            200,
            &headers,
            &BTreeSet::from(["vary".into(), "tcn".into(), "content-location".into()]),
            "selected.invalid",
            8443,
            "https"
        )
        .unwrap()
        .status,
        "not_assessed"
    );
    assert_eq!(fallback("/index", 404), Some("/home"));
    assert!(fallback("/index", 403).is_none());
    assert!(fallback("/blog", 404).is_none());
    assert!(tokens("negotiate\r\nInjected").is_none());
}
#[test]
fn negotiation_explicit_url_requests_only_the_selected_resource_and_never_the_advertised_variant() {
    use std::{
        io::{BufRead, BufReader, Write},
        time::Duration,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS", "GET"] {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut request = String::new();
            socket.read_line(&mut request).unwrap();
            assert_eq!(request, format!("{method} /index HTTP/1.1\r\n"));
            loop {
                let mut line = String::new();
                socket.read_line(&mut line).unwrap();
                assert!(!line.is_empty());
                if line == "\r\n" {
                    break;
                }
                assert!(
                    !line.to_ascii_lowercase().starts_with("authorization:")
                        && !line.to_ascii_lowercase().starts_with("cookie:")
                );
            }
            socket.get_mut().write_all(b"HTTP/1.1 200 OK\r\nVary: negotiate,accept\r\nContent-Location: index.html?PRIVATE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            crate::native_transport_fixture::finish(socket.into_inner());
        }
    });
    let rows = crate::native_http::run(
        address,
        &format!("http://selected.invalid:{}/index", address.port()),
        "http",
        "",
        Duration::from_millis(500),
        true,
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(
        rows.iter()
            .find(|row| row.id == "native-http-content-negotiation")
            .unwrap()
            .status,
        "observed"
    );
    // Content-Location metadata is excluded from saved generic headers as well.
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
}
