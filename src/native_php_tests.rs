// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn assess_fields(fields: &[(&str, &str)]) -> Option<ResultRow> {
    assess(
        &fields
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect::<Vec<_>>(),
        &BTreeSet::new(),
    )
}
#[test]
fn php_release_tokens_preserve_supported_prereleases_without_distribution_or_patch_inference() {
    for (text, expected) in [
        ("8.3.12", "8.3.12"),
        ("5.6.40", "5.6.40"),
        ("8.5.0RC2", "8.5.0RC2"),
        ("8.5.0alpha1", "8.5.0alpha1"),
        ("8.5.0beta2", "8.5.0beta2"),
        ("8.5.0-dev", "8.5.0-dev"),
        ("8.3.12-1PRIVATE.build", "8.3.12"),
        ("8.3.12+PRIVATE", "8.3.12"),
    ] {
        assert_eq!(release(text).as_deref(), Some(expected));
        let result = assess_fields(&[
            ("x-powered-by", &format!("PHP/{text}")),
            ("server", &format!("Apache/2.4.62 (Unix) PHP/{text}")),
        ])
        .unwrap();
        assert_eq!(result.status, "observed");
        assert_eq!(result.details["Upstream release advertisement"], [expected]);
        assert!(crate::protocol_checks::validate(std::slice::from_ref(
            &result
        )));
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    }
    for text in [
        "8.3",
        "8.3.",
        "8..3",
        "8.3.12.1",
        "08.3.12",
        "8.3.12-",
        "8.3.12alpha",
        "8.3.12RC12345",
        "8.3.12-alpha1",
        "8.3.12-RC1",
        "8.3.12-PRIVATE",
        "8.3.12-dev-extra",
        "8.3.12PRIVATE",
        "8.3.12/script",
        "8.3.12?token=PRIVATE",
        "8.3.12\nPRIVATE",
    ] {
        assert!(release(text).is_none(), "{text}");
    }
}
#[test]
fn php_header_conflicts_repeats_and_arbitrary_header_markers_remain_unassessed_or_absent() {
    for fields in [
        vec![("server", "PHP/8.3.12"), ("x-powered-by", "PHP/8.2.23")],
        vec![
            ("x-powered-by", "PHP/8.3.12"),
            ("x-powered-by", "PHP/8.3.12"),
        ],
        vec![("server", "PHP/8.3.12 PHP/8.3.12")],
        vec![("x-powered-by", "PHP/PRIVATE")],
        vec![("server", "Apache PHP/8.3.12"), ("server", "Apache")],
    ] {
        let result = assess_fields(&fields).unwrap();
        assert_eq!(result.status, "not_assessed");
        assert!(
            !result
                .details
                .contains_key("Upstream release advertisement")
        );
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    }
    for fields in [
        vec![],
        vec![("set-cookie", "PHP/8.3.12")],
        vec![("x-private", "PHP/8.3.12")],
        vec![("x-powered-by", "NotPHP/8.3.12")],
        vec![("server", "Apache")],
    ] {
        assert!(assess_fields(&fields).is_none());
    }
    let fields = vec![("x-powered-by".into(), "PHP/8.3.12".into())];
    assert_eq!(
        assess(&fields, &BTreeSet::from(["x-powered-by".into()]))
            .unwrap()
            .status,
        "not_assessed"
    );
}
#[test]
fn php_selected_head_uses_existing_requests_without_magic_query_or_runtime_execution() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS"] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 4096);
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let text = std::str::from_utf8(&request).unwrap();
            assert!(text.starts_with(&format!(
                "{method} /selected.php?token=PRIVATE_QUERY HTTP/1.1\r\n"
            )));
            assert!(!text.contains("Authorization:"));
            socket.write_all(b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.3.12\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            crate::native_transport_fixture::finish(socket);
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = crate::native_http::run(
        address,
        &format!(
            "http://selected.invalid:{}/selected.php?token=PRIVATE_QUERY",
            address.port()
        ),
        "http",
        "",
        std::time::Duration::from_secs(1),
        false,
        || true,
    );
    server.join().unwrap();
    let row = rows
        .iter()
        .find(|row| row.id == "native-http-php-version")
        .unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Request"],
        ["HEAD /selected.php (query omitted)"]
    );
    assert!(crate::protocol_checks::validate(&rows));
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("PRIVATE_QUERY")
    );
}
