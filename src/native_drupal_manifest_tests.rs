// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const YAML: &[u8]=b"name: 'Selected Component'\ntype: module\ncore_version_requirement: ^10 || ^11\nversion: '1.2.3'\nproject: selected_component\ndescription: PRIVATE_DESCRIPTION\ndependencies:\n  - private:PRIVATE_DEPENDENCY\nconfigure_parameters:\n  pluginId: PRIVATE_PLUGIN\n";
const LEGACY: &[u8]=b"; Operator-supplied fixture\nname = Selected Legacy\ncore = 7.x\nversion = 7.x-1.2\nproject = selected_legacy\ndescription = PRIVATE_DESCRIPTION\ndependencies[] = PRIVATE_DEPENDENCY\ndependencies[] = PRIVATE_SECOND_DEPENDENCY\n";
#[test]
fn modern_and_legacy_advertisements_retain_only_selected_root_fields_and_no_private_values() {
    let fields = parse(YAML, Format::Yaml).unwrap();
    assert_eq!(fields["name"], "Selected Component");
    assert_eq!(fields["type"], "module");
    assert_eq!(fields["core_version_requirement"], "^10 || ^11");
    assert_eq!(fields["version"], "1.2.3");
    assert!(!format!("{fields:?}").contains("PRIVATE"));
    let fields = parse(LEGACY, Format::Legacy).unwrap();
    assert_eq!(fields["core"], "7.x");
    assert!(!fields.contains_key("type"));
    assert!(!format!("{fields:?}").contains("PRIVATE"));
    assert_eq!(
        scalar("'It''s a component' # discarded", '#', true).unwrap(),
        "It's a component"
    );
    assert_eq!(
        scalar(r#""Simple \"quoted\" name" # discarded"#, '#', true).unwrap(),
        r#"Simple "quoted" name"#
    );
    assert!(
        parse(
            b"name: Example\ntype: theme\ncore: 8.x\nbase theme: false\n",
            Format::Yaml
        )
        .is_some()
    );
    assert!(
        parse(
            b"name: Example\ntype: profile\ncore_version_requirement: '^10.3 || ^11'\n",
            Format::Yaml
        )
        .is_some()
    );
}
#[test]
fn duplicate_keys_aliases_wrong_formats_indented_keys_and_unsupported_values_are_unassessed() {
    for body in [
        "name: Example\nname: Duplicate\ntype: module\ncore: 8.x\n",
        "name: Example\ntype: executable\ncore: 8.x\n",
        "name: Example\ntype: module\ncore: 7.x\n",
        "name: Example\ntype: module\n",
        "name: &private Example\ntype: module\ncore: 8.x\n",
        "name: *private\ntype: module\ncore: 8.x\n",
        "name: !!str Example\ntype: module\ncore: 8.x\n",
        "name: Example\ntype: module\ncore_version_requirement: {other: 10}\n",
        "name: Example\ntype: module\ncore_version_requirement: latest\n",
        "name: Example\n  type: module\ncore: 8.x\n",
        "name: Example\ntype: module\ncore: 8.x\n---\nname: Second\n",
        "name: Example\ntype: module\ncore: 8.x\n<<: *other\n",
        "<html>name: Example</html>\ntype: module\ncore: 8.x\n",
        "name: \"unterminated\ntype: module\ncore: 8.x\n",
        "name: Example\ntype: module\ncore: 8.x\nprivate: one\nprivate: two\n",
        "name: Example\ntype: module\ncore: 8.x\n\tprivate: bad\n",
    ] {
        assert!(parse(body.as_bytes(), Format::Yaml).is_none(), "{body}");
    }
    for body in [
        "name = Example\ncore = 7.x\ncore = 6.x\n",
        "name = Example\ncore = 7.x\ncore[other] = private\n",
        "name = Example\ncore = 7.x\nname[] = private\n",
        "name = Example\ncore = 8.x\n",
    ] {
        assert!(parse(body.as_bytes(), Format::Legacy).is_none());
    }
    assert!(parse(&vec![b'x'; 16385], Format::Yaml).is_none());
    assert!(parse(&[0xff, 0xfe], Format::Yaml).is_none());
    assert!(parse(b"name: Example\ntype: module\ncore: 8.x\0\n", Format::Yaml).is_none());
    assert!(selected("/explicit/example.info.yml").is_some());
    assert!(selected("/explicit/example.info").is_some());
    for path in [
        "/explicit/example.info.yml.bak",
        "/explicit/.info.yml",
        "/explicit/a-b.info.yml",
        "/explicit/1bad.info.yml",
        "/explicit/other.yml",
    ] {
        assert!(selected(path).is_none());
    }
}
#[test]
fn private_pinned_wire_fetches_only_explicit_manifests_and_keeps_denied_paths_unassessed() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (method, path, status, body, mime) in [
            (
                "HEAD",
                "/explicit/example.info.yml",
                200,
                b"".as_slice(),
                "text/plain",
            ),
            (
                "GET",
                "/explicit/example.info.yml",
                200,
                YAML,
                "Text/Plain; charset=UTF-8",
            ),
            (
                "HEAD",
                "/explicit/legacy.info",
                200,
                b"".as_slice(),
                "text/plain",
            ),
            ("GET", "/explicit/legacy.info", 200, LEGACY, "text/plain"),
            (
                "HEAD",
                "/explicit/denied.info.yml",
                403,
                b"".as_slice(),
                "text/plain",
            ),
        ] {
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
            assert!(text.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
            assert!(text.contains(&format!(
                "\r\nHost: selected.example.test:{}\r\n",
                address.port()
            )));
            assert!(!text.contains("Authorization:"));
            assert!(!text.contains("Cookie:"));
            write!(peer,"HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nLocation: http://unselected.example/never-fetch\r\nSet-Cookie: PRIVATE_COOKIE=value\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            peer.write_all(body).unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let paths = vec![
        "/explicit/example.info.yml".into(),
        "/explicit/legacy.info".into(),
        "/explicit/denied.info.yml".into(),
        "/explicit/not_selected.txt".into(),
    ];
    let rows = run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        &paths,
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Selected manifest paths"].len(), 2);
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("PRIVATE"));
    assert!(!encoded.contains("unselected.example"));
    assert!(encoded.contains("HEAD HTTP 403; GET suppressed"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn no_matching_scope_invalid_paths_and_cancellation_never_claim_an_enabled_component() {
    let endpoint = Endpoint {
        address: "127.0.0.1:9".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(
        run(
            endpoint,
            &["/other.txt".into()],
            Duration::from_secs(1),
            &mut || panic!("unselected scope")
        )
        .is_empty()
    );
    let rows = run(
        endpoint,
        &["/../example.info.yml".into()],
        Duration::from_secs(1),
        &mut || panic!("invalid scope"),
    );
    assert_eq!(rows[0].status, "not_assessed");
    let rows = run(
        endpoint,
        &["/example.info.yml".into()],
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].details.contains_key("Selected manifest paths"));
}
