// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
fn bean(spec: &Spec) -> Value {
    let mut bean = serde_json::Map::new();
    bean.insert(
        "name".into(),
        json!(spec.paths[0].trim_start_matches("/jmx?qry=")),
    );
    for key in spec.strings {
        bean.insert(
            (*key).into(),
            json!(if key.ends_with("Version") {
                "3.3.6-Synthetic"
            } else {
                "node.example.invalid"
            }),
        );
    }
    for key in spec.numbers {
        bean.insert(
            (*key).into(),
            json!(if key.ends_with("Port") { 1234 } else { 25 }),
        );
    }
    bean.insert("SecurityEnabled".into(), json!(true));
    for key in [
        "TasksInfoJson",
        "SummaryJson",
        "LiveNodes",
        "NameDirStatuses",
        "CheckpointDirectories",
        "Token",
        "User",
    ] {
        bean.insert(key.into(), json!("PRIVATE_RUNTIME_DETAIL"));
    }
    Value::Object(bean)
}
fn assess_bean(spec: &Spec, bean: Value) -> ResultRow {
    let body = serde_json::to_vec(&json!({"beans":[bean]})).unwrap();
    let mut rows = assess(
        spec.paths[0],
        200,
        &body,
        Some("application/json; charset=utf-8"),
    );
    assert_eq!(rows.len(), 1);
    rows.remove(0)
}
fn legacy(spec: &Spec) -> String {
    let fields = if spec.id.starts_with("native-hbase-") {
        "<tr><td>HBase Version</td><td>2.5.10</td></tr><tr><td>Hadoop Version</td><td>3.3.6</td></tr>"
    } else {
        "<tr><td>Version:</td><td>3.3.6, synthetic</td></tr><tr><td>Started:</td><td>Advertised time</td></tr>"
    };
    format!(
        "<html><head><title>{}</title></head><body><h1>{}</h1><table>{fields}</table><!-- PRIVATE_COMMENT --><script>PRIVATE_SCRIPT</script></body></html>",
        spec.role, spec.role
    )
}
#[test]
fn all_seven_jmx_roles_require_matching_objects_and_keep_only_typed_allowlisted_attributes() {
    let beans: Vec<_> = SPECS.iter().map(bean).collect();
    let body = serde_json::to_vec(&json!({"beans":beans})).unwrap();
    let rows = assess("/jmx", 200, &body, Some("application/json"));
    assert_eq!(rows.len(), 7);
    assert!(rows.iter().all(|row| row.status == "observed"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    for spec in SPECS {
        let row = assess_bean(spec, bean(spec));
        assert_eq!(row.id, spec.id);
        assert_eq!(row.details["Role advertisement"], [spec.role]);
        assert!(row.details["Selected JMX attributes"].len() > 1);
        assert_eq!(paths(spec.ports[0]), spec.paths);
    }
}
#[test]
fn jmx_property_order_percent_encoding_and_exact_role_selection_are_supported() {
    let query = "/jmx?qry=Hadoop%3Aname%3DNameNodeInfo%2Cservice%3DNameNode";
    assert!(selected(query));
    let body = serde_json::to_vec(&json!({"beans":[bean(&SPECS[0])]})).unwrap();
    assert_eq!(
        assess(query, 200, &body, Some("Application/JSON"))[0].status,
        "observed"
    );
    for path in [
        "/jmx?qry=Hadoop:service=Unknown,name=NameNodeInfo",
        "/jmx?qry=Hadoop:service=NameNode,name=NameNodeInfo&get=secret",
        "/jmx?callback=alert",
        "/jmx?qry=%GG",
        "/jmx?qry=Hadoop:service=NameNode,service=NameNode,name=NameNodeInfo",
    ] {
        assert!(!selected(path));
        assert!(assess(path, 200, &body, Some("application/json")).is_empty());
    }
}
#[test]
fn secondary_checkpoint_unavailable_sentinel_preserves_the_other_role_metadata() {
    let spec = &SPECS[2];
    for sentinel in [json!(-1), json!("-1")] {
        let mut value = bean(spec);
        value["LastCheckpointTime"] = json!(0);
        value["LastCheckpointDeltaMs"] = sentinel;
        let row = assess_bean(spec, value);
        assert_eq!(row.status, "observed");
        assert!(
            row.details["Selected JMX attributes"]
                .iter()
                .any(|value| value.contains("no checkpoint has completed"))
        );
        assert!(
            row.details["Selected JMX attributes"]
                .iter()
                .any(|value| value.starts_with("HostAndPort ="))
        );
    }
    let mut value = bean(spec);
    value["LastCheckpointDeltaMs"] = json!(-2);
    assert_eq!(assess_bean(spec, value).status, "not_assessed");
}
#[test]
fn jmx_rejects_duplicate_objects_keys_invalid_types_and_incomplete_documents_without_partial_metadata()
 {
    for spec in SPECS {
        let mut wrong = bean(spec);
        wrong["name"] = json!("Hadoop:service=Other,name=Other");
        assert_eq!(assess_bean(spec, wrong).status, "not_assessed");
        let mut wrong = bean(spec);
        wrong[spec.numbers[0]] = json!(-1);
        assert_eq!(assess_bean(spec, wrong).status, "not_assessed");
        let mut wrong = bean(spec);
        wrong[spec.strings[0]] = json!("bad\0attribute");
        assert_eq!(assess_bean(spec, wrong).status, "not_assessed");
        let body = serde_json::to_vec(&json!({"beans":[bean(spec),bean(spec)]})).unwrap();
        assert_eq!(
            assess(spec.paths[0], 200, &body, Some("application/json"))[0].status,
            "not_assessed"
        );
    }
    let object = SPECS[0].paths[0].trim_start_matches("/jmx?qry=");
    for body in [
        format!(r#"{{"beans":[{{"name":"{object}","Version":"1","Version":"2"}}]}}"#),
        format!(r#"{{"beans":[],"beans":[{{"name":"{object}","Version":"1"}}]}}"#),
        "{\"beans\":[".into(),
        "{\"beans\":null}".into(),
        serde_json::to_string(&json!({"beans":vec![bean(&SPECS[0]);65]})).unwrap(),
    ] {
        let rows = assess(
            SPECS[0].paths[0],
            200,
            body.as_bytes(),
            Some("application/json"),
        );
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("Selected JMX attributes"));
    }
}
#[test]
fn legacy_role_pages_exclude_comments_scripts_and_attributes_and_require_real_headings() {
    for spec in SPECS {
        let rows = assess(spec.legacy, 200, legacy(spec).as_bytes(), Some("text/html"));
        assert_eq!(rows[0].status, "observed", "{}", spec.id);
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
    for body in [
        "<!-- <h1>Hadoop NameNode</h1><b>Version:</b>3.3.6 -->",
        "<script>const x='<h1>Hadoop NameNode</h1><b>Version:</b>3.3.6'</script>",
        "<div data-x=\"<h1>Hadoop NameNode</h1><b>Version:</b>3.3.6\"></div>",
        "<h1>Hadoop SecondaryNameNode</h1><b>Version:</b>3.3.6",
        "<h1>Hadoop NameNode</h1><b>Version:</b>not-a-version",
        "<h1>Hadoop NameNode</h1><b>Version:</b>3.3.6<b>Version:</b>3.4",
        "<template><template></template><h1>Hadoop NameNode</h1><b>Version:</b>3.3.6</template>",
        "<h1>Hadoop NameNode",
    ] {
        assert_eq!(
            assess(SPECS[0].legacy, 200, body.as_bytes(), Some("text/html"))[0].status,
            "not_assessed",
            "{body}"
        );
    }
}
#[test]
fn denied_oversized_or_unsupported_management_responses_are_not_empty_cluster_results() {
    for spec in SPECS {
        for status in [0, 301, 401, 403, 404, 500] {
            let rows = assess(
                spec.paths[0],
                status,
                b"PRIVATE_ERROR",
                Some("application/json"),
            );
            assert_eq!(rows[0].status, "not_assessed");
            assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
            assert!(fallback(spec.paths[0], status, &rows).is_none() == !matches!(status, 404));
        }
        let rows = assess(
            spec.paths[0],
            200,
            &vec![b' '; 32769],
            Some("application/json"),
        );
        assert_eq!(rows[0].status, "not_assessed");
        let rows = assess(
            spec.legacy,
            200,
            legacy(spec).as_bytes(),
            Some("application/json"),
        );
        assert_eq!(rows[0].status, "not_assessed");
    }
}
fn network_fixture(spec: &'static Spec, html: bool) -> Vec<ResultRow> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let path = if html { spec.legacy } else { spec.paths[0] };
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS", "GET"] {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut request = String::new();
            loop {
                let mut line = String::new();
                socket.read_line(&mut line).unwrap();
                assert!(!line.is_empty());
                request.push_str(&line);
                if line == "\r\n" {
                    break;
                }
                assert!(request.len() < 8192);
            }
            assert!(request.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
            assert!(
                !request.to_lowercase().contains("authorization:")
                    && !request.to_lowercase().contains("cookie:")
            );
            let body = if method != "GET" {
                Vec::new()
            } else if html {
                legacy(spec).into_bytes()
            } else {
                serde_json::to_vec(&json!({"beans":[bean(spec)]})).unwrap()
            };
            let mime = if html {
                "text/html"
            } else {
                "application/json"
            };
            socket.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).unwrap();
            socket.get_mut().write_all(&body).unwrap();
            socket
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }
    });
    let rows = crate::native_http::run(
        address,
        &format!("http://selected.invalid:{}{path}", address.port()),
        "http",
        "",
        Duration::from_millis(500),
        true,
        || true,
    );
    server.join().unwrap();
    rows
}
#[test]
fn all_roles_run_on_pinned_custom_ports_with_jmx_and_legacy_wire_fixtures() {
    for spec in SPECS {
        for html in [false, true] {
            let rows = network_fixture(spec, html);
            assert!(crate::protocol_checks::validate(&rows));
            let row = rows.iter().find(|row| row.id == spec.id).unwrap();
            assert_eq!(row.status, "observed");
            assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        }
    }
}
#[test]
fn unsupported_paths_and_cancelled_checks_never_add_management_requests() {
    assert!(paths(80).is_empty());
    assert!(unavailable("/unselected").is_empty());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let rows = crate::native_http::run(
        address,
        &format!("http://selected.invalid:{}/jmx", address.port()),
        "http",
        "",
        Duration::from_secs(1),
        true,
        || false,
    );
    assert_eq!(rows.len(), 7);
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
