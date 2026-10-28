// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};

fn read_http(stream: &mut TcpStream) -> (String, Vec<u8>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut input = BufReader::new(stream);
    let mut first = String::new();
    input.read_line(&mut first).unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        input.read_line(&mut line).unwrap();
        if line == "\r\n" {
            break;
        }
        assert!(!line.is_empty());
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body).unwrap();
    (first, body)
}

#[test]
#[ignore = "requires openssl, python3 and a loopback TLS socket"]
fn https_metadata_uses_the_selected_tls_transport_without_plaintext_fallback() {
    use std::process::{Command, Stdio};
    struct Fixture {
        path: std::path::PathBuf,
        child: Option<std::process::Child>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
    let mut fixture = Fixture {
        path: std::env::temp_dir().join(crate::operations::id("cumo-https-discovery")),
        child: None,
    };
    std::fs::create_dir(&fixture.path).unwrap();
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&fixture.path)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let program = r#"
import socket,ssl
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('cert.pem','key.pem')
with socket.socket() as listener:
 listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5)
 print(listener.getsockname()[1],flush=True)
 raw,_=listener.accept()
 with context.wrap_socket(raw,server_side=True) as peer:
  peer.settimeout(5);request=b''
  while b'\r\n\r\n' not in request: request+=peer.recv(4096)
  assert request.startswith(b'GET /version HTTP/1.1\r\n')
  body=b'{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}'
  peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
"#;
    let mut server = Command::new("python3")
        .args(["-u", "-c", program])
        .current_dir(&fixture.path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    fixture.child = Some(server);
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    let target =
        crate::targets::Target::parse(&format!("https://localhost:{}/version", port.trim()))
            .unwrap();
    let options = crate::advanced::Options {
        extended_checks: true,
        discovery_profile: "etcd".into(),
        ..Default::default()
    };
    let results = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: true,
        },
        &target,
        &options,
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(
        results[0].identity.as_ref().unwrap().version.as_deref(),
        Some("3.5.17")
    );
    assert!(fixture.child.as_mut().unwrap().wait().unwrap().success());
}
fn response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes=format!("HTTP/1.1 {status} Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    bytes.extend(body);
    bytes
}
fn execute(
    profile: &str,
    path: Option<&str>,
    connections: usize,
    handler: impl Fn(&mut TcpStream) + Send + 'static,
) -> Vec<Inventory> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().unwrap();
            handler(&mut stream);
        }
    });
    let target = crate::targets::Target::parse(
        &path
            .map(|p| format!("http://{address}{p}"))
            .unwrap_or_else(|| "127.0.0.1".into()),
    )
    .unwrap();
    let options = crate::advanced::Options {
        extended_checks: true,
        discovery_profile: profile.into(),
        sap_control: profile == "sapcontrol",
        ..Default::default()
    };
    let result = run(
        Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        &target,
        &options,
        Duration::from_millis(500),
        &mut || true,
    );
    server.join().unwrap();
    result
}
#[test]
fn http_profiles_use_selected_paths_and_typed_identity_without_following_peers() {
    for (profile, path, body, product) in [
        (
            "etcd",
            "/version",
            br#"{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}"#.as_slice(),
            "etcd",
        ),
        (
            "prometheus",
            "/api/v1/status/buildinfo",
            br#"{"status":"success","data":{"version":"2.53.0","buildUser":"PRIVATE"}}"#,
            "Prometheus",
        ),
        (
            "ignition",
            "/system/gwinfo",
            b"Version=8.3.4;ContextStatus=RUNNING;OS=Linux;PeerAddress=192.0.2.88",
            "Inductive Automation Ignition",
        ),
    ] {
        let body = body.to_vec();
        let expected = path.to_owned();
        let result = execute(profile, Some(path), 1, move |stream| {
            let (request, _) = read_http(stream);
            assert_eq!(request, format!("GET {expected} HTTP/1.1\r\n"));
            stream.write_all(&response(200, &body)).unwrap();
        });
        assert_eq!(result.len(), 1);
        let mut fingerprint = crate::fingerprint::Fingerprint::default();
        for item in result {
            item.apply(&mut fingerprint);
        }
        assert_eq!(fingerprint.product.as_deref(), Some(product));
        assert_eq!(fingerprint.identity_evidence.len(), 1);
        assert!(crate::identification::validate_fingerprint(&fingerprint).is_ok());
        assert!(
            !serde_json::to_string(&fingerprint)
                .unwrap()
                .contains("PRIVATE")
        );
    }
    let denied = execute("etcd", Some("/version"), 1, |stream| {
        read_http(stream);
        stream.write_all(&response(403, b"PRIVATE")).unwrap();
    });
    assert!(denied[0].identity.is_none());
    assert_eq!(denied[0].row.status, "not_assessed");
    let redirect = execute("etcd", Some("/version"), 1, |stream| {
        read_http(stream);
        stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.88/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    assert!(redirect[0].identity.is_none());
}
#[test]
fn exporter_allows_a_bounded_realistic_metrics_body_without_widening_other_api_limits() {
    let result = execute("exporter", Some("/metrics"), 1, |stream| {
        read_http(stream);
        let mut body = "unrelated_metric 1\n".repeat(4000);
        body.push_str("node_exporter_build_info{version=\"1.8.2\"} 1\nnode_uname_info{sysname=\"Linux\",nodename=\"fixture\"} 1\n");
        stream.write_all(&response(200, body.as_bytes())).unwrap();
    });
    assert_eq!(
        result[0].identity.as_ref().unwrap().product,
        "Prometheus Node Exporter"
    );
}
#[test]
fn opcua_fragmented_wire_and_rocketmq_opaque_are_decoded_on_custom_ports() {
    let result = execute("opcua", None, 1, |stream| {
        let mut head = [0; 8];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(&head[..4], b"HELF");
        let mut body = vec![0; u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize - 8];
        stream.read_exact(&mut body).unwrap();
        let mut reply = b"ACKF".to_vec();
        reply.extend(28u32.to_le_bytes());
        reply.extend(
            [0u32, 8192, 8192, 0, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
        for chunk in reply.chunks(3) {
            stream.write_all(chunk).unwrap();
        }
    });
    assert_eq!(result[0].identity.as_ref().unwrap().protocol, "OPC-UA");
    let result = execute("rocketmq", None, 1, |stream| {
        let mut len = [0; 4];
        stream.read_exact(&mut len).unwrap();
        let mut request = vec![0; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut request).unwrap();
        let header: serde_json::Value = serde_json::from_slice(&request[4..]).unwrap();
        assert_eq!(header["code"], 106);
        let header=serde_json::to_vec(&serde_json::json!({"code":0,"flag":1,"opaque":header["opaque"],"language":"JAVA","version":433})).unwrap();
        let body=br#"{"brokerAddrTable":{"fixture":{"cluster":"fixture","brokerName":"fixture","brokerAddrs":{"0":"192.0.2.88:10911"}}},"clusterAddrTable":{"fixture":["fixture"]}}"#;
        let mut reply = ((header.len() + body.len() + 4) as u32)
            .to_be_bytes()
            .to_vec();
        reply.extend((header.len() as u32).to_be_bytes());
        reply.extend(header);
        reply.extend(body);
        stream.write_all(&reply).unwrap();
    });
    assert_eq!(result[0].identity.as_ref().unwrap().protocol, "RocketMQ");
    assert!(result[0].identity.as_ref().unwrap().version.is_none());
}
#[test]
fn zookeeper_preserves_each_command_outcome_and_sap_uses_only_fixed_read_operations() {
    let result = execute("zookeeper", None, 3, |stream| {
        let mut command = [0; 4];
        stream.read_exact(&mut command).unwrap();
        stream
            .write_all(match &command {
                b"ruok" => b"imok",
                b"envi" => b"Environment:\nzookeeper.version=3.9.3,fixture\nos.name=Linux\n",
                b"stat" => b"stat is not executed because it is not in the whitelist.",
                _ => panic!("unexpected command"),
            })
            .unwrap();
    });
    assert_eq!(result.iter().filter(|r| r.identity.is_some()).count(), 2);
    assert_eq!(result[2].row.status, "not_assessed");
    let result = execute("sapcontrol", Some("/"), 3, |stream| {
        let (request, body) = read_http(stream);
        assert_eq!(request, "POST / HTTP/1.1\r\n");
        let body = String::from_utf8(body).unwrap();
        assert!(
            ["GetVersionInfo", "GetInstanceProperties", "GetProcessList"]
                .iter()
                .any(|a| body.contains(a))
        );
        let fault=b"<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><s:Fault><faultstring>Denied</faultstring></s:Fault></s:Body></s:Envelope>";
        stream.write_all(&response(500, fault)).unwrap();
    });
    assert_eq!(result.len(), 3);
    assert!(
        result
            .iter()
            .all(|r| r.row.status == "not_assessed" && r.identity.is_none())
    );
}
#[test]
fn cancellation_and_explicit_url_scope_send_no_profile_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let target = crate::targets::Target::parse(&format!("http://{address}/selected")).unwrap();
    let options = crate::advanced::Options {
        extended_checks: true,
        discovery_profile: "etcd".into(),
        ..Default::default()
    };
    let endpoint = Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    assert!(
        run(
            endpoint,
            &target,
            &options,
            Duration::from_millis(10),
            &mut || false
        )
        .is_empty()
    );
    assert!(
        run(
            endpoint,
            &target,
            &options,
            Duration::from_millis(10),
            &mut || true
        )
        .is_empty()
    );
    assert!(listener.accept().is_err());
}

#[test]
fn an_explicit_http_url_on_the_dns_port_never_sends_dns_transport_packets() {
    let listener = TcpListener::bind("127.0.0.3:53").expect("exclusive loopback DNS scope fixture");
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let target = crate::targets::Target::parse("http://127.0.0.3:53/").unwrap();
    let options = crate::advanced::Options {
        extended_checks: true,
        dns_zone: "example.test".into(),
        dns_record_types: vec!["MX".into()],
        ..Default::default()
    };
    assert!(
        run(
            Endpoint {
                address,
                host: "127.0.0.3",
                interface: "",
                tls: false
            },
            &target,
            &options,
            Duration::from_millis(1),
            &mut || true
        )
        .is_empty()
    );
    assert!(listener.accept().is_err());
}

#[test]
fn sourced_identity_and_legacy_link_metadata_round_trip_through_api_store_and_report() {
    use std::sync::{Arc, Mutex};
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-additional-roundtrip"));
    let target_directory =
        std::env::temp_dir().join(crate::operations::id("cumo-additional-import"));
    let mut db = crate::store::Store::open(&directory).unwrap();
    let mut fixture: serde_json::Value =
        serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
    let original = &mut fixture["tasks"][0];
    original["advanced"] = serde_json::json!({"extended_checks":true,"discovery_profile":"etcd"});
    let mut task: crate::model::Task = serde_json::from_value(original.clone()).unwrap();
    crate::native_etcd::parse(br#"{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}"#)
        .unwrap()
        .apply(&mut task.assets[0].services[0].fingerprint);
    let legacy = serde_json::json!({"host":"local-link:fixture0","notes":"","tags":"","services":[{"port":0,"protocol":"udp","name":"local-broadcast","evidence":"advertisements only","basis":"local_broadcast_discovery","fingerprint":{"protocol_checks":[{"id":"native-link-fixture","title":"Local link fixture","status":"observed","severity":"info","evidence":"<script>fixture</script>","details":{},"recommendation":"Review"}]}}]});
    task.assets.push(serde_json::from_value(legacy).unwrap());
    db.workspace.tasks.push(task);
    db.save().unwrap();
    drop(db);
    let db = crate::store::Store::open(&directory).unwrap();
    let migrated = db.workspace.tasks[0].assets.last().unwrap();
    assert!(migrated.services.is_empty());
    assert_eq!(migrated.discovery.host_checks.len(), 1);
    let source = Arc::new(Mutex::new(db));
    let backup = crate::api::dispatch(&source, "GET", "/api/export", b"").unwrap();
    let destination = Arc::new(Mutex::new(
        crate::store::Store::open(&target_directory).unwrap(),
    ));
    crate::api::dispatch(
        &destination,
        "POST",
        "/api/import",
        &serde_json::to_vec(&backup).unwrap(),
    )
    .unwrap();
    {
        let db = destination.lock().unwrap();
        let task = &db.workspace.tasks[0];
        assert_eq!(task.status, "imported");
        assert_eq!(
            task.assets[0].services[0].fingerprint.identity_evidence[0].source,
            "etcd-version-api"
        );
        assert!(task.assets.last().unwrap().services.is_empty());
    }
    let html = crate::report::html_report(&destination, "/report.html").unwrap();
    assert!(html.contains("etcd-version-api"));
    assert!(html.contains("Local link fixture"));
    assert!(html.contains("&lt;script&gt;fixture&lt;/script&gt;"));
    assert!(!html.contains("<script>fixture</script>"));
    let before = crate::api::dispatch(&destination, "GET", "/api/export", b"").unwrap();
    let prepared = crate::api::dispatch(
        &destination,
        "POST",
        "/api/native/prepare-sap-ports",
        br#"{"instances":"00-01"}"#,
    )
    .unwrap();
    assert_eq!(prepared["network_requests"], 0);
    assert_eq!(prepared["task_created"], false);
    assert_eq!(
        crate::api::dispatch(&destination, "GET", "/api/export", b"").unwrap(),
        before
    );
    drop(source);
    drop(destination);
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_dir_all(target_directory).unwrap();
}
