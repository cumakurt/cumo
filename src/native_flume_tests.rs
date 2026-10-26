// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_millis(500);

#[test]
fn applicability_requires_the_selected_master_port_or_exact_master_path() {
    for path in ["/", "/unrelated", "/flumemaster.jsp?token=PRIVATE"] {
        assert!(applicable(35871, path), "selected master port: {path}");
    }
    for path in ["/flumemaster.jsp", "/flumemaster.jsp?token=PRIVATE"] {
        assert!(applicable(80, path), "selected master path: {path}");
    }
    for path in [
        "/",
        "/masterenv.jsp",
        "/masterstaticconfig.jsp",
        "/other/flumemaster.jsp",
        "/flumemaster.jsp/",
        "/flumemaster.jsp.bak",
        "/flumemaster.jsp#fragment",
        "/FLUMEMASTER.jsp",
        "//flumemaster.jsp",
        "/%66lumemaster.jsp",
        "http://other.example/flumemaster.jsp",
    ] {
        assert!(!applicable(80, path), "unselected master scope: {path}");
    }
}

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn master_page() -> Vec<u8> {
    let mut body = String::from(
        "<html><head><title>Flume Master</title></head><body>\r\n\
         <b>Version:</b> 0.9.4-cdh3u3,\r\n\
         r1234<br>\r\n\
         <b>Compiled:</b> Mon Jan 13 12:00:00 UTC 2014 by\r\n\
         PRIVATE_BUILDER<br>\r\n\
         <h3>ServerID: 0</h3>\r\n\
         <table border=\"1\"><tr><th>logical node</th><th>physical node</th>\
         <th>host name</th></tr>\r\n\
         <tr><td>node1</td><td>node1.example.com</td><td>node1.example.com</td></tr>\r\n\
         <tr><td>node2</td><td>node2.example.com</td><td>node2.example.com</td></tr>\r\n\
         </table>\r\n\
         <table><tr><td>-Dhbase.zookeeper.quorum=master1.example.com</td></tr>\r\n\
         <tr><td>-Dhbase.rootdir=hdfs://master1.example.com:8020/hbase</td></tr></table>\r\n",
    );
    body.push_str("</body></html>\r\n");
    body.into_bytes()
}

fn environment_page() -> Vec<u8> {
    let body = "<html><body><table>\r\n\
        <tr><th>java.version</th><td><div class=\"java.version\">\r\n    1.6.0_36\r\n    </div></td></tr>\r\n\
        <tr><th>os.name</th><td><div class=\"os.name\">\r\n    Linux\r\n    </div></td></tr>\r\n\
        <tr><th>user.name</th><td><div class=\"user.name\">\r\n    PRIVATE_USER\r\n    </div></td></tr>\r\n\
        <tr><th>random.secret</th><td><div class=\"random.secret\">\r\n    PRIVATE_SECRET\r\n    </div></td></tr>\r\n\
        </table></body></html>";
    body.as_bytes().to_vec()
}

fn configuration_page() -> Vec<u8> {
    let body = "<html><body><table>\r\n\
        <tr><th>flume.master.servers</th><td><div class=\"flume.master.servers\">\r\n    master1.example.com\r\n    </div></td></tr>\r\n\
        <tr><th>fs.default.name</th><td><div class=\"fs.default.name\">\r\n    hdfs://master1.example.com:8020\r\n    </div></td></tr>\r\n\
        </table></body></html>";
    body.as_bytes().to_vec()
}

fn read_request(socket: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut block = [0u8; 1024];
    while request.len() < 8192 {
        let count = socket.read(&mut block).unwrap();
        if count == 0 {
            break;
        }
        request.extend_from_slice(&block[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&request).into_owned()
}

fn respond(socket: &mut TcpStream, status: u16, body: &[u8], declared: usize) {
    let head = format!(
        "HTTP/1.1 {status} Flume fixture\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
    );
    socket.write_all(head.as_bytes()).unwrap();
    socket.write_all(body).unwrap();
}

type Page = (&'static str, u16, Vec<u8>);

/// Accept exactly `expected` sequential requests and serve the matching page.
fn serve(pages: Vec<Page>, expected: usize) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        for _ in 0..expected {
            let (mut socket, _) = loop {
                match listener.accept() {
                    Ok(accepted) => break accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "fixture never received a request"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("fixture accept failed: {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = read_request(&mut socket);
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .expect("request line");
            let (_, status, body) = pages
                .iter()
                .find(|(page, _, _)| *page == path)
                .unwrap_or_else(|| panic!("unexpected request path {path}"));
            respond(&mut socket, *status, body, body.len());
        }
        thread::sleep(Duration::from_millis(300));
        assert!(
            listener.accept().is_err(),
            "no additional connection may be requested"
        );
    });
    (address, handle)
}

fn success_pages() -> Vec<Page> {
    vec![
        (MASTER_PATH, 200, master_page()),
        (ENVIRONMENT_PATH, 200, environment_page()),
        (CONFIG_PATH, 200, configuration_page()),
    ]
}

#[test]
fn complete_master_pages_are_observed_with_allowlisted_values() {
    let (address, server) = serve(success_pages(), 3);
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(rows[0].details["Advertised version"], ["0.9.4-cdh3u3"]);
    assert_eq!(
        rows[0].details["Advertised build date"],
        ["Mon Jan 13 12:00:00 UTC 2014"]
    );
    assert_eq!(rows[0].details["Advertised server identifier"], ["0"]);
    assert_eq!(
        rows[0].details["Advertised node hostnames"],
        ["node1.example.com", "node2.example.com"]
    );
    assert_eq!(
        rows[0].details["Advertised ZooKeeper quorum"],
        ["master1.example.com"]
    );
    assert_eq!(
        rows[0].details["Advertised HBase root directory"],
        ["hdfs://master1.example.com:8020/hbase"]
    );
    let environment = &rows[0].details["Advertised environment"];
    assert!(environment.contains(&"java.version: 1.6.0_36".to_owned()));
    assert!(environment.contains(&"os.name: Linux".to_owned()));
    let configuration = &rows[0].details["Advertised configuration"];
    assert!(configuration.contains(&"flume.master.servers: master1.example.com".to_owned()));
    assert!(configuration.contains(&"fs.default.name: hdfs://master1.example.com:8020".to_owned()));
    assert_eq!(rows[0].details["Page coverage"].len(), 3);
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn a_non_flume_or_truncated_master_page_produces_no_row() {
    let (address, server) = serve(
        vec![(MASTER_PATH, 200, b"<html>not a flume page</html>".to_vec())],
        1,
    );
    assert!(run(endpoint(address), TIMEOUT, &mut || true).is_empty());
    server.join().unwrap();

    let (address, server) = serve(
        vec![(MASTER_PATH, 200, b"<b>Version:</b> truncated".to_vec())],
        1,
    );
    assert!(run(endpoint(address), TIMEOUT, &mut || true).is_empty());
    server.join().unwrap();
}

#[test]
fn secondary_page_failure_is_reported_without_losing_the_master_observation() {
    let pages = vec![
        (MASTER_PATH, 200, master_page()),
        (ENVIRONMENT_PATH, 500, b"unavailable".to_vec()),
        (CONFIG_PATH, 200, configuration_page()),
    ];
    let (address, server) = serve(pages, 3);
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert!(!rows[0].details.contains_key("Advertised environment"));
    assert_eq!(
        rows[0].details["Page coverage"][1],
        "/masterenv.jsp: HTTP 500"
    );
    assert!(rows[0].details.contains_key("Advertised configuration"));
}

#[test]
fn identity_bearing_and_unknown_values_are_never_persisted() {
    let (address, server) = serve(success_pages(), 3);
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    let saved = serde_json::to_string(&rows).unwrap();
    for private in ["PRIVATE_BUILDER", "PRIVATE_USER", "PRIVATE_SECRET"] {
        assert!(!saved.contains(private), "leaked: {private}");
    }
    assert!(saved.contains("0.9.4-cdh3u3"));
}

#[test]
fn exact_keys_and_matching_cells_reject_secret_shaped_properties_and_locations() {
    let body = br#"<table>
        <tr><th>java.version</th><td><div class="java.version">17.0.9</div></td></tr>
        <tr><th>java.version.secret</th><td><div class="java.version.secret">PRIVATE_PREFIX</div></td></tr>
        <tr><th>os.password</th><td><div class="os.password">PRIVATE_PASSWORD</div></td></tr>
        <tr><th>os.name</th><td><div class="other">PRIVATE_MISMATCH</div></td></tr>
        <tr><th>fs.default.name</th><td><div class="fs.default.name">hdfs://reader:PRIVATE_PASSWORD@host/</div></td></tr>
        <tr><th>flume.master.servers</th><td><div class="flume.master.servers">host?token=PRIVATE_TOKEN</div></td></tr>
        </table>"#;
    assert_eq!(
        table_values(body, ENVIRONMENT_KEYS, MAX_TABLE_VALUES),
        ["java.version: 17.0.9"]
    );
    assert!(table_values(body, CONFIG_KEYS, MAX_TABLE_VALUES).is_empty());
    for value in [
        "hdfs://user:password@host/root",
        "hdfs://user:password%40host/root",
        "hdfs://host/root?token=PRIVATE",
        "hdfs://host/root%3ftoken=PRIVATE",
        "hdfs://host/root#PRIVATE",
        "hdfs://user:password&#64;host/root",
    ] {
        assert!(!public_location(value), "{value}");
    }
}

#[test]
fn flume_context_is_required_and_location_values_remain_bounded() {
    assert!(project(b"<html><b>Version:</b> 1.2.3,</html>").is_none());
    let mut body = master_page();
    for index in 0..32 {
        body.extend(format!("<p>hbase.rootdir=hdfs://node{index}/data</p>").as_bytes());
    }
    body.extend(b"<p>hbase.rootdir=hdfs://user:PRIVATE_PASSWORD@host/data</p>");
    let details = project(&body).unwrap();
    assert_eq!(details["Advertised HBase root directory"].len(), MAX_LINKS);
    let row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    };
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}

#[test]
fn cancellation_before_the_network_sends_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        endpoint(listener.local_addr().unwrap()),
        TIMEOUT,
        &mut || false,
    );
    assert!(rows.is_empty());
    assert!(listener.accept().is_err());
}

#[test]
fn non_unicast_endpoint_is_rejected_before_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    for text in ["255.255.255.255:35871", "224.0.0.1:35871", "0.0.0.0:35871"] {
        let rows = run(endpoint(text.parse().unwrap()), TIMEOUT, &mut || true);
        assert_eq!(rows.len(), 1, "address: {text}");
        assert_eq!(rows[0].id, ID, "address: {text}");
        assert_eq!(rows[0].status, "not_assessed", "address: {text}");
        assert!(crate::protocol_checks::validate(&rows), "address: {text}");
    }
    assert!(listener.accept().is_err());
}
