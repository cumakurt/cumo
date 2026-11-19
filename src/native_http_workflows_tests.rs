// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
struct Server {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn new(
        respond: impl Fn(&str, &str) -> (u16, &'static str, Vec<u8>, Vec<(&'static str, String)>)
        + Send
        + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let thread = std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let (mut socket, _) = match listener.accept() {
                    Ok(p) => p,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                loop {
                    let mut byte = [0];
                    if socket.read_exact(&mut byte).is_err() {
                        break;
                    }
                    bytes.push(byte[0]);
                    if bytes.ends_with(b"\r\n\r\n") {
                        break;
                    }
                    assert!(bytes.len() < 8192);
                }
                let request = String::from_utf8(bytes).unwrap();
                assert!(!request.contains("Authorization:"));
                assert!(!request.contains("Cookie:"));
                let first = request.lines().next().unwrap();
                let mut parts = first.split_ascii_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap();
                assert!(["GET", "HEAD", "OPTIONS", "CUMO-METADATA"].contains(&method));
                let (status, mime, body, headers) = respond(method, path);
                seen.lock().unwrap().push(request.clone());
                write!(socket,"HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n",body.len()).unwrap();
                for (k, v) in headers {
                    write!(socket, "{k}: {v}\r\n").unwrap();
                }
                socket.write_all(b"\r\n").unwrap();
                if method != "HEAD" {
                    let _ = socket.write_all(&body);
                }
            }
        });
        Self {
            address,
            stop,
            requests,
            thread: Some(thread),
        }
    }
    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            address: self.address,
            host: "unresolvable.invalid",
            interface: "",
            tls: false,
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn response(status: u16, body: &[u8]) -> Response {
    Response {
        request_wire: Vec::new(),
        response_wire: Vec::new(),
        collected_bytes: body.len(),
        status,
        body: body.into(),
        headers: BTreeMap::from([("content-type".into(), "text/html".into())]),
        ambiguous: BTreeSet::new(),
        cookies: vec![],
    }
}
const PASSWD:&[u8]=b"root:x:0:0:PRIVATE_PERSON:/PRIVATE_HOME:/bin/sh\nfixture:x:1000:1000:PRIVATE_OTHER:/home/fixture:/bin/false\n";
#[test]
fn complete_workflows_reach_real_pinned_routes_and_discard_secret_content() {
    let server = Server::new(|method, path| {
        let mut headers = vec![];
        let mut status = 200;
        let mut mime = "text/html";
        let body=match path{
            "/"=>{headers.push(("Set-Cookie","session=PRIVATE_TOKEN; HttpOnly; SameSite=None".into()));headers.push(("Content-Security-Policy","default-src *; script-src 'unsafe-inline'".into()));b"<html><title>Fixture &amp; public</title><a href='/index.php'>source</a></html>".to_vec()},
            "/index.php"=>b"<html><title>Selected file</title><p>A public application document body.</p></html>".to_vec(),
            "/index.bak"=>b"<?php $password='PRIVATE_CONFIG_PASSWORD'; /* a source backup */ ?>".to_vec(),
            "/wp-login.php"=>b"<html><input id='user_login'><button id='wp-submit'>Sign in</button></html>".to_vec(),
            "/~reader/"=>b"<html><title>Index of /~reader/</title><h1>Index of /~reader/</h1><a href='public.txt'>public.txt</a></html>".to_vec(),
            "/../../../../etc/passwd"|"/%2e%2e/%2e%2e/%2e%2e/etc/passwd"=>{mime="text/plain";PASSWD.to_vec()},
            "/.git/HEAD"=>{mime="text/plain";b"ref: refs/heads/PRIVATE_BRANCH\n".to_vec()},
            "/.git/config"=>{mime="text/plain";b"[core]\nrepositoryformatversion=0\n[remote \"origin\"]\nurl=https://PRIVATE_URL\n".to_vec()},
            "/.git/info/refs"=>{mime="text/plain";format!("{}\trefs/heads/PRIVATE_BRANCH\n","a".repeat(40)).into_bytes()},
            "/.git/objects/info/packs"=>{mime="text/plain";format!("P pack-{}.pack\n","b".repeat(40)).into_bytes()},
            "/.git/index"=>{mime="application/octet-stream";[b"DIRC".as_slice(),&2u32.to_be_bytes(),&1u32.to_be_bytes()].concat()},
            "/crossdomain.xml"=>{mime="application/xml";b"<cross-domain-policy><allow-access-from domain='*' secure='false'/></cross-domain-policy>".to_vec()},
            "/irj/go/km/navigation?Uri=/"=>b"<html><span class='urTxtStd'>PRIVATE_LABEL</span><a href='?Uri=/PRIVATE_ONE'>one</a><a href='?Uri=/PRIVATE_TWO'>two</a></html>".to_vec(),
            "/evox/about"=>{mime="application/xml";b"<obj><str name='vendorName' val='Trane'/><str name='productName' val='Tracer SC'/><str name='productVersion' val='v4.40'/><str name='kernelVersion' val='2.6'/><str name='hardwareType' val='HW12'/><str name='hardwareSerialNumber' val='PRIVATE_SERIAL'/></obj>".to_vec()},
            "/evox/equipment/installedSummary"=>{mime="application/xml";b"<list><obj><uri name='equipmentUri' val='/equipment/PRIVATE_PATH'/><str name='equipmentFamily' val='AirHandler'/><str name='deviceName' val='PRIVATE_DEVICE'/><bool name='isOffline' val='false'/></obj></list>".to_vec()},
            _=>{status=404;b"<html><title>Missing fixture resource</title></html>".to_vec()},
        };
        if method == "OPTIONS" {
            headers.push(("Allow", "GET, HEAD, OPTIONS, PUT".into()));
        }
        (status, mime, body, headers)
    });
    let rows = complete_with_vhosts(
        server.endpoint(),
        &["/".into(), "/~reader/".into()],
        &[],
        Duration::from_secs(1),
        &mut || true,
    );
    for id in [
        "native-http-title-workflow",
        "native-http-cookie-policy",
        "native-http-security-policy",
        "native-http-cors-policy",
        "native-http-method-validation",
        "native-http-application-enum",
        "native-http-backup-discovery",
        "native-http-userdir-enumeration",
        "native-http-traversal-files",
        "native-http-git-inventory",
        "native-http-crossdomain-policy",
        "native-http-sap-km-root-listing",
        "native-http-trane-inventory",
    ] {
        let row = rows
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("missing {id}: {rows:?}"));
        assert_ne!(row.status, "not_assessed", "{id}: {row:?}");
    }
    let json = serde_json::to_string(&rows).unwrap();
    assert!(!json.contains("PRIVATE"), "{json}");
    assert!(json.contains("Fixture &amp; public") || json.contains("Fixture & public"));
    assert!(json.contains("AirHandler"));
    assert!(json.contains("WordPress"));
    assert!(json.contains("source/configuration format"));
    assert!(crate::protocol_checks::validate(&rows), "{rows:?}");
    let requests = server.requests.lock().unwrap();
    assert!(requests.len() <= 48);
    assert!(
        requests
            .iter()
            .all(|r| r.contains("Host: unresolvable.invalid:"))
    );
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with("GET /irj/go/km/navigation?Uri=/ "))
    );
    assert!(
        requests
            .iter()
            .all(|r| !r.contains("PRIVATE_BRANCH") && !r.contains("/equipment/PRIVATE_PATH"))
    );
}
#[test]
fn protected_get_baseline_is_required_and_head_success_alone_is_not_bypass() {
    for (unknown, expected) in [
        (
            b"The actually returned route content is PRIVATE_PROTECTED".as_slice(),
            "risk_indicator",
        ),
        (b"denied".as_slice(), "observed"),
    ] {
        let unknown = unknown.to_vec();
        let server = Server::new(move |method, path| match method {
            "HEAD" => (200, "text/html", vec![], vec![]),
            "OPTIONS" => (
                200,
                "text/plain",
                vec![],
                vec![("Allow", "GET, HEAD, PUT".into())],
            ),
            _ if path.starts_with("/.cumo-method-missing-") => (
                404,
                "text/html",
                b"missing diagnostic route".to_vec(),
                vec![],
            ),
            _ => (200, "text/html", unknown.clone(), vec![]),
        });
        let base = response(403, b"denied");
        let negative = response(404, b"missing");
        let mut active = || true;
        let mut probes = Probes {
            endpoint: server.endpoint(),
            deadline: Instant::now() + Duration::from_secs(1),
            requests: 0,
            bytes: 0,
            active: &mut active,
        };
        let rows = method_flow(&mut probes, "/protected", Some(&base), Some(&negative));
        assert_eq!(rows[1].status, expected);
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.contains(" /protected HTTP/1.1"))
                .count(),
            3
        );
        assert!(
            requests
                .iter()
                .any(|r| r.starts_with("CUMO-METADATA /.cumo-method-missing-"))
        );
    }
}
#[test]
fn identical_catchall_application_backups_and_traversal_do_not_become_findings() {
    let body=b"<html><title>login</title><input id='user_login'><button id='wp-submit'>Sign in</button><a href='/index.php'>file</a></html>";
    let server = Server::new(move |_, _| (200, "text/html", body.to_vec(), vec![]));
    let mut active = || true;
    let mut probes = Probes {
        endpoint: server.endpoint(),
        deadline: Instant::now() + Duration::from_secs(1),
        requests: 0,
        bytes: 0,
        active: &mut active,
    };
    let negative = response(200, body);
    let app = enum_apps(&mut probes, Some(&negative));
    assert!(!app.details.contains_key("Matched application endpoints"));
    assert_ne!(
        backups(&mut probes, "/index.php", Some(&negative), "fixture").status,
        "risk_indicator"
    );
    let account = response(200, PASSWD);
    assert_ne!(
        traversal(&mut probes, Some(&account), Some(&account)).status,
        "risk_indicator"
    );
}
#[test]
fn two_independent_origins_detect_reflection_and_credential_mismatch_without_content_storage() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for origin in [
            "https://cumo.invalid",
            "https://cumo-alternate.invalid",
            "https://cumo.invalid",
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut b = [0];
                socket.read_exact(&mut b).unwrap();
                bytes.push(b[0]);
                if bytes.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains(&format!("Origin: {origin}\r\n")));
            if text.starts_with("OPTIONS ") {
                assert!(text.contains("Access-Control-Request-Method: GET\r\n"));
                assert!(text.contains("Access-Control-Request-Headers: X-Cumo-Metadata\r\n"));
            }
            write!(socket,"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\nVary: Origin\r\nContent-Length: 7\r\n\r\nPRIVATE").unwrap();
        }
    });
    let mut active = || true;
    let mut probes = Probes {
        endpoint: Endpoint {
            address,
            host: "unresolvable.invalid",
            interface: "",
            tls: false,
        },
        deadline: Instant::now() + Duration::from_secs(1),
        requests: 0,
        bytes: 0,
        active: &mut active,
    };
    let result = cors(&mut probes, "/selected");
    server.join().unwrap();
    assert_eq!(result.status, "risk_indicator");
    assert!(result.details["CORS comparison"][0].contains("reflection true"));
    assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
}
#[test]
fn syntax_policies_cookies_titles_and_boot_formats_reject_false_positives() {
    assert_eq!(title(b"<!--<title>fake</title>--><script><title>fake</title></script><title>Real &amp; public</title>"),Some("Real & public".into()));
    assert!(title(b"<title>one</title><title>two</title>").is_none());
    assert!(title(b"<title>unfinished").is_none());
    assert_eq!(
        policy_xml(
            b"<cross-domain-policy><!--<allow-access-from domain='*'/>--></cross-domain-policy>"
        ),
        Some((0, 0))
    );
    assert!(
        policy_xml(
            b"<!DOCTYPE x [<!ENTITY secret SYSTEM 'file:///etc/passwd'>]><cross-domain-policy/>"
        )
        .is_none()
    );
    assert!(policy_xml(b"<html>domain=\"*\"</html>").is_none());
    assert!(boot_ini(b"[boot loader]\ntimeout=30\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\n[operating systems]\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"PRIVATE\"\n"));
    assert!(!boot_ini(b"[boot loader] [operating systems] example"));
    let mut input = response(200, b"");
    input.cookies = vec!["session=PRIVATE; Secure; Secure; HttpOnly; SameSite=Unsupported".into()];
    let output = cookies(&input);
    assert_eq!(output.status, "risk_indicator");
    assert!(!serde_json::to_string(&output).unwrap().contains("PRIVATE"));
    input
        .headers
        .insert("strict-transport-security".into(), "max-age=0".into());
    input
        .headers
        .insert("x-frame-options".into(), "ALLOWALL".into());
    let output = policies(&input, true);
    assert_eq!(output.status, "risk_indicator");
    assert!(
        output.details["Policy assessment"]
            .iter()
            .any(|s| s.contains("max-age 0"))
    );
}
#[test]
fn redirected_titles_never_connect_outside_the_selected_peer_or_follow_cycles() {
    let server = Server::new(|_, path| match path {
        "/" => (302, "text/html", vec![], vec![("Location", "/next".into())]),
        "/next" => (
            200,
            "text/html",
            b"<title>Redirected fixture</title>".to_vec(),
            vec![],
        ),
        _ => (
            302,
            "text/html",
            vec![],
            vec![("Location", "https://unselected.invalid/".into())],
        ),
    });
    let mut active = || true;
    let mut probes = Probes {
        endpoint: server.endpoint(),
        deadline: Instant::now() + Duration::from_secs(1),
        requests: 0,
        bytes: 0,
        active: &mut active,
    };
    let (row, _, path) = title_flow(&mut probes, "/", None);
    assert_eq!(path, "/next");
    assert_eq!(row.details["Document title"], ["Redirected fixture"]);
    let (row, _, _) = title_flow(&mut probes, "/outside", None);
    assert_eq!(row.status, "not_assessed");
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}
#[test]
fn cancellation_invalid_scope_and_request_budget_prevent_unbounded_or_external_probing() {
    let server = Server::new(|_, _| (404, "text/plain", b"missing".to_vec(), vec![]));
    assert_eq!(
        complete_with_vhosts(
            server.endpoint(),
            &[],
            &[],
            Duration::from_secs(1),
            &mut || { false }
        )[0]
        .status,
        "not_assessed"
    );
    assert_eq!(
        complete_with_vhosts(
            server.endpoint(),
            &["//unselected.invalid/".into()],
            &[],
            Duration::from_secs(1),
            &mut || true
        )[0]
        .status,
        "not_assessed"
    );
    assert!(server.requests.lock().unwrap().is_empty());
    let mut active = || true;
    let mut probes = Probes {
        endpoint: server.endpoint(),
        deadline: Instant::now() + Duration::from_secs(1),
        requests: 48,
        bytes: 0,
        active: &mut active,
    };
    assert!(matches!(probes.fetch("/", "GET"), Err(Error::ByteLimit)));
    assert!(redirect(server.endpoint(), "/", "http://other.invalid/").is_none());
    assert!(relative("/", "//other.invalid/").is_none());
    assert!(relative("/", "/../private").is_none());
}

#[test]
fn diagnostic_method_catchall_and_error_pages_do_not_imply_protected_content() {
    for reflect in [false, true] {
        let server = Server::new(move |_, path| {
            let body = if reflect {
                format!("Unsupported method CUMO-METADATA at {path}; use GET for this resource")
            } else {
                "Generic diagnostic route fallback without private route data".into()
            };
            (200, "text/plain", body.into_bytes(), vec![])
        });
        let mut active = || true;
        let mut p = Probes {
            endpoint: server.endpoint(),
            deadline: Instant::now() + Duration::from_secs(1),
            requests: 0,
            bytes: 0,
            active: &mut active,
        };
        let rows = method_flow(
            &mut p,
            "/protected",
            Some(&response(403, b"denied")),
            Some(&response(404, b"missing")),
        );
        assert_eq!(rows[1].status, "observed");
        let requests = server.requests.lock().unwrap();
        assert!(
            requests
                .iter()
                .any(|r| r.starts_with("CUMO-METADATA /.cumo-method-missing-"))
        );
    }
}
#[test]
fn csp_valid_nonce_hash_gates_and_strict_dynamic_follow_script_scope_without_claiming_nonce_matches()
 {
    let hash = crate::digest::base64_encode(&[7; 32]);
    for (policy, expected) in [
        (
            "script-src 'nonce-QWxhZGRpbg==' 'unsafe-inline'".into(),
            "observed",
        ),
        (
            format!("script-src 'sha256-{hash}' 'unsafe-inline'"),
            "observed",
        ),
        (
            "script-src 'nonce-QWxhZGRpbg==' 'strict-dynamic' 'unsafe-inline' * data:".into(),
            "observed",
        ),
        (
            "script-src 'nonce-QWxhZGRpbg==' 'unsafe-inline' 'unsafe-eval'".into(),
            "risk_indicator",
        ),
        (
            "script-src 'nonce-!' 'unsafe-inline'".into(),
            "risk_indicator",
        ),
        (
            "script-src 'sha256-YQ==' 'unsafe-inline'".into(),
            "risk_indicator",
        ),
        ("script-src 'strict-dynamic' *".into(), "risk_indicator"),
        (
            "style-src 'nonce-QWxhZGRpbg=='; script-src 'unsafe-inline'".into(),
            "risk_indicator",
        ),
    ] {
        let mut input = response(200, b"<script nonce='mismatched'>PRIVATE</script>");
        input
            .headers
            .insert("content-security-policy".into(), policy.clone());
        let output = policies(&input, true);
        assert_eq!(output.status, expected, "{policy}");
        assert!(
            output.details["Policy assessment"]
                .iter()
                .any(|s| s.contains("nonce/hash matching and additional script scopes unassessed"))
        );
        assert!(!serde_json::to_string(&output).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn redirected_document_does_not_replace_the_selected_path_get_method_baseline() {
    let server = Server::new(|_, path| {
        if path == "/" {
            (
                302,
                "text/html",
                b"redirect root".to_vec(),
                vec![("Location", "/public".into())],
            )
        } else if path == "/public" {
            (
                200,
                "text/html",
                b"<title>Public landing page</title>".to_vec(),
                vec![],
            )
        } else {
            (404, "text/plain", b"missing".to_vec(), vec![])
        }
    });
    let rows = complete_with_vhosts(
        server.endpoint(),
        &[],
        &[],
        Duration::from_secs(1),
        &mut || true,
    );
    let method = rows
        .iter()
        .find(|r| r.id == "native-http-method-validation")
        .unwrap();
    assert_eq!(method.details["Executed safe methods"][0], "GET: 302");
    let title = rows
        .iter()
        .find(|r| r.id == "native-http-title-workflow")
        .unwrap();
    assert_eq!(title.details["Document title"], ["Public landing page"]);
    assert!(server.requests.lock().unwrap().len() <= 48);
}
fn header_response(headers: &[(&str, &str)]) -> Response {
    let mut input = response(200, b"<html>public fixture body</html>");
    for (name, value) in headers {
        input.headers.insert((*name).into(), (*value).into());
    }
    input
}
fn cache_rows(
    server: &Server,
    primary: Option<&Response>,
    secondary: Option<&Response>,
    virtual_hosts: &[String],
) -> Vec<ResultRow> {
    let mut active = || true;
    let mut probes = Probes {
        endpoint: server.endpoint(),
        deadline: Instant::now() + Duration::from_secs(1),
        requests: 0,
        bytes: 0,
        active: &mut active,
    };
    cache_diagnostics(&mut probes, "/", primary, secondary, virtual_hosts)
}
#[test]
fn cache_key_shapes_project_vary_and_cache_control_labels() {
    let server = Server::new(|_, _| (404, "text/plain", b"missing".to_vec(), vec![]));
    let primary = header_response(&[
        (
            "vary",
            "Authorization, Cookie, Accept-Language, Origin, X-Cumo-Metadata",
        ),
        ("cache-control", "public, max-age=60"),
        ("etag", "\"fixture-etag\""),
        ("age", "12"),
    ]);
    let secondary = header_response(&[("vary", "Authorization"), ("etag", "\"fixture-etag\"")]);
    let rows = cache_rows(&server, Some(&primary), Some(&secondary), &[]);
    assert_eq!(rows.len(), 4);
    let key = rows
        .iter()
        .find(|r| r.id == "native-http-cache-key-shape")
        .unwrap();
    assert_eq!(key.status, "observed");
    let shape = &key.details["Cache key shape"][0];
    assert!(shape.contains("request-target"), "{shape}");
    assert!(shape.contains("authorization"), "{shape}");
    assert!(shape.contains("cookie"), "{shape}");
    assert!(shape.contains("accept*"), "{shape}");
    assert!(shape.contains("origin"), "{shape}");
    assert!(shape.contains("x-declared:x-cumo-metadata"), "{shape}");
    assert!(shape.contains("shared-store-admissible"), "{shape}");
    assert!(shape.contains("validator:etag"), "{shape}");
    assert!(shape.contains("intermediary-age"), "{shape}");
    assert!(shape.contains("etag-stable-across-gets"), "{shape}");
    let star = header_response(&[("vary", "*"), ("cache-control", "no-store")]);
    let rows = cache_rows(&server, Some(&star), None, &[]);
    let key = rows
        .iter()
        .find(|r| r.id == "native-http-cache-key-shape")
        .unwrap();
    assert!(key.details["Cache key shape"][0].contains("vary:*"));
    assert!(key.details["Cache key shape"][0].contains("no-store"));
}
#[test]
fn vary_star_and_missing_vary_with_shared_cache_are_authorization_boundary_indicators() {
    let server = Server::new(|_, _| (404, "text/plain", b"missing".to_vec(), vec![]));
    for (headers, expected) in [
        (
            vec![("vary", "*"), ("cache-control", "public")],
            "risk_indicator",
        ),
        (
            vec![("cache-control", "public, max-age=30")],
            "risk_indicator",
        ),
        (vec![("age", "5")], "risk_indicator"),
        (
            vec![
                ("vary", "Authorization, Cookie"),
                ("cache-control", "public"),
            ],
            "observed",
        ),
        (
            vec![("vary", "Accept"), ("cache-control", "private")],
            "observed",
        ),
    ] {
        let mut primary = header_response(&headers);
        if expected == "risk_indicator" && headers.iter().any(|(k, _)| *k == "cache-control") {
            primary
                .cookies
                .push("session=PRIVATE_TOKEN; HttpOnly".into());
        }
        let rows = cache_rows(&server, Some(&primary), None, &[]);
        let boundary = rows
            .iter()
            .find(|r| r.id == "native-http-authorization-boundary")
            .unwrap();
        assert_eq!(boundary.status, expected, "{headers:?}");
        assert!(
            boundary.details["Authorization boundary"][0].contains("not exploitation proof"),
            "{boundary:?}"
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn duplicate_security_headers_surface_as_inconclusive_ambiguous_outcomes() {
    let server = Server::new(|_, _| (404, "text/plain", b"missing".to_vec(), vec![]));
    let mut primary = header_response(&[]);
    primary.ambiguous.insert("content-security-policy".into());
    primary.ambiguous.insert("location".into());
    primary
        .cookies
        .push("session=PRIVATE_TOKEN; HttpOnly".into());
    let rows = cache_rows(&server, Some(&primary), None, &[]);
    let ambiguous = rows
        .iter()
        .find(|r| r.id == "native-http-ambiguous-headers")
        .unwrap();
    assert_eq!(ambiguous.status, "risk_indicator");
    let value = &ambiguous.details["ambiguous_headers"][0];
    assert!(value.contains("inconclusive"), "{value}");
    assert!(value.contains("content-security-policy"), "{value}");
    assert!(value.contains("location"), "{value}");
    assert!(value.contains("values not selected"), "{value}");
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    let clean = header_response(&[("content-type", "text/html")]);
    let rows = cache_rows(&server, Some(&clean), None, &[]);
    let ambiguous = rows
        .iter()
        .find(|r| r.id == "native-http-ambiguous-headers")
        .unwrap();
    assert_eq!(ambiguous.status, "observed");
    assert!(
        ambiguous.details["ambiguous_headers"][0].contains("no security-relevant duplicate"),
        "{ambiguous:?}"
    );
}
#[test]
fn host_header_reflection_requires_virtual_host_and_differs_only_on_distinct_bodies() {
    for identical in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                let mut bytes = Vec::new();
                loop {
                    let mut b = [0];
                    if socket.read_exact(&mut b).is_err() {
                        break;
                    }
                    bytes.push(b[0]);
                    if bytes.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8(bytes).unwrap();
                let host_default = text.contains("Host: unresolvable.invalid:");
                let body: Vec<u8> = if identical {
                    b"same fixture body".to_vec()
                } else if host_default {
                    b"default host body".to_vec()
                } else {
                    b"vhost app.example.test body".to_vec()
                };
                write!(
                    socket,
                    "HTTP/1.1 200 Fixture\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                let _ = socket.write_all(&body);
            }
        });
        let mut active = || true;
        let mut probes = Probes {
            endpoint: Endpoint {
                address,
                host: "unresolvable.invalid",
                interface: "",
                tls: false,
            },
            deadline: Instant::now() + Duration::from_secs(1),
            requests: 0,
            bytes: 0,
            active: &mut active,
        };
        let without = host_header_handling(&mut probes, "/", None, &[]);
        assert_eq!(without.status, "not_assessed");
        assert!(
            without.details["Host header assessment"][0].contains("unassessed"),
            "{without:?}"
        );
        let with = host_header_handling(&mut probes, "/", None, &["app.example.test".into()]);
        server.join().unwrap();
        if identical {
            assert_eq!(with.status, "observed", "{with:?}");
            assert!(
                with.details["vhost_escape"][0].contains("body-hash equal true"),
                "{with:?}"
            );
            assert!(
                !with.details["host_header_reflection"][0]
                    .contains("hostname bytes in alternate body true"),
                "{with:?}"
            );
        } else {
            assert_eq!(with.status, "risk_indicator", "{with:?}");
            assert!(
                with.details["host_header_reflection"][0]
                    .contains("hostname bytes in alternate body true"),
                "{with:?}"
            );
            assert!(
                with.details["vhost_escape"][0].contains("body-hash equal false"),
                "{with:?}"
            );
        }
        assert!(!serde_json::to_string(&with).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn no_cache_findings_without_headers_and_row_counts_stay_bounded() {
    let server = Server::new(|_, _| (404, "text/plain", b"missing".to_vec(), vec![]));
    let bare = response(200, b"<html>plain</html>");
    let rows = cache_rows(&server, Some(&bare), None, &[]);
    assert!(rows.len() <= 4, "{rows:?}");
    for row in &rows {
        assert_ne!(row.status, "risk_indicator", "{row:?}");
        assert!(
            row.recommendation.contains("not exploitation proof")
                || row.recommendation.contains("no credential"),
            "{row:?}"
        );
    }
    let key = rows
        .iter()
        .find(|r| r.id == "native-http-cache-key-shape")
        .unwrap();
    assert!(key.details["Cache key shape"][0].contains("vary-absent"));
    assert!(key.details["Cache key shape"][0].contains("disposition-unknown"));
    let mut with_secrets = header_response(&[
        ("vary", "Authorization"),
        ("cache-control", "public"),
        ("etag", "\"PRIVATE_ETAG\""),
    ]);
    with_secrets
        .cookies
        .push("session=PRIVATE_TOKEN; Secure".into());
    let rows = cache_rows(&server, Some(&with_secrets), None, &[]);
    assert!(rows.len() <= 4, "{rows:?}");
    let json = serde_json::to_string(&rows).unwrap();
    assert!(!json.contains("PRIVATE"), "{json}");
    assert!(crate::protocol_checks::validate(&rows), "{rows:?}");
}
