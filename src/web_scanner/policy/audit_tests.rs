// SPDX-License-Identifier: AGPL-3.0-only
use crate::{native_wire, web_scanner};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};
#[test]
fn encoded_equivalent_must_not_bypass_declared_deny_path() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let received = seen.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let done = stop.clone();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done.load(Ordering::Acquire) && Instant::now() < deadline {
            let Ok((mut socket, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut bytes = Vec::new();
            while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                if socket.read(&mut b).unwrap_or(0) == 0 {
                    break;
                }
                bytes.extend(b);
            }
            let request = String::from_utf8_lossy(&bytes);
            let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
            received.lock().unwrap().push(path.clone());
            let body = match path.as_str() {
                "/" => {
                    "<a href='/public'>public</a><a href='/private'>denied</a><a href='/%70rivate'>encoded denied</a>"
                }
                "/private" | "/%70rivate" => "<title>DENIED_RESOURCE_CANARY</title>",
                _ => "<title>PUBLIC_RESOURCE_CANARY</title>",
            };
            let _ = write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let endpoint = native_wire::Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let config = web_scanner::Config {
        enabled: true,
        full_site: true,
        deny_paths: vec!["/private".into()],
        budget: web_scanner::ResourceBudget {
            max_pages: 6,
            max_requests: 16,
            max_bytes: 1048576,
            max_surfaces: 16,
            max_frontier: 16,
            max_seconds: 5,
        },
        ..Default::default()
    };
    config.validate().unwrap();
    let report = web_scanner::run(endpoint, "/", true, "", &config, &mut || true);
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    let paths = seen.lock().unwrap();
    println!(
        "actual_engine=true deny=/private root={:?} sent_paths={paths:?} requests={}",
        report.root, report.requests
    );
    assert!(
        paths.iter().any(|p| p == "/public"),
        "positive control: actual engine must crawl public page"
    );
    assert!(
        !paths.iter().any(|p| p == "/private"),
        "literal deny must remain enforced"
    );
    assert!(
        !paths.iter().any(|p| p == "/%70rivate"),
        "encoded equivalent reached denied fixture resource"
    );
}

#[test]
fn deny_prefixes_match_case_insensitively_so_excluded_subtrees_cannot_be_reached_by_case_variants()
{
    let mut config = web_scanner::Config {
        deny_paths: vec!["/private".into()],
        ..Default::default()
    };
    config.validate().unwrap();
    // Case-insensitive backends (IIS, many Windows hosts, some proxies) resolve
    // these to the same excluded resource. A deny rule must fail closed.
    for path in [
        "/PRIVATE",
        "/Private",
        "/pRiVaTe/report",
        "/%50RIVATE",
        "/PUBLIC/../PRIVATE",
    ] {
        assert!(
            !super::allows(&config, path),
            "case variant of a denied prefix was admitted: {path}"
        );
    }
    // Positive controls: the deny rule must not start rejecting unrelated paths.
    for path in ["/public", "/Private-other", "/public/%C3%A7elik"] {
        assert!(super::allows(&config, path), "positive control: {path}");
    }
    // Allow-list semantics stay case-sensitive: a deny rule never widens access.
    config.allow_paths = vec!["/public".into()];
    assert!(super::allows(&config, "/public/ok"), "positive control");
    assert!(!super::allows(&config, "/PUBLIC/ok"), "/PUBLIC/ok");
}

#[test]
fn windows_path_aliases_of_a_denied_prefix_cannot_reach_the_excluded_subtree() {
    // AUD-0020: on Windows/IIS the same resource is reachable through a trailing dot,
    // a trailing space, or an NTFS alternate data stream. A deny rule must fail closed
    // for those aliases exactly as it does for case variants (AUD-0014).
    let config = web_scanner::Config {
        deny_paths: vec!["/private".into()],
        ..Default::default()
    };
    config.validate().unwrap();
    for path in [
        "/private.",
        "/private/.",
        "/private%20",
        "/private ",
        "/private::$DATA",
        "/private::$data",
        "/private:$DATA",
    ] {
        assert!(
            !super::allows(&config, path),
            "Windows alias of a denied prefix was admitted: {path}"
        );
    }
    // Positive controls: ordinary paths and near-miss names stay admitted.
    for path in ["/public", "/private-other", "/privatex"] {
        assert!(super::allows(&config, path), "positive control: {path}");
    }
}

#[test]
fn canonical_policy_checks_never_widen_allow_or_deny_prefixes() {
    let mut config = web_scanner::Config {
        deny_paths: vec!["/private".into()],
        ..Default::default()
    };
    for path in [
        "/%70rivate",
        "/pr%69vate",
        "/%2570rivate",
        "/public/%2e%2e/private",
        "/public%2f..%2fprivate",
        "/private;view=1",
        "/private%3bview=1",
        "/public/%5cprivate",
        "/private%3fpublic",
        "/%2525252570rivate",
    ] {
        assert!(!super::allows(&config, path), "{path}");
    }
    for path in [
        "/public",
        "/private-other",
        "/public/%C3%A7elik",
        "/public?next=%70rivate",
    ] {
        assert!(super::allows(&config, path), "{path}");
    }
    config.allow_paths = vec!["/public".into()];
    for path in ["/public/ok", "/public/%C3%A7elik", "/public/a%2fb"] {
        assert!(super::allows(&config, path), "{path}");
    }
    for path in [
        "/%70ublic/ok",
        "/public/%2e%2e/other",
        "/public/%2e%2e/private",
    ] {
        assert!(!super::allows(&config, path), "{path}");
    }
}
