// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn renderer_generation_restart_preserves_pending_and_unique_path_variant_limits() {
    let config = Config {
        enabled: true,
        max_template_variants: 1,
        max_query_variants: 1,
        ..Default::default()
    };
    let mut frontier = Frontier::new(&config);
    let mut coverage = Coverage::default();
    frontier.offer(
        "/app/items/1".into(),
        0,
        "seed",
        Kind::Page,
        &config,
        &mut coverage,
    );
    frontier.queue.pop_front();
    frontier.offer(
        "/app/pending".into(),
        1,
        "link",
        Kind::Page,
        &config,
        &mut coverage,
    );
    assert!(frontier.restart_generation("/app/items/1", &config, &mut coverage));
    assert_eq!(frontier.queue.len(), 2);
    assert_eq!(frontier.queue.front().unwrap().path, "/app/items/1");
    frontier.offer(
        "/app/pending".into(),
        1,
        "link",
        Kind::Page,
        &config,
        &mut coverage,
    );
    frontier.offer(
        "/app/items/2".into(),
        1,
        "link",
        Kind::Page,
        &config,
        &mut coverage,
    );
    assert_eq!(frontier.queue.len(), 2);
    assert_eq!(coverage.duplicates, 1);
    assert_eq!(coverage.template_limited, 1);
    assert_eq!(frontier.templates["/app/items/{id}"], 1);
    assert_eq!(frontier.seen.len(), 2);
    frontier.queue.clear();
    assert!(frontier.restart_generation("/app/items/1", &config, &mut coverage));
    assert_eq!(frontier.templates["/app/items/{id}"], 1);
    assert_eq!(coverage.admitted, 4);
}
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) headers: String,
    pub(super) body: String,
}
pub(super) fn html(body: &str) -> Reply {
    Reply {
        status: 200,
        headers: "Content-Type: text/html\r\n".into(),
        body: body.into(),
    }
}
pub(super) fn text(body: &str) -> Reply {
    Reply {
        status: 200,
        headers: "Content-Type: text/plain\r\n".into(),
        body: body.into(),
    }
}
fn xml(body: &str) -> Reply {
    Reply {
        status: 200,
        headers: "Content-Type: application/xml\r\n".into(),
        body: body.into(),
    }
}
pub(super) struct Site {
    address: SocketAddr,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Vec<String>>>,
}
impl Site {
    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(super) fn new(mut handler: impl FnMut(&str, SocketAddr) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut paths = Vec::new();
            while !finished.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    bytes.extend(byte);
                }
                let request = String::from_utf8(bytes).unwrap();
                let path = request
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .to_owned();
                paths.push(path.clone());
                let reply = handler(&path, address);
                let response = format!(
                    "HTTP/1.1 {} Fixture\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.headers,
                    reply.body.len(),
                    reply.body
                );
                let _ = stream.write_all(response.as_bytes());
            }
            paths
        });
        Self {
            address,
            done,
            worker: Some(worker),
        }
    }
    pub(super) fn run(&self, seed: &str, config: &Config) -> Report {
        run(
            Endpoint {
                address: self.address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            seed,
            true,
            "",
            config,
            &mut || true,
        )
    }
    pub(super) fn finish(mut self) -> Vec<String> {
        self.done.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Site {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
pub(super) fn config() -> Config {
    Config {
        enabled: true,
        max_pages: 24,
        max_requests: 48,
        max_bytes: 1048576,
        ..Default::default()
    }
}
#[test]
fn robots_merges_matching_groups_uses_longest_rule_and_handles_wildcards() {
    let policy=discovery::Robots::parse(b"User-agent: *\nDisallow: /\nUser-agent: Cumo\nDisallow: /private\nAllow: /private/public\nDisallow: /*.bak$\nUser-agent: cumo\nAllow: /equal\nDisallow: /equal\n").unwrap();
    assert!(policy.allows("/other"));
    assert!(!policy.allows("/private/x"));
    assert!(policy.allows("/private/public/x"));
    assert!(!policy.allows("/file.bak"));
    assert!(policy.allows("/file.bak/more"));
    assert!(policy.allows("/equal"));
    assert!(discovery::Robots::parse(b"User-agent: *\nDisallow: /%2fprivate").is_none());
}
#[test]
fn sitemap_xml_reuses_bounded_namespace_parser_without_dtd_or_ambiguous_locations() {
    let parsed=discovery::sitemap(br#"<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://site.test/app/?page=1&amp;sort=asc</loc></url></urlset>"#).unwrap();
    assert!(!parsed.index);
    assert_eq!(parsed.locations, ["https://site.test/app/?page=1&sort=asc"]);
    for source in [
        "<!DOCTYPE x SYSTEM 'http://foreign.test/x'><urlset/>",
        "<urlset><url><loc>/a</loc><loc>/b</loc></url></urlset>",
        "<urlset xmlns='https://foreign.test/schema'><url><loc>/a</loc></url></urlset>",
    ] {
        assert!(discovery::sitemap(source.as_bytes()).is_none());
    }
}
#[test]
fn metadata_can_only_add_same_origin_scoped_pages_and_robots_is_enforced_before_io() {
    let site = Site::new(|path, address| match path {
        "/robots.txt" => text(
            "User-agent: *\nDisallow: /app/private\nAllow: /app/private/public\nSitemap: /map-index.xml\n",
        ),
        "/sitemap.xml" => xml(&format!(
            "<urlset><url><loc>http://localhost:{}/app/from-map</loc></url><url><loc>/outside</loc></url></urlset>",
            address.port()
        )),
        "/map-index.xml" => xml(
            "<sitemapindex><sitemap><loc>/nested.xml</loc></sitemap><sitemap><loc>/map-index.xml</loc></sitemap></sitemapindex>",
        ),
        "/nested.xml" => xml(
            "<urlset><url><loc>/app/private/secret</loc></url><url><loc>/app/private/public</loc></url><url><loc>http://foreign.invalid/app/x</loc></url></urlset>",
        ),
        "/app/" => html("<a href='link'>one</a><a href='private/secret'>blocked</a>"),
        _ => html("done"),
    });
    let report = site.run(
        "/app/",
        &Config {
            discover_robots: true,
            discover_sitemap: true,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.coverage.sitemaps, 3);
    assert_eq!(report.coverage.rejected_robots, 1);
    assert!(report.coverage.rejected_scope >= 2);
    assert!(report.coverage.duplicates >= 2);
    let paths = site.finish();
    assert_eq!(paths[0], "/robots.txt");
    assert!(!paths.contains(&"/app/private/secret".into()));
    assert!(paths.contains(&"/app/private/public".into()));
    assert!(!paths.contains(&"/outside".into()));
    assert!(
        paths
            .iter()
            .filter(|p| p.as_str() == "/map-index.xml")
            .count()
            == 1
    );
}
#[test]
fn unreadable_robots_fails_closed_without_navigating_the_application() {
    let site = Site::new(|_, _| html("<html>not a crawler policy</html>"));
    let report = site.run(
        "/app/",
        &Config {
            discover_robots: true,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.status, "limited");
    assert!(report.checkpoint.is_some());
    assert_eq!(site.finish(), ["/robots.txt"]);
    assert!(
        Config {
            discover_robots: true,
            allow_paths: vec!["/app".into()],
            ..config()
        }
        .validate()
        .is_err()
    );
}
#[test]
fn path_policy_query_variants_and_pagination_terminate_with_exact_offer_counts() {
    let site = Site::new(|path, _| {
        if path == "/app/" {
            html(
                "<a href='list?page=1'>one</a><a href='list?page=2'>two</a><a href='list?page=3'>limited</a><a href='list?token=HIDDEN'>secret</a><a href='list?action=delete'>action</a><a href='denied/x'>excluded</a>",
            )
        } else {
            let next = if path.ends_with('1') { 2 } else { 3 };
            html(&format!(
                "<link rel='next' href='list?page={next}'><a href='./'>loop</a>"
            ))
        }
    });
    let report = site.run(
        "/app/",
        &Config {
            max_query_variants: 2,
            deny_paths: vec!["/app/denied".into()],
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.requests, 3);
    assert_eq!(report.coverage.query_suppressed, 2);
    assert_eq!(report.coverage.query_limited, 2);
    assert_eq!(report.coverage.rejected_policy, 1);
    assert_eq!(report.coverage.duplicates, 3);
    assert_eq!(report.coverage.candidates, 11);
    assert_eq!(report.coverage.admitted, 3);
    assert!(
        report
            .surfaces
            .iter()
            .any(|surface| surface.source == "pagination")
    );
    let encoded = serde_json::to_string(&report).unwrap();
    for value in ["HIDDEN", "?page=1", "?page=2", "action=delete"] {
        assert!(!encoded.contains(value));
    }
    assert_eq!(
        site.finish(),
        ["/app/", "/app/list?page=1", "/app/list?page=2"]
    );
}
#[test]
fn template_caps_bound_numeric_path_pagination_and_mask_identifiers() {
    let site = Site::new(|path, _| {
        if path == "/app/" {
            html("<a href='items/1'>start</a>")
        } else {
            let n = path.rsplit('/').next().unwrap().parse::<u64>().unwrap();
            html(&format!("<a href='/app/items/{}'>next</a>", n + 1))
        }
    });
    let report = site.run(
        "/app/",
        &Config {
            max_depth: 4,
            max_template_variants: 2,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.requests, 3);
    assert_eq!(report.coverage.template_limited, 1);
    assert_eq!(report.templates["/app/items/{id}"], 2);
    assert_eq!(report.pages[1].path, "/app/items/{id}");
    assert_ne!(report.pages[1].identity_hash, report.pages[2].identity_hash);
    assert_eq!(site.finish(), ["/app/", "/app/items/1", "/app/items/2"]);
}
#[test]
fn two_equal_missing_controls_identify_catch_all_candidates_without_vulnerability_claims() {
    let site = Site::new(|path, _| {
        if path == "/app/" {
            html("<a href='real'>real</a><a href='fake'>fake</a>")
        } else if path == "/app/real" {
            html("real page")
        } else {
            let mut response = html("<a href='inferred-child'>generic catch all</a>");
            response
                .headers
                .push_str("Set-Cookie: private=HIDDEN; SameSite=None\r\n");
            response
        }
    });
    let report = site.run(
        "/app/",
        &Config {
            soft404_checks: true,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.requests, 5);
    assert_eq!(report.coverage.soft404_candidates, 1);
    let fake = report
        .pages
        .iter()
        .find(|page| page.path == "/app/fake")
        .unwrap();
    assert!(fake.catch_all);
    assert!(fake.checks.is_empty());
    assert!(
        !site
            .finish()
            .iter()
            .any(|path| path.contains("inferred-child"))
    );
}
#[test]
fn different_control_bodies_do_not_establish_soft404() {
    let site = Site::new(|path, _| {
        if path == "/app/" {
            html("<a href='real'>real</a>")
        } else {
            html(path)
        }
    });
    let report = site.run(
        "/app/",
        &Config {
            soft404_checks: true,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.coverage.soft404_candidates, 0);
    site.finish();
}
#[test]
fn retry_after_is_honored_and_excessive_values_stop_without_early_retry() {
    let mut root = 0;
    let site = Site::new(move |path, _| {
        if path == "/app/" {
            root += 1;
            if root == 1 {
                Reply {
                    status: 503,
                    headers: "Retry-After: 0\r\nContent-Type: text/plain\r\n".into(),
                    body: "busy".into(),
                }
            } else {
                html("<a href='slow'>slow</a>")
            }
        } else {
            Reply {
                status: 429,
                headers: "Retry-After: 99\r\nContent-Type: text/plain\r\n".into(),
                body: "later".into(),
            }
        }
    });
    let report = site.run(
        "/app/",
        &Config {
            max_retries: 2,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.requests, 3);
    assert_eq!(report.coverage.retries, 1);
    assert_eq!(report.coverage.discarded_bytes, 4);
    assert_eq!(report.status, "limited");
    assert!(report.checkpoint.is_some());
    assert_eq!(site.finish(), ["/app/", "/app/", "/app/slow"]);
}
#[test]
fn continuation_is_scoped_private_and_keeps_nonresumable_coverage_gaps() {
    let site = Site::new(|path, _| {
        if path == "/app/" {
            html(
                "<a href='a'>a</a><a href='b'>b</a><a href='users/123456789'>masked</a><a href='list?page=PRIVATE'>query</a>",
            )
        } else {
            html("<a href='./'>loop</a>")
        }
    });
    let original = Config {
        max_pages: 1,
        max_requests: 1,
        max_query_variants: 1,
        ..config()
    };
    let report = site.run("/app/", &original);
    report.validate().unwrap();
    let checkpoint = report.checkpoint.clone().unwrap();
    assert_eq!(report.coverage.pending, 4);
    assert_eq!(report.coverage.checkpoint_omitted, 2);
    assert_eq!(checkpoint.pending.len(), 2);
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains("123456789"));
    assert!(!serialized.contains("PRIVATE"));
    let resumed = Config {
        max_pages: 8,
        max_requests: 12,
        resume: Some(checkpoint.clone()),
        ..original.clone()
    };
    resumed.validate().unwrap();
    let next = site.run("/app/", &resumed);
    next.validate().unwrap();
    assert_eq!(next.requests, 2);
    assert_eq!(next.coverage.inherited_omissions, 2);
    assert_eq!(next.status, "limited");
    assert_eq!(next.coverage.duplicates, 2);
    assert!(next.checkpoint.is_none());
    let mut changed = resumed.clone();
    changed.allow_paths = vec!["/app/a".into()];
    assert!(changed.validate().is_err());
    let other = Site::new(|_, _| panic!("wrong origin must not connect"));
    let refused = other.run("/app/", &resumed);
    assert_eq!(refused.status, "unassessed");
    assert!(other.finish().is_empty());
    assert!(
        validate_resume_targets(
            &resumed,
            &[format!("{}/app/", checkpoint.origin)],
            &[site.address.port()]
        )
        .is_ok()
    );
    assert!(
        validate_resume_targets(
            &resumed,
            &[format!("{}/other/", checkpoint.origin)],
            &[site.address.port()]
        )
        .is_err()
    );
    assert_eq!(site.finish(), ["/app/", "/app/a", "/app/b"]);
}
#[test]
fn legacy_reports_and_checkpoint_tampering_are_validated_independently() {
    let old:Report=serde_json::from_value(serde_json::json!({"version":1,"assessed_at":1,"origin":"http://localhost:80","root":"","status":"complete","requests":0,"bytes":0,"blocked":0,"pages":[],"surfaces":[],"limitations":[]})).unwrap();
    old.validate().unwrap();
    let site = Site::new(|_, _| html("<a href='child'>next</a>"));
    let report = site.run(
        "/app/",
        &Config {
            max_pages: 1,
            max_requests: 1,
            ..config()
        },
    );
    let mut malformed = report.clone();
    malformed.checkpoint.as_mut().unwrap().pending[0].path = "/outside".into();
    assert!(malformed.validate().is_err());
    let mut legacy = report;
    legacy.version = 1;
    assert!(legacy.validate().is_err());
    site.finish();
}

#[test]
fn explicitly_selected_query_seed_keeps_m1_scope_without_following_its_query_links() {
    let site = Site::new(|_, _| html("<a href='?token=NOT_FOLLOWED'>token</a>"));
    let report = site.run("/app/?token=OPERATOR_SELECTED", &config());
    report.validate().unwrap();
    assert_eq!(report.requests, 1);
    assert_eq!(report.coverage.query_suppressed, 1);
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("OPERATOR_SELECTED")
    );
    assert_eq!(site.finish(), ["/app/?token=OPERATOR_SELECTED"]);
}
#[test]
fn custom_path_key_redaction_and_identifier_opt_out_are_policy_aware() {
    let mut config = config();
    config.redact_path_keys = vec!["ticket".into()];
    assert_eq!(
        policy::display("/app/ticket/SHORT_SECRET?x=PRIVATE", &config, false),
        "/app/ticket/{id}"
    );
    assert_eq!(
        policy::display("/app/users/12345", &config, false),
        "/app/users/{id}"
    );
    config.redact_identifiers = false;
    assert_eq!(
        policy::display("/app/users/12345", &config, false),
        "/app/users/12345"
    );
    assert_eq!(
        policy::display("/app/ticket/SHORT_SECRET", &config, false),
        "/app/ticket/{id}"
    );
    assert!(policy::allows(
        &Config {
            allow_paths: vec!["/app".into()],
            deny_paths: vec!["/app/private".into()],
            ..config.clone()
        },
        "/app/public"
    ));
    assert!(!policy::allows(
        &Config {
            allow_paths: vec!["/app".into()],
            ..config
        },
        "/application"
    ));
}
#[test]
fn checkpoint_scope_and_policy_are_checked_before_task_enqueue_and_survive_export_import() {
    use crate::{api::dispatch, store::Store};
    use std::sync::Mutex;
    let site = Site::new(|_, _| html("<a href='next'>next</a>"));
    let original = Config {
        max_pages: 1,
        max_requests: 1,
        ..config()
    };
    let report = site.run("/app/", &original);
    let checkpoint = report.checkpoint.clone().unwrap();
    let resumed = Config {
        max_pages: 8,
        max_requests: 12,
        resume: Some(checkpoint.clone()),
        ..original
    };
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-web-m2-api"));
    let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
    let body = serde_json::json!({"name":"Web continuation","targets":format!("{}/app",checkpoint.origin),"ports":site.address.port().to_string(),"nuclei":false,"assessments":true,"advanced":{"web_scanner":resumed}});
    dispatch(
        &store,
        "POST",
        "/api/scan/preview",
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let mut invalid = body.clone();
    invalid["targets"] =
        serde_json::json!(format!("http://other.invalid:{}/app", site.address.port()));
    assert!(
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&invalid).unwrap()
        )
        .unwrap_err()
        .contains("saved origin/subtree")
    );
    let mut query = body.clone();
    query["targets"] = serde_json::json!(format!("{}/app?token=UNDECLARED", checkpoint.origin));
    assert!(
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&query).unwrap()
        )
        .is_err()
    );
    let mut tampered = body.clone();
    tampered["advanced"]["web_scanner"]["resume"]["pending"][0]["path"] =
        serde_json::json!("/app/?token=PRIVATE");
    assert!(
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&tampered).unwrap()
        )
        .is_err()
    );
    dispatch(
        &store,
        "POST",
        "/api/tasks",
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let exported = dispatch(&store, "GET", "/api/export", b"").unwrap();
    assert_eq!(
        exported["tasks"][0]["advanced"]["web_scanner"]["resume"]["pending"][0]["path"],
        "/app/next"
    );
    drop(store);
    let restored = Store::open(&directory).unwrap();
    assert_eq!(
        restored.workspace.tasks[0]
            .advanced
            .web_scanner
            .resume
            .as_ref()
            .unwrap()
            .pending
            .len(),
        1
    );
    drop(restored);
    std::fs::remove_dir_all(directory).unwrap();
    site.finish();
}

#[test]
fn sitemap_document_ceiling_keeps_duplicates_separate_from_omitted_new_maps() {
    let site = Site::new(|path, _| {
        if path == "/sitemap.xml" {
            xml(
                "<sitemapindex><sitemap><loc>/a.xml</loc></sitemap><sitemap><loc>/b.xml</loc></sitemap><sitemap><loc>/c.xml</loc></sitemap><sitemap><loc>/d.xml</loc></sitemap></sitemapindex>",
            )
        } else if path.ends_with(".xml") {
            xml("<sitemapindex><sitemap><loc>/sitemap.xml</loc></sitemap></sitemapindex>")
        } else {
            html("page")
        }
    });
    let report = site.run(
        "/app/",
        &Config {
            discover_sitemap: true,
            ..config()
        },
    );
    report.validate().unwrap();
    assert_eq!(report.coverage.sitemaps, 4);
    assert_eq!(report.coverage.frontier_limited, 1);
    assert_eq!(report.coverage.duplicates, 3);
    assert_eq!(site.finish().len(), 5);
}

#[test]
fn malicious_imported_counter_sizes_return_errors_without_arithmetic_panics() {
    let site = Site::new(|_, _| html("page"));
    let report = site.run("/app/", &config());
    let mut bytes = report.clone();
    bytes.pages[0].bytes = usize::MAX;
    assert!(bytes.validate().is_err());
    let mut counters = report;
    counters.coverage.admitted = usize::MAX;
    assert!(counters.validate().is_err());
    site.finish();
}

#[test]
fn full_site_prefetch_retains_pages_shorter_than_their_declared_length() {
    // Some directory servers (for example Express `serve-index`) advertise a
    // Content-Length slightly larger than the body they actually write. The
    // serial crawl accepts that shortfall, so the full-site parallel prefetch
    // must use the same discovery fetch instead of the strict asset parser.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut bytes = Vec::new();
            while bytes.len() < 4096 && !bytes.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                bytes.push(byte[0]);
            }
            let body = "<html><body>directory listing</body></html>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len() + 32,
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    let report = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "/",
        true,
        "",
        &Config {
            enabled: true,
            full_site: true,
            discover_paths: true,
            max_path_probes: 4,
            discover_robots: false,
            discover_sitemap: false,
            soft404_checks: false,
            ..config()
        },
        &mut || true,
    );
    done.store(true, Ordering::Release);
    worker.join().unwrap();
    assert_eq!(report.coverage.failures, 0, "{:?}", report.limitations);
    assert!(
        report.pages.iter().any(|page| page.path == "/admin"),
        "short-body directory candidate was not retained: {:?}",
        report.limitations
    );
}
