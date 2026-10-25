// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
const XML: &str = "<root xmlns='urn:schemas-upnp-org:device-1-0' configId='123'><specVersion><major>2</major><minor>0</minor></specVersion><URLBase>https://PRIVATE.invalid/base/</URLBase><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Example gateway</friendlyName><manufacturer>Example vendor</manufacturer><manufacturerURL>https://PRIVATE.invalid/vendor/</manufacturerURL><modelName>Gateway M1</modelName><modelNumber>1.2</modelNumber><modelDescription>Test gateway</modelDescription><modelURL>https://PRIVATE.invalid/model/</modelURL><serialNumber>PRIVATE-SERIAL</serialNumber><UDN>uuid:11111111-2222-3333-4444-555555555555</UDN><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>urn:upnp-org:serviceId:PRIVATE</serviceId><SCPDURL>https://PRIVATE.invalid/service.xml</SCPDURL><controlURL>https://PRIVATE.invalid/AddPortMapping</controlURL><eventSubURL>https://PRIVATE.invalid/event</eventSubURL></service></serviceList><presentationURL>https://PRIVATE.invalid/ui/</presentationURL></device></root>";
fn child(index: usize) -> String {
    format!(
        "<device><deviceType>urn:example-org:device:Sensor:1</deviceType><friendlyName>Sensor {index}</friendlyName><manufacturer>Example vendor</manufacturer><modelName>S1</modelName><UDN>uuid:00000000-0000-0000-0000-{index:012}</UDN></device>"
    )
}
#[test]
fn namespace_aware_device_tree_retains_associated_metadata_and_discards_ids_urls_and_actions() {
    let nested = XML.replace(
        "</presentationURL></device>",
        &format!(
            "</presentationURL><deviceList>{}</deviceList></device>",
            child(1)
        ),
    );
    let row = assess(
        200,
        Some("Application/XML; charset=utf-8"),
        nested.as_bytes(),
    );
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Validated device count"], ["2"]);
    assert_eq!(row.details["Validated service-type count"], ["1"]);
    assert!(row.details["Friendly name advertisements"][1].contains("parent #1"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(!serde_json::to_string(&row).unwrap().contains("11111111"));
    assert!(crate::protocol_checks::validate(&[row]));
    for end in 0..XML.len() {
        assert_eq!(
            assess(200, Some("text/xml"), &XML.as_bytes()[..end]).status,
            "not_assessed"
        );
    }
    for (status, mime) in [
        (404, Some("text/xml")),
        (302, Some("application/xml")),
        (401, Some("text/xml")),
        (200, Some("text/html")),
        (200, None),
    ] {
        let row = assess(status, mime, XML.as_bytes());
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("Validated device count"));
    }
}
#[test]
fn ambiguous_required_fields_wrong_namespaces_and_external_entities_are_never_device_identity() {
    for invalid in [
        XML.replace(NS, "urn:wrong"),
        XML.replace("<major>2</major>", "<major>3</major>"),
        XML.replace("<minor>0</minor>", "<minor>1</minor>"),
        XML.replace(
            "<modelName>Gateway M1</modelName>",
            "<modelName>M1</modelName><modelName>M2</modelName>",
        ),
        XML.replace(
            "<friendlyName>Example gateway</friendlyName>",
            "<friendlyName/>",
        ),
        XML.replace(
            "uuid:11111111-2222-3333-4444-555555555555",
            "PRIVATE.invalid",
        ),
        XML.replace(
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:service:InternetGatewayDevice:1",
        ),
        format!("<!DOCTYPE root [<!ENTITY x SYSTEM 'file:///PRIVATE'>]>{XML}"),
    ] {
        let row = assess(200, Some("text/xml"), invalid.as_bytes());
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("Validated device count"));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn later_embedded_tree_errors_preserve_completed_devices_with_explicit_coverage_and_bounded_display()
 {
    let children = (1..=32).map(child).collect::<String>();
    let body = XML.replace(
        "</presentationURL></device>",
        &format!("</presentationURL><deviceList>{children}</deviceList></device>"),
    );
    let row = assess(200, Some("text/xml"), body.as_bytes());
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Validated device count"], ["32"]);
    assert_eq!(row.details["Device type advertisements"].len(), 8);
    assert!(row.details["Coverage"][0].starts_with("Incomplete"));
    assert!(crate::protocol_checks::validate(&[row]));
    let repeated = child(1).replace(
        "uuid:00000000-0000-0000-0000-000000000001",
        "uuid:11111111-2222-3333-4444-555555555555",
    );
    let body = XML.replace(
        "</presentationURL></device>",
        &format!("</presentationURL><deviceList>{repeated}</deviceList></device>"),
    );
    let row = assess(200, Some("text/xml"), body.as_bytes());
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Validated device count"], ["1"]);
    assert!(row.details["Coverage"][0].starts_with("Incomplete"));
}
fn read_request(stream: std::net::TcpStream) -> (std::net::TcpStream, String) {
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut input = BufReader::new(stream);
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    let first = line.trim_end().to_string();
    let mut length = 0;
    loop {
        line.clear();
        assert!(input.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        assert!(!line.starts_with("Authorization:"));
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = value.trim().parse::<usize>().unwrap();
            assert!(length < 8192);
        }
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body).unwrap();
    assert!(!body.windows(7).any(|w| w == b"PRIVATE"));
    (input.into_inner(), first)
}
fn reply(stream: &mut std::net::TcpStream, status: u16, server: &str, body: &str) {
    let wire = format!(
        "HTTP/1.1 {status} Test\r\nServer: {server}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(wire.as_bytes()).unwrap();
}
#[test]
fn explicit_urls_keep_the_exact_selected_path_without_returned_resources_or_fallback_and_hide_description_query_labels()
 {
    for mode in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let path = match mode {
            0 => "/description.xml?token=PRIVATE",
            1 => "/custom/device.xml?view=all",
            _ => "/chosen",
        };
        let worker = std::thread::spawn(move || {
            let methods = match mode {
                0 => vec!["HEAD", "OPTIONS", "GET"],
                1 => vec!["HEAD", "GET", "OPTIONS"],
                _ => vec!["HEAD", "OPTIONS"],
            };
            for method in methods {
                let (stream, _) = listener.accept().unwrap();
                let (mut stream, line) = read_request(stream);
                assert_eq!(line, format!("{method} {path} HTTP/1.1"));
                reply(
                    &mut stream,
                    if method == "GET" && mode == 1 {
                        404
                    } else {
                        200
                    },
                    if mode == 0 {
                        "Fixture"
                    } else {
                        "OS/1 UPnP/1.0 Product/2"
                    },
                    if method == "GET" && mode == 0 {
                        XML
                    } else {
                        ""
                    },
                );
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            &format!("http://selected.invalid{path}"),
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        worker.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        let row = rows.iter().find(|row| row.id == "native-upnp-info");
        if mode == 2 {
            assert!(row.is_none());
        } else {
            let row = row.unwrap();
            assert_eq!(
                row.status,
                if mode == 0 {
                    "observed"
                } else {
                    "not_assessed"
                }
            );
            assert_eq!(row.details["Description request outcomes"].len(), 1);
            assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
            if mode == 0 {
                assert!(row.details["Request"][0].contains("query omitted"));
            }
        }
    }
}
#[test]
fn bare_host_candidates_use_only_fixed_404_fallback_paths_and_preserve_all_attempts() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stopped = Arc::new(AtomicBool::new(false));
    let worker_stop = stopped.clone();
    let worker = std::thread::spawn(move || {
        let until = std::time::Instant::now() + Duration::from_secs(6);
        let mut requests = Vec::new();
        while !worker_stop.load(Ordering::Relaxed) && std::time::Instant::now() < until {
            let (stream, _) = match listener.accept() {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(error) => panic!("{error}"),
            };
            let (mut stream, line) = read_request(stream);
            let parts = line.split_ascii_whitespace().collect::<Vec<_>>();
            let method = parts[0];
            let path = parts[1];
            let (status, server, body) = if method == "HEAD" {
                (200, "OS/1 UPnP/2.0 Product/2", "")
            } else if method == "GET" && path == "/rootDesc.xml" {
                (404, "Fixture", "")
            } else if method == "GET" && path == "/description.xml" {
                (410, "Fixture", "")
            } else if method == "GET" && path == "/upnp/device.xml" {
                (200, "Fixture", XML)
            } else {
                (404, "Fixture", "")
            };
            reply(&mut stream, status, server, body);
            requests.push(line);
        }
        requests
    });
    let rows = crate::native_http::run(
        address,
        "selected.invalid",
        "http",
        "",
        Duration::from_millis(500),
        false,
        || true,
    );
    stopped.store(true, Ordering::Relaxed);
    let requests = worker.join().unwrap();
    let row = rows
        .iter()
        .find(|row| row.id == "native-upnp-info")
        .unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Description request outcomes"].len(), 3);
    assert!(row.details["Description request outcomes"][0].contains("404"));
    assert!(row.details["Description request outcomes"][1].contains("410"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(requests.iter().all(|line| !line.contains("PRIVATE")));
    assert_eq!(
        requests
            .iter()
            .filter(|line| line.starts_with("GET /rootDesc.xml "))
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|line| line.starts_with("GET /upnp/device.xml "))
            .count(),
        1
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = crate::native_http::run(
        listener.local_addr().unwrap(),
        "http://selected.invalid/description.xml",
        "http",
        "",
        Duration::from_secs(1),
        false,
        || false,
    );
    assert!(
        rows.iter()
            .any(|row| row.id == "native-upnp-info" && row.status == "not_assessed")
    );
    assert!(listener.accept().is_err());
}
