// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
const RESPONSE: &str = "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><RetrieveServiceContentResponse xmlns='urn:vim25'><returnval><about><name>Virtualization service</name><version>8.0</version><apiVersion>8.0</apiVersion><apiType>HostAgent</apiType><build>12345</build><instanceUuid>PRIVATE_UUID</instanceUuid></about><sessionManager type='SessionManager'>PRIVATE_REF</sessionManager></returnval></RetrieveServiceContentResponse></s:Body></s:Envelope>";
#[test]
fn service_content_retains_about_metadata_but_not_object_references_or_instance_ids() {
    let row = assess("/sdk", 200, RESPONSE.as_bytes()).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["apiType"], ["HostAgent"]);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    for body in [RESPONSE.replace("urn:vim25","urn:wrong"),RESPONSE.replace("<version>8.0</version>","<version>8</version><version>9</version>"),RESPONSE.replace("HostAgent","UnknownAPI"),"<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><s:Fault><faultstring>PRIVATE</faultstring></s:Fault></s:Body></s:Envelope>".into()]{assert_eq!(assess("/sdk",200,body.as_bytes()).unwrap().status,"not_assessed");}
    for status in [301, 401, 403, 500] {
        assert_eq!(
            assess("/sdk", status, RESPONSE.as_bytes()).unwrap().status,
            "not_assessed"
        );
    }
}
#[test]
fn service_content_sends_only_the_fixed_anonymous_read_operation_on_the_pinned_url() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS", "POST"] {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                socket.read_line(&mut line).unwrap();
                assert!(!line.is_empty());
                lines.push(line.clone());
                if line == "\r\n" {
                    break;
                }
            }
            assert_eq!(lines[0], format!("{method} /sdk HTTP/1.1\r\n"));
            assert!(!lines.iter().any(
                |line| line.to_ascii_lowercase().starts_with("authorization:")
                    || line.to_ascii_lowercase().starts_with("cookie:")
            ));
            let body = if method == "POST" {
                assert!(
                    lines
                        .iter()
                        .any(|line| line == "SOAPAction: \"urn:vim25/6.5\"\r\n")
                );
                let size = lines
                    .iter()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .trim()
                    .parse::<usize>()
                    .unwrap();
                let mut bytes = vec![0; size];
                socket.read_exact(&mut bytes).unwrap();
                let root = native_xml::parse(&bytes).unwrap();
                let body = root.child(&root.uri, "Body").unwrap();
                assert_eq!(body.children.len(), 1);
                let operation = body.child("urn:vim25", "RetrieveServiceContent").unwrap();
                assert_eq!(
                    operation.child("urn:vim25", "_this").unwrap().scalar(),
                    Some("ServiceInstance")
                );
                RESPONSE
            } else {
                ""
            };
            socket.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).unwrap();
            socket
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }
    });
    let rows = crate::native_http::run(
        address,
        &format!("http://selected.invalid:{}/sdk", address.port()),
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
            .find(|row| row.id == "native-vmware-version")
            .unwrap()
            .status,
        "observed"
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
}
