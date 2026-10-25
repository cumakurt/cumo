// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn https_redirect_requires_same_selected_endpoint_and_reports_cancelled_tls_separately() {
    let endpoint = Endpoint {
        address: "192.0.2.1:8443".parse().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: false,
    };
    for location in [
        "https://selected.invalid:8443/PRIVATE?token=PRIVATE",
        "https://192.0.2.1:8443/",
    ] {
        assert!(same_endpoint(endpoint, 302, location));
    }
    for location in [
        "https://outside.invalid:8443/",
        "https://selected.invalid/",
        "https://selected.invalid:443/",
        "http://selected.invalid:8443/",
        "/relative",
        "https://user:PRIVATE@selected.invalid:8443/",
        "https://selected.invalid:8443@outside.invalid/",
    ] {
        assert!(!same_endpoint(endpoint, 302, location));
    }
    assert!(!same_endpoint(
        endpoint,
        304,
        "https://selected.invalid:8443/"
    ));
    let row = assess(
        endpoint,
        302,
        "https://selected.invalid:8443/PRIVATE?PRIVATE",
        Instant::now() + Duration::from_secs(1),
        &mut || false,
    )
    .unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details["Pinned TLS assessment"][0].contains("cancelled"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    assert!(
        assess(
            Endpoint {
                tls: true,
                ..endpoint
            },
            302,
            "https://selected.invalid:8443/",
            Instant::now(),
            &mut || true
        )
        .is_none()
    );
}
#[test]
#[ignore = "requires openssl, python3 and local TLS sockets"]
fn same_port_redirect_verifies_real_pinned_tls_without_following_location() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory =
        Directory(std::env::temp_dir().join(crate::operations::id("cumo-redirect-tls")));
    std::fs::create_dir(&directory.0).unwrap();
    let cert = directory.0.join("cert.pem");
    let key = directory.0.join("key.pem");
    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-out"
            ])
            .arg(&cert)
            .arg("-keyout")
            .arg(&key)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let script = r#"
import socket,ssl,sys
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.num_tickets=0;context.load_cert_chain(sys.argv[1],sys.argv[2])
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(3);listener.settimeout(5)
port=listener.getsockname()[1];print(port,flush=True)
def request(sock,method):
    sock.settimeout(3);wire=b''
    while not wire.endswith(b'\r\n\r\n'):
        part=sock.recv(1);assert part;wire+=part
        assert len(wire)<4096
    assert wire.startswith(method+b' /selected HTTP/1.1\r\n')
    assert b'PRIVATE' not in wire
    assert b'Authorization:' not in wire and b'Cookie:' not in wire
plain,_=listener.accept();request(plain,b'HEAD')
plain.sendall(('HTTP/1.1 302 Found\r\nLocation: https://selected.invalid:%d/PRIVATE?token=PRIVATE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'%port).encode());plain.close()
raw,_=listener.accept();raw.settimeout(3);secure=context.wrap_socket(raw,server_side=True)
try:
    assert secure.recv(1)==b''
except (BrokenPipeError,ConnectionResetError):
    pass # A client that sends no application data can close before TLS shutdown.
secure.close()
plain,_=listener.accept();request(plain,b'OPTIONS');plain.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');plain.close();listener.close()
"#;
    let mut running = Running(
        Command::new("python3")
            .args(["-u", "-c", script])
            .arg(&cert)
            .arg(&key)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(running.0.stdout.take().unwrap());
    let mut port = String::new();
    output.read_line(&mut port).unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    let rows = crate::native_http::run(
        address,
        &format!("http://selected.invalid:{}/selected", address.port()),
        "http",
        "",
        Duration::from_secs(1),
        true,
        || true,
    );
    assert!(running.0.wait().unwrap().success());
    assert!(crate::protocol_checks::validate(&rows));
    let row = rows
        .iter()
        .find(|row| row.id == "native-https-redirect")
        .unwrap();
    assert!(row.details["Pinned TLS assessment"][0].starts_with("Completed"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
}
