// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn compatible_http_layer_is_distinct_from_generic_http_or_actual_tunnel_verification() {
    for suffix in [
        "",
        "Content-Length: 18446744073709551615\r\n",
        "Content-Type: application/octet-stream\r\nConnection: keep-alive\r\n",
    ] {
        let head = format!("HTTP/1.1 200 OK\r\nServer: Microsoft-HTTPAPI/2.0\r\n{suffix}\r\n");
        assert_eq!(outcome(head.as_bytes()).unwrap(), (200, true));
    }
    for suffix in [
        "Content-Length: 0\r\n",
        "Content-Length: 1\r\n",
        "Content-Type: text/html\r\n",
        "Connection: close\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Content-Encoding: gzip\r\n",
        "Location: https://192.0.2.44/PRIVATE\r\n",
        "WWW-Authenticate: Basic realm=PRIVATE\r\n",
        "Content-Length: 18446744073709551615\r\nContent-Length: 18446744073709551615\r\n",
        "Server: Other\r\n",
    ] {
        let head = format!("HTTP/1.1 200 OK\r\nServer: Microsoft-HTTPAPI/2.0\r\n{suffix}\r\n");
        assert_eq!(outcome(head.as_bytes()).unwrap(), (200, false), "{suffix}");
    }
    assert_eq!(
        outcome(b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n").unwrap(),
        (200, false)
    );
    for head in [
        b"HTTP/1.0 200 OK\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nServer: Microsoft-HTTPAPI/2.0\0\r\n\r\n",
    ] {
        assert!(outcome(head).is_err());
    }
}
#[test]
fn plaintext_non_unicast_invalid_scope_and_cancellation_never_open_a_stream() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: true,
    };
    assert!(matches!(
        run(
            Endpoint {
                tls: false,
                ..endpoint
            },
            None,
            Duration::from_secs(1),
            &mut || panic!("no plaintext")
        ),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        run(
            Endpoint {
                address: "239.1.2.3:443".parse().unwrap(),
                ..endpoint
            },
            None,
            Duration::from_secs(1),
            &mut || panic!("no multicast")
        ),
        Err(Error::InvalidResponse)
    ));
    for path in [
        "/other",
        "/IPHTTPS\r\nPRIVATE",
        "/IPTLS#fragment",
        "/IPHTTPS\\other",
    ] {
        assert!(matches!(
            run(
                endpoint,
                Some(path),
                Duration::from_secs(1),
                &mut || panic!("invalid selected path")
            ),
            Err(Error::InvalidResponse)
        ));
    }
    let row = run(endpoint, None, Duration::from_secs(1), &mut || false).unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["HTTP-layer request outcomes"].len(), 1);
    assert!(crate::protocol_checks::validate(&[row]));
    assert!(listener.accept().is_err());
}
#[test]
#[ignore = "requires OpenSSL, Python and local TLS sockets"]
fn iphttps_real_tls_uses_fixed_fallback_or_exact_scope_and_sends_no_ipv6_or_proxy_data() {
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
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-iphttps-tls")));
    std::fs::create_dir(&directory.0).unwrap();
    let cert = directory.0.join("cert.pem");
    let key = directory.0.join("key.pem");
    assert!(
        Command::new("openssl")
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
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(4);listener.settimeout(5)
port=listener.getsockname()[1];print(port,flush=True)
for mode in range(6):
    paths=['/IPHTTPS','/IPTLS'] if mode==0 else ['/IPHTTPS?token=PRIVATE'] if mode==1 else ['/IPTLS'] if mode==2 else ['/IPHTTPS']
    for path in paths:
        raw,_=listener.accept();raw.settimeout(3);secure=context.wrap_socket(raw,server_side=True);request=b''
        while not request.endswith(b'\r\n\r\n'):
            byte=secure.recv(1);assert byte;request+=byte;assert len(request)<4096
        lines=request.decode('ascii').split('\r\n');assert lines[0]=='POST '+path+' HTTP/1.1'
        headers=dict(line.split(': ',1) for line in lines[1:] if line)
        assert headers['Host']=='selected.invalid:%d'%port
        assert headers['Content-Length']=='18446744073709551615' and headers['Content-Type']=='application/octet-stream'
        assert 'Authorization' not in headers and 'Cookie' not in headers
        status=404 if mode==0 and path=='/IPHTTPS' else 302 if mode==5 else 200
        extra=b'Content-Length: 0\r\n' if mode==1 or mode==3 or status!=200 else b''
        server=b'Microsoft-IIS/10.0' if mode==3 else b'Microsoft-HTTPAPI/2.0'
        if mode==4: extra=b'Content-Length: 18446744073709551615\r\nContent-Length: 18446744073709551615\r\n'
        if mode==5: extra+=b'Location: https://192.0.2.44/PRIVATE\r\n'
        secure.sendall(b'HTTP/1.1 '+str(status).encode()+b' Fixture\r\nServer: '+server+b'\r\n'+extra+b'\r\n')
        try: assert secure.recv(1)==b'', 'unexpected entity body, IPv6 or tunnel data'
        except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError): pass
        secure.close()
listener.settimeout(.1)
try: listener.accept();raise AssertionError('unexpected retry, redirect or fallback')
except socket.timeout: pass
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
    for mode in 0..6 {
        let row = run(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: true,
            },
            if mode == 1 {
                Some("/IPHTTPS?token=PRIVATE")
            } else if mode == 2 {
                Some("/IPTLS")
            } else {
                None
            },
            Duration::from_secs(1),
            &mut || true,
        )
        .unwrap();
        assert_eq!(
            row.status,
            if mode == 0 || mode == 2 {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert_eq!(
            row.details["HTTP-layer request outcomes"].len(),
            if mode == 0 { 2 } else { 1 }
        );
        assert!(row.details["Protocol/tunnel assessment"][0].starts_with("Not assessed:"));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    assert!(running.0.wait().unwrap().success());
}
