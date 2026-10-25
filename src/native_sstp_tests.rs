// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn sstp_http_profile_rejects_generic_200_ambiguous_lengths_transfer_encoding_and_header_injection()
{
    assert_eq!(
        outcome(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n").unwrap(),
        (200, true)
    );
    for (status,head) in [(200,b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice()),(200,b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nContent-Length: 0\r\n\r\n"),(200,b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nTransfer-Encoding: chunked\r\n\r\n"),(302,b"HTTP/1.1 302 Found\r\nLocation: https://outside.invalid/PRIVATE\r\nContent-Length: 18446744073709551615\r\n\r\n")]{assert_eq!(outcome(head).unwrap(),(status,false));}
    assert_eq!(outcome(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n").unwrap(),(200,false));
    for head in [
        b"HTTP/1.0 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\nContent-Length: 18446744073709551615\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n",
        b"HTTP/1.1 200 OK\0\r\nContent-Length: 18446744073709551615\r\n\r\n",
    ] {
        assert!(outcome(head).is_err());
    }
}
#[test]
fn sstp_never_falls_back_to_plaintext_and_cancelled_tls_never_connects() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        run(endpoint, Duration::from_secs(1), &mut || true),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        run(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
#[test]
#[ignore = "requires openssl, python3 and local TLS sockets"]
fn sstp_real_https_stage_uses_fresh_ids_and_never_sends_tunnel_or_authentication_data() {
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
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-sstp-tls")));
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
import socket,ssl,sys,uuid
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.num_tickets=0;context.load_cert_chain(sys.argv[1],sys.argv[2])
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(4);listener.settimeout(5)
port=listener.getsockname()[1];print(port,flush=True);seen=set()
responses=[b'HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n',b'HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n',b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n',b'HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nContent-Length: 0\r\n\r\n',b'HTTP/1.1 302 Found\r\nLocation: https://outside.invalid/PRIVATE\r\nContent-Length: 0\r\n\r\n']
for response in responses:
    raw,_=listener.accept();raw.settimeout(3);secure=context.wrap_socket(raw,server_side=True);request=b''
    while not request.endswith(b'\r\n\r\n'):
        byte=secure.recv(1);assert byte;request+=byte;assert len(request)<4096
    lines=request.decode('ascii').split('\r\n');assert lines[0]=='SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1'
    headers=dict(line.split(': ',1) for line in lines[1:] if line)
    assert headers['Host']=='selected.invalid:%d'%port and headers['Content-Length']=='18446744073709551615'
    assert 'Authorization' not in headers and 'Cookie' not in headers
    identifier=uuid.UUID(headers['SSTPCORRELATIONID']);assert identifier.version==4 and identifier not in seen;seen.add(identifier)
    secure.sendall(response)
    try: assert secure.recv(1)==b'', 'unexpected SSTP/PPP/entity/authentication data'
    except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError): pass
    secure.close()
listener.settimeout(.1)
try:
    raw,_=listener.accept();raw.close();raise AssertionError('unexpected redirect/retry/fallback connection')
except socket.timeout: pass
listener.close()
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
    for expected in [
        "observed",
        "not_assessed",
        "not_assessed",
        "not_assessed",
        "not_assessed",
    ] {
        let row = run(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: true,
            },
            Duration::from_secs(1),
            &mut || true,
        )
        .unwrap();
        assert_eq!(row.status, expected);
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
    assert!(running.0.wait().unwrap().success());
}
