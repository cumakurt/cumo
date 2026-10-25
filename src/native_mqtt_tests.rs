// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn connect(socket: &mut std::net::TcpStream) {
    assert_eq!(bytes(socket, 1), [16]);
    let length = bytes(socket, 1)[0] as usize;
    let body = bytes(socket, length);
    assert_eq!(&body[..10], &[0, 4, b'M', b'Q', b'T', b'T', 4, 2, 0, 3]);
    assert_eq!(
        u16::from_be_bytes([body[10], body[11]]) as usize,
        body.len() - 12
    );
    assert!(body[12..].starts_with(b"cumo"));
}
fn subscribe(socket: &mut std::net::TcpStream) {
    let mut expected = vec![130, (2 + 2 + TOPIC.len() + 1) as u8, 0, 17];
    expected.extend(field(TOPIC));
    expected.push(0);
    assert_eq!(bytes(socket, expected.len()), expected);
}
fn cleanup(socket: &mut std::net::TcpStream) {
    let mut expected = vec![162, (2 + 2 + TOPIC.len()) as u8, 0, 18];
    expected.extend(field(TOPIC));
    assert_eq!(bytes(socket, expected.len()), expected);
    socket.write_all(&[176, 2, 0, 18]).unwrap();
    assert_eq!(bytes(socket, 2), [224, 0]);
    finish(socket.try_clone().unwrap());
}
#[test]
fn mqtt_fixed_system_topic_preserves_ephemeral_scope_and_explicit_cleanup() {
    let rows = fixture("MQTT", |mut socket| {
        connect(&mut socket);
        socket.write_all(&[32, 2, 0, 0]).unwrap();
        subscribe(&mut socket);
        let mut publish = field(TOPIC);
        publish.extend(b"mosquitto version 2.0.18");
        let mut frame = vec![49, publish.len() as u8];
        frame.extend(publish);
        // A retained message can precede SUBACK; only commit it after the matching acknowledgement.
        socket.write_all(&frame).unwrap();
        socket.write_all(&[144, 3, 0, 17, 0]).unwrap();
        cleanup(&mut socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Broker version advertisement"],
        ["mosquitto version 2.0.18"]
    );
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("MQTT")
    );
}
#[test]
fn mqtt_connack_denial_and_wrong_topic_do_not_prove_version_or_general_access() {
    let rows = fixture("MQTT", |mut socket| {
        connect(&mut socket);
        socket.write_all(&[32, 2, 0, 5]).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].details.contains_key("Broker version advertisement"));
    let wrong = field(b"private/application");
    let mut payload = wrong;
    payload.extend(b"PRIVATE");
    assert!(version(48, &payload).unwrap().is_none());
    assert!(version(50, &payload).is_err());
    for body in [b"".as_slice(), b"\0", b"\0\x80small"] {
        assert!(version(48, body).is_err());
    }
}
#[test]
#[ignore = "requires openssl, python3 and loopback TLS sockets"]
fn real_mqtt_tls_preserves_secure_transport_and_closes_the_ephemeral_subscription() {
    use std::{
        io::BufRead,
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
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-mqtt-tls")));
    std::fs::create_dir(&directory.0).unwrap();
    let generated = Command::new("openssl")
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
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let program = r#"
import socket,ssl
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);s.settimeout(5)
print(s.getsockname()[1],flush=True)
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('cert.pem','key.pem')
x,_=s.accept();x.settimeout(3)
def exact(t,n):
 b=b''
 while len(b)<n:
  part=t.recv(n-len(b));assert part;b+=part
 return b
def packet(t):
 h=exact(t,2);assert h[1]<128;return h[0],exact(t,h[1])
with c.wrap_socket(x,server_side=True) as t:
 h,b=packet(t);assert h==16 and b[:10]==bytes([0,4,77,81,84,84,4,2,0,3])
 t.sendall(bytes([32,2,0,0]))
 h,b=packet(t);topic=b'$SYS/broker/version';field=len(topic).to_bytes(2,'big')+topic
 assert h==130 and b==bytes([0,17])+field+bytes([0])
 publish=field+b'Broker version 1.2.3';t.sendall(bytes([144,3,0,17,0,49,len(publish)])+publish)
 h,b=packet(t);assert h==162 and b==bytes([0,18])+field
 t.sendall(bytes([176,2,0,18]));assert packet(t)==(224,b'')
 try:assert t.recv(1)==b''
 except (ssl.SSLEOFError,ConnectionResetError):pass
"#;
    let mut server = Running(
        Command::new("python3")
            .args(["-c", program])
            .current_dir(&directory.0)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    std::io::BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let rows = crate::native_inventory::run(
        Endpoint {
            address: format!("127.0.0.1:{}", port.trim()).parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        "MQTTS",
        Duration::from_secs(1),
        || true,
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Validated transport"], ["tls"]);
    assert_eq!(
        crate::native_inventory::confirmed_transport(&rows),
        Some("tls")
    );
    assert!(crate::protocol_checks::validate(&rows));
    assert!(server.0.wait().unwrap().success());
}
