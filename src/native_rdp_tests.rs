// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn confirmation(protocol: u32) -> Vec<u8> {
    let mut bytes = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1b, 8, 0];
    bytes.extend(protocol.to_le_bytes());
    bytes
}
fn challenge() -> Vec<u8> {
    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    let target = wide("LAB");
    let mut info = Vec::new();
    for (kind, text) in [
        (1u16, "HOST"),
        (2, "LAB"),
        (3, "host.lab.invalid"),
        (4, "lab.invalid"),
    ] {
        let value = wide(text);
        info.extend(kind.to_le_bytes());
        info.extend((value.len() as u16).to_le_bytes());
        info.extend(value);
    }
    info.extend([0; 4]);
    let mut bytes = vec![0; 56];
    bytes[..8].copy_from_slice(b"NTLMSSP\0");
    bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
    bytes[12..14].copy_from_slice(&(target.len() as u16).to_le_bytes());
    bytes[14..16].copy_from_slice(&(target.len() as u16).to_le_bytes());
    bytes[16..20].copy_from_slice(&56u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&0x02800201u32.to_le_bytes());
    bytes[24..32].copy_from_slice(b"discard!");
    bytes[40..42].copy_from_slice(&(info.len() as u16).to_le_bytes());
    bytes[42..44].copy_from_slice(&(info.len() as u16).to_le_bytes());
    bytes[44..48].copy_from_slice(&(56u32 + target.len() as u32).to_le_bytes());
    bytes[48..56].copy_from_slice(&[10, 0, 0x63, 0x45, 0, 0, 0, 15]);
    bytes.extend(target);
    bytes.extend(info);
    bytes
}
fn response(token: &[u8], error: Option<u32>) -> Vec<u8> {
    let mut body = tlv(0xa0, &[2, 1, 6]);
    if !token.is_empty() {
        body.extend(tlv(
            0xa1,
            &tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(4, token)))),
        ));
    }
    if let Some(error) = error {
        let bytes = error.to_be_bytes();
        let mut number = bytes.to_vec();
        while number.len() > 1 && number[0] == 0 && number[1] & 128 == 0 {
            number.remove(0);
        }
        if number[0] & 128 != 0 {
            number.insert(0, 0);
        }
        body.extend(tlv(0xa4, &tlv(2, &number)));
    }
    tlv(0x30, &body)
}
fn wrapped(token: &[u8]) -> Vec<u8> {
    let mut fields = tlv(0xa0, &[0x0a, 1, 1]);
    fields.extend(tlv(0xa1, &tlv(6, NTLM_OID)));
    fields.extend(tlv(0xa2, &tlv(4, token)));
    tlv(0xa1, &tlv(0x30, &fields))
}
#[test]
fn x224_lengths_are_correct_and_only_complete_matching_offers_are_accepted() {
    assert_eq!(
        negotiation_request(10),
        [
            3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 10, 0, 0, 0
        ]
    );
    for protocol in [2, 8] {
        let bytes = confirmation(protocol);
        assert_eq!(
            negotiation(&bytes, 10).unwrap(),
            Negotiation::Selected {
                protocol,
                flags: 0x1b
            }
        );
        for end in 0..bytes.len() {
            assert!(negotiation(&bytes[..end], 10).is_err());
        }
    }
    for (at, value) in [
        (0, 2),
        (1, 1),
        (3, 18),
        (4, 16),
        (5, 0xe0),
        (6, 1),
        (10, 1),
        (11, 4),
        (13, 9),
        (15, 3),
    ] {
        let mut bytes = confirmation(2);
        bytes[at] = value;
        assert!(negotiation(&bytes, 10).is_err(), "accepted mutation {at}");
    }
    assert!(negotiation(&confirmation(1), 10).is_err());
    assert!(negotiation(&confirmation(16), 10).is_err());
    assert_eq!(
        negotiation(&[3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 1, 0], 10).unwrap(),
        Negotiation::Legacy
    );
    let mut rejected = confirmation(5);
    rejected[11] = 3;
    assert_eq!(
        negotiation(&rejected, 10).unwrap(),
        Negotiation::Rejected(5)
    );
}
#[test]
fn credssp_metadata_is_structurally_decoded_and_never_retains_challenge_tokens() {
    let raw = challenge();
    let wrapped = wrapped(&raw);
    let mut gss = tlv(6, &[0x2b, 6, 1, 5, 5, 2]);
    gss.extend(&wrapped);
    let gss = tlv(0x60, &gss);
    for token in [&raw, &wrapped, &gss] {
        let bytes = response(token, None);
        let result = parse(&bytes).unwrap();
        assert_eq!(result.version, 6);
        let details = result.details.unwrap();
        assert_eq!(details["DNS computer name"], ["host.lab.invalid"]);
        assert_eq!(details["Product version advertisement"], ["10.0.17763"]);
        let row = row(details, true);
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("discard!"));
        assert!(!encoded.contains("TlRMTV"));
        assert!(crate::protocol_checks::validate(&[row]));
        for end in 0..bytes.len() {
            assert!(parse(&bytes[..end]).is_err());
        }
    }
    let rejected = parse(&response(&raw, Some(0xc000006d))).unwrap();
    assert_eq!(rejected.error, Some(0xc000006d));
    assert!(rejected.details.is_none());
    assert!(
        parse(&response(&[], Some(0xc000006d)))
            .unwrap()
            .details
            .is_none()
    );
}
#[test]
fn credssp_rejects_duplicate_fields_unexpected_credentials_and_unrelated_wrappers() {
    let raw = challenge();
    let mut fields = tlv(0xa0, &[2, 1, 6]);
    fields.extend(tlv(0xa0, &[2, 1, 6]));
    assert!(parse(&tlv(0x30, &fields)).is_err());
    for tag in [0xa2, 0xa3, 0xa5, 0xa6] {
        let mut fields = tlv(0xa0, &[2, 1, 6]);
        fields.extend(tlv(tag, &tlv(4, b"never-retain")));
        assert!(parse(&tlv(0x30, &fields)).is_err());
    }
    let mut unrelated = wrapped(&raw);
    let at = unrelated
        .windows(NTLM_OID.len())
        .position(|bytes| bytes == NTLM_OID)
        .unwrap();
    unrelated[at + NTLM_OID.len() - 1] = 11;
    assert!(parse(&response(&unrelated, None)).is_err());
    let mut rejected = wrapped(&raw);
    rejected[8] = 2;
    assert!(parse(&response(&rejected, None)).is_err());
    let mut raw = raw;
    raw[8] = 3;
    assert!(parse(&response(&raw, None)).is_err());
    for bytes in [
        vec![0x30, 0x80, 0, 0],
        vec![0x30, 0x81, 1, 0],
        vec![0x30, 0x82, 0, 128],
    ] {
        assert!(parse(&bytes).is_err());
    }
    assert!(unsigned(&[0, 0]).is_err());
    assert!(unsigned(&[0xff]).is_err());
    assert_eq!(unsigned(&[0, 0xc0, 0, 0, 0x6d]).unwrap(), 0xc000006d);
}
#[test]
fn legacy_denied_wrong_protocol_and_malformed_x224_never_receive_authentication() {
    for bytes in [
        vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 1, 0],
        {
            let mut bytes = confirmation(5);
            bytes[11] = 3;
            bytes
        },
        confirmation(1),
        {
            let mut bytes = confirmation(2);
            bytes[4] = 16;
            bytes
        },
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 19];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request.to_vec(), negotiation_request(11));
            socket.write_all(&bytes).unwrap();
            assert_eq!(socket.read(&mut [0; 8]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "RDP",
            Duration::from_millis(200),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(crate::native_inventory::confirmed_protocol(&rows).is_none());
        assert_eq!(rows[0].id, "native-rdp-ntlm-info");
        assert_eq!(rows[0].status, "not_assessed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}
#[test]
fn rdp_cancellation_prevents_a_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let row = run(
        Endpoint {
            address: listener.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(20),
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(listener.accept().is_err());
}
#[test]
#[ignore = "requires openssl, python3 and a loopback TLS socket"]
fn rdp_target_metadata_uses_real_tls_on_the_original_x224_connection_and_stops_before_type3() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    let script = r#"
import socket,ssl,subprocess,tempfile,os,sys
with tempfile.TemporaryDirectory(prefix='cumo-rdp-tls-') as d:
 subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-keyout',os.path.join(d,'key.pem'),'-out',os.path.join(d,'cert.pem')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(os.path.join(d,'cert.pem'),os.path.join(d,'key.pem'))
 s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);s.settimeout(5);print(s.getsockname()[1],flush=True)
 x,_=s.accept();x.settimeout(3)
 def receive(t,n):
  b=b''
  while len(b)<n:
   part=t.recv(n-len(b));assert part,'truncated request';b+=part
  return b
 assert receive(x,19)==bytes.fromhex('030000130ee00000000000010008000b000000')
 x.sendall(bytes.fromhex('030000130ed00000000100021b0800')+int(sys.argv[2]).to_bytes(4,'little'))
 with c.wrap_socket(x,server_side=True) as t:
  prefix=receive(t,2);assert prefix[0]==0x30
  size=prefix[1]
  if size&128: size=int.from_bytes(receive(t,size&127),'big')
  body=receive(t,size)
  def one(b,tag):
   assert b[0]==tag;length=b[1];at=2
   if length&128:
    count=length&127;length=int.from_bytes(b[at:at+count],'big');at+=count
   assert len(b)>=at+length
   return b[at:at+length],b[at+length:]
  version,body=one(body,0xa0);assert version==bytes.fromhex('020106')
  data,body=one(body,0xa1);assert not body, 'unexpected authInfo/pubKeyAuth/clientNonce'
  data,tail=one(data,0x30);assert not tail
  data,tail=one(data,0x30);assert not tail
  data,tail=one(data,0xa0);assert not tail
  token,tail=one(data,4);assert not tail
  assert token[:12]==b'NTLMSSP\x00\x01\x00\x00\x00'
  assert token[16:20]==b'\x00'*4 and token[24:28]==b'\x00'*4
  response=bytes.fromhex(sys.argv[1]);t.sendall(response[:2]);t.sendall(response[2:])
  try: assert t.recv(1)==b'', 'Type-3 or credentials unexpectedly sent'
  except (ssl.SSLEOFError,ConnectionResetError,BrokenPipeError): pass
 s.settimeout(.05)
 try:
  other,_=s.accept();other.close();raise AssertionError('unexpected second connection')
 except socket.timeout: pass
"#;
    for mode in 0..3 {
        let reply = response(
            &if mode == 1 {
                wrapped(&challenge())
            } else {
                challenge()
            },
            if mode == 2 { Some(0xc000006d) } else { None },
        );
        let hex = reply.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let protocol = if mode == 1 { "8" } else { "2" };
        let mut child = Command::new("python3")
            .args(["-c", script, &hex, protocol])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut port = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
        let row = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(500),
            &mut || true,
        );
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            row.status,
            if mode == 2 {
                "not_assessed"
            } else {
                "observed"
            },
            "{}",
            row.evidence
        );
        assert_eq!(
            crate::native_inventory::confirmed_protocol(std::slice::from_ref(&row)),
            if mode == 2 { None } else { Some("RDP") }
        );
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
