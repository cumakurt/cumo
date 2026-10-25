// SPDX-License-Identifier: AGPL-3.0-only
//! Endpoint-pinned EtherNet/IP ListIdentity inventory; no CIP session or control operation.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, net::Ipv4Addr, time::Duration};
fn packet(nonce: [u8; 8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[..2].copy_from_slice(&0x63_u16.to_le_bytes());
    bytes[12..20].copy_from_slice(&nonce);
    bytes
}
pub fn query(port: u16, nonce: [u8; 8]) -> Option<Vec<u8>> {
    (port == 44818).then(|| packet(nonce))
}
fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn parse(request: &[u8], reply: &[u8]) -> Option<Vec<Record>> {
    if request.len() != 24
        || !(26..=8192).contains(&reply.len())
        || word(reply, 0)? != 0x63
        || reply[4..12] != [0; 8]
        || reply[12..20] != request[12..20]
        || reply[20..24] != [0; 4]
        || usize::from(word(reply, 2)?) + 24 != reply.len()
    {
        return None;
    }
    let count = word(reply, 24)?;
    if !(1..=4).contains(&count) {
        return None;
    }
    let mut at = 26;
    let mut records = Vec::new();
    for index in 1..=count {
        let kind = word(reply, at)?;
        let size = usize::from(word(reply, at + 2)?);
        at += 4;
        let data = reply.get(at..at + size)?;
        at += size;
        if kind != 12 {
            continue;
        }
        if data.len() < 34 || word(data, 0)? != 1 || data[2..4] != [0, 2] {
            return None;
        }
        let name_length = usize::from(data[32]);
        if name_length + 34 != data.len() {
            return None;
        }
        let name = std::str::from_utf8(&data[33..33 + name_length]).ok()?;
        if name.chars().any(char::is_control) {
            return None;
        }
        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&data[6..10]).ok()?);
        let port = u16::from_be_bytes(data[4..6].try_into().ok()?);
        for (name, value) in [
            ("vendor_id", word(data, 18)?.to_string()),
            ("device_type_id", word(data, 20)?.to_string()),
            ("product_code", word(data, 22)?.to_string()),
            ("revision", format!("{}.{}", data[24], data[25])),
            ("status", format!("0x{:04x}", word(data, 26)?)),
            (
                "serial_number",
                format!(
                    "0x{:08x}",
                    u32::from_le_bytes(data[28..32].try_into().ok()?)
                ),
            ),
            ("product_name", name.into()),
            ("state", format!("0x{:02x}", data[33 + name_length])),
            ("reported_ip", ip.to_string()),
            ("reported_port", port.to_string()),
        ] {
            records.push(Record {
                kind: "EtherNet/IP identity".into(),
                name: format!("identity {index}: {name}"),
                value,
            });
        }
    }
    if at != reply.len() || records.is_empty() {
        return None;
    }
    Some(records)
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    if port != 44818 {
        return None;
    }
    Some(UdpObservation{port,status:"responded".into(),protocol:"EtherNet/IP".into(),records:parse(request,reply)?,
        evidence:"Validated complete ListIdentity framing, zero session/status and echoed sender context. Vendor/type IDs and reported addresses are unverified advertisements; no advertised endpoint, CIP session or control operation was followed".into()})
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut nonce = [0; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|_| Error::Connection)?;
    let request = packet(nonce);
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request)?;
    let mut bytes = session.exact(24)?;
    let size = word(&bytes, 2).ok_or(Error::InvalidResponse)? as usize;
    if !(2..=8168).contains(&size) {
        return Err(Error::ByteLimit);
    }
    bytes.extend(session.exact(size)?);
    let records = parse(&request, &bytes).ok_or(Error::InvalidResponse)?;
    Ok(ResultRow{id:"native-enip-info".into(),title:"EtherNet/IP identity advertisements".into(),status:"observed".into(),severity:"info".into(),
        evidence:"Validated a complete correlated ListIdentity reply. Device/vendor IDs, state and reported addresses are advertisements, not verified hardware identity or control authorization. No RegisterSession, CIP request, I/O or configuration operation was sent".into(),
        recommendation:"Restrict industrial discovery to intended management scope and verify identity and control-plane authorization independently".into(),
        details:BTreeMap::from([("Identity advertisements".into(),records.into_iter().map(|record|format!("{}: {}",record.name,record.value)).collect())])})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn response(request: &[u8]) -> Vec<u8> {
        let mut identity = vec![1, 0, 0, 2];
        identity.extend(44818_u16.to_be_bytes());
        identity.extend([192, 0, 2, 9]);
        identity.extend([0; 8]);
        identity.extend(1_u16.to_le_bytes());
        identity.extend(12_u16.to_le_bytes());
        identity.extend(158_u16.to_le_bytes());
        identity.extend([3, 7]);
        identity.extend(0x30_u16.to_le_bytes());
        identity.extend(0x12345678_u32.to_le_bytes());
        identity.push(7);
        identity.extend(b"Fixture");
        identity.push(3);
        let mut payload = vec![1, 0, 12, 0];
        payload.extend((identity.len() as u16).to_le_bytes());
        payload.extend(identity);
        let mut reply = request.to_vec();
        reply[2..4].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        reply.extend(payload);
        reply
    }
    #[test]
    fn enip_identity_correlates_context_and_validates_complete_item_boundaries() {
        let request = packet([7; 8]);
        let reply = response(&request);
        let records = parse(&request, &reply).unwrap();
        assert!(
            records
                .iter()
                .any(|r| r.name.ends_with("reported_ip") && r.value == "192.0.2.9")
        );
        assert!(
            records
                .iter()
                .any(|r| r.name.ends_with("revision") && r.value == "3.7")
        );
        for end in 0..reply.len() {
            assert!(parse(&request, &reply[..end]).is_none());
        }
        assert!(parse(&packet([8; 8]), &reply).is_none());
        let mut bad = reply;
        bad[62] = 255;
        assert!(parse(&request, &bad).is_none());
    }
    #[test]
    fn native_enip_tcp_sends_only_listidentity_and_never_contacts_the_reported_address() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 24];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request[..12], [0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            socket.write_all(&response(&request)).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "EtherNet/IP",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
    }
    #[test]
    fn enip_datagram_inventory_uses_the_same_correlated_wire_contract() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut packet = [0; 64];
            let (size, peer) = socket.recv_from(&mut packet).unwrap();
            assert_eq!(size, 24);
            socket.send_to(&response(&packet[..size]), peer).unwrap();
        });
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = query(44818, [9; 8]).unwrap();
        client.send_to(&request, address).unwrap();
        let mut bytes = [0; 1024];
        let (size, _) = client.recv_from(&mut bytes).unwrap();
        server.join().unwrap();
        let observation = classify(44818, &request, &bytes[..size]).unwrap();
        assert_eq!(observation.protocol, "EtherNet/IP");
        assert_eq!(observation.records.len(), 10);
    }
}
