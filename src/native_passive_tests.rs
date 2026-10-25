// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn complete_metadata_greetings_identify_custom_port_protocols_without_retaining_raw_identifiers() {
    let cases=[
        (b"{\"class\":\"VERSION\",\"release\":\"3.25\",\"proto_major\":3,\"proto_minor\":15,\"rev\":\"PRIVATE\"}\r\n".as_slice(),"GPSD"),
        (b"NBDMAGICIHAVEOPT\0\x03","NBD"),
        (b"\x06\0\0\x10\0\0\0\x01\0\x01\0\x08\0\0\0\x7e","OpenFlow"),
        (b"up.time agent 7.8.1 linux\n","Uptime agent"),
        (b"200 node.invalid InterNetNews NNTP ready\r\n","NNTP"),
        (b":server.invalid NOTICE AUTH :PRIVATE\r\n","IRC"),
        (b"<GANGLIA_XML VERSION='3.7.2' SOURCE='gmond'><CLUSTER NAME='example'/></GANGLIA_XML>","Ganglia"),
    ];
    for (bytes, protocol) in cases {
        assert_eq!(identify(bytes), Some(protocol));
        let fingerprint = crate::service_probe::response(bytes);
        assert_eq!(fingerprint.service_name.as_deref(), Some(protocol));
        assert!(
            !serde_json::to_string(&fingerprint)
                .unwrap()
                .contains("PRIVATE")
        );
    }
    let mut ndmp = Vec::new();
    for value in [1u32, 0, 0, 0x502, 0, 0, 0, 4, 0] {
        ndmp.extend(value.to_be_bytes());
    }
    let mut record = (0x80000000 | ndmp.len() as u32).to_be_bytes().to_vec();
    record.extend_from_slice(&ndmp);
    assert_eq!(identify(&record), Some("NDMP"));
    let mut fragments = 8u32.to_be_bytes().to_vec();
    fragments.extend_from_slice(&ndmp[..8]);
    fragments.extend((0x80000000 | (ndmp.len() - 8) as u32).to_be_bytes());
    fragments.extend_from_slice(&ndmp[8..]);
    assert_eq!(identify(&fragments), Some("NDMP"));
}
#[test]
fn partial_ambiguous_or_malformed_greetings_do_not_create_protocol_identity() {
    for bytes in [b"{\"class\":\"VERSION\",\"release\":\"3.25\",\"proto_major\":3,\"proto_minor\":15}".as_slice(),b"{\"class\":\"VERSION\",\"class\":\"VERSION\",\"release\":\"3.25\",\"proto_major\":3,\"proto_minor\":15}\n",b"NBDMAGICIHAVEOPT\0",b"NBDMAGICgarbage!\0\x03",b"\x06\0\0\x10\0\0\0\x01\0\x01\0\x08\0\0\0\x02",b"up.time agent 1.bad linux\n",b"200 generic service ready\r\n",b":user!ident@host NOTICE AUTH :text\r\n",b"<GANGLIA_XML VERSION='3.7.2' SOURCE='gmond'>",b"<html>Ganglia NNTP NBDMAGIC</html>\n"]{assert!(identify(bytes).is_none());}
}
