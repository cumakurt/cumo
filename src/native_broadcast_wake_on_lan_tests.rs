use super::*;

#[test]
fn magic_packet_layout() {
    let mac = validate_mac("00:11:22:33:44:55").unwrap();
    let packet = magic_packet(mac);
    assert_eq!(&packet[..6], &[0xff; 6]);
    assert_eq!(&packet[6..12], &mac);
}

#[test]
fn invalid_mac_rejected() {
    assert!(validate_mac("bad").is_err());
}
