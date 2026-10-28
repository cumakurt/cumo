use super::*;

#[test]
fn asn_fixture_parses() {
    let row = rows_from_fixture(
        "asn-query",
        "BGP: 64.0.0.0/8 | Origin AS: 64512 Example ISP",
    );
    assert_eq!(row.id, "native-asn-query");
    assert_eq!(row.status, "observed");
}

#[test]
fn geoplugin_fixture_parses() {
    let row = rows_from_fixture(
        "ip-geolocation-geoplugin",
        r#"{"geoplugin_latitude":41.0,"geoplugin_longitude":29.0}"#,
    );
    assert_eq!(row.status, "observed");
}

#[test]
fn whois_ip_fixture_parses() {
    let row = rows_from_fixture("whois-ip", "NetRange: 192.0.2.0 - 192.0.2.255");
    assert_eq!(row.id, "native-whois-ip");
}
