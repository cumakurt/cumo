use super::*;

#[test]
fn dns_porttest_fixture() {
    let row = rows_from_fixture("dns-random-srcport", "1.2.3.4 is GREAT: 26 queries");
    assert_eq!(row.status, "observed");
}

#[test]
fn smtp_users_fixture() {
    let row = rows_from_fixture("smtp-enum-users", "250 2.1.5 root@example.com OK");
    assert_eq!(row.status, "observed");
}

#[test]
fn smtp_relay_fixture_risk() {
    let row = rows_from_fixture(
        "smtp-open-relay",
        "250 2.1.5 relay accepted for relay@example.com",
    );
    assert_eq!(row.status, "risk_indicator");
}
