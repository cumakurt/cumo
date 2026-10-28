use super::*;

#[test]
fn ms08_fixture_risk() {
    let row = run_ms("smb-vuln-ms08-067", 0xc000_0205);
    assert_eq!(row.status, "risk_indicator");
}

#[test]
fn ms08_fixture_patched() {
    let row = run_ms("smb-vuln-ms08-067", 0xc000_0022);
    assert_eq!(row.status, "observed");
}

#[test]
fn avahi_fixture_paths() {
    assert_eq!(run_avahi_dos_fixture("crash").status, "risk_indicator");
    assert_eq!(run_avahi_dos_fixture("ok").status, "observed");
}
