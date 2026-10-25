// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn vpn(value: &str) -> ResultRow {
    ResultRow {
        id: "native-http-vpn-init".into(),
        status: "observed".into(),
        details: BTreeMap::from([("Server version advertisement".into(), vec![value.into()])]),
        ..Default::default()
    }
}
#[test]
fn asa_release_maintenance_and_interim_are_canonical_integer_components() {
    for value in ["9.1(3.2)", "9.1(3)2", "9.1.3.2"] {
        assert_eq!(release(value), Some(Release([9, 1, 3, 2])));
    }
    for value in ["9.1(3)", "9.1.3"] {
        assert_eq!(release(value), Some(Release([9, 1, 3, 0])));
    }
    for value in [
        "9.1",
        "9.1(3.2)4",
        "9.1(3))",
        "9.1(3)PRIVATE",
        "9.1(3)02",
        "09.1(3.2)",
        "9.1(3.-1)",
        "9.1(3.2.4)",
        "9.1.3.2.1",
        "9.1(3) 2",
        "9.1(3)2\n",
        "9.1(3)65536",
    ] {
        assert!(release(value).is_none(), "{value}");
    }
    assert!(release("9.1(3)10") > release("9.1(3)9"));
}
#[test]
fn asa_individual_advisory_boundaries_are_not_conflated_or_compared_as_decimal_versions() {
    // Independent expected individual first-fixed releases from the primary vendor table.
    for (cve, branch, expected) in [
        (2126, (8, 2), (5, 47)),
        (2126, (8, 4), (7, 5)),
        (2126, (8, 7), (1, 11)),
        (2126, (9, 0), (3, 10)),
        (2126, (9, 1), (3, 4)),
        (2127, (8, 2), (5, 48)),
        (2127, (8, 3), (2, 40)),
        (2127, (8, 4), (7, 9)),
        (2127, (8, 6), (1, 13)),
        (2127, (9, 0), (4, 1)),
        (2127, (9, 1), (4, 3)),
        (2128, (8, 2), (5, 47)),
        (2128, (8, 3), (2, 40)),
        (2128, (8, 4), (7, 3)),
        (2128, (8, 6), (1, 13)),
        (2128, (9, 0), (3, 8)),
        (2128, (9, 1), (3, 2)),
        (2129, (8, 2), (5, 48)),
        (2129, (8, 4), (6, 5)),
        (2129, (9, 0), (3, 1)),
        (2129, (9, 1), (2, 5)),
    ] {
        assert_eq!(
            boundary(cve, branch.0, branch.1),
            Boundary::Fixed(expected.0, expected.1)
        );
        for interim in [expected.1 - 1, expected.1, expected.1 + 1] {
            let version = format!("{}.{}({}){interim}", branch.0, branch.1, expected.0);
            let rows = assess(&vpn(&version), true);
            let row = rows
                .iter()
                .find(|r| r.id.ends_with(&cve.to_string()))
                .unwrap();
            assert_eq!(row.status, "observed");
            assert!(
                row.details["Release relation"][0].starts_with(if interim < expected.1 {
                    "Below"
                } else {
                    "At or above"
                })
            );
            assert_eq!(row.severity, "info");
            assert!(crate::protocol_checks::validate(&rows));
        }
    }
    assert_eq!(boundary(2127, 8, 0), Boundary::Migration);
    assert_eq!(boundary(2128, 8, 0), Boundary::Unaffected);
    assert_eq!(boundary(2126, 8, 3), Boundary::Unaffected);
    assert_eq!(boundary(2126, 9, 2), Boundary::Unaffected);
    assert_eq!(boundary(2129, 9, 20), Boundary::Unknown);
    assert_eq!(boundary(2127, 8, 8), Boundary::Unknown);
}
#[test]
fn asa_vendor_attribution_prerequisites_and_unknown_profiles_never_create_vulnerability_findings() {
    assert!(assess(&vpn("8.2(5)46"), false).is_empty());
    let mut other = vpn("8.2(5)46");
    other.id = "native-other".into();
    assert!(assess(&other, true).is_empty());
    other = vpn("8.2(5)46");
    other.status = "not_assessed".into();
    assert!(assess(&other, true).is_empty());
    for value in ["9.20(1)", "PRIVATE", ""] {
        let rows = assess(&vpn(value), true);
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|r| r.status == "not_assessed"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&rows));
    }
    let rows = assess(&vpn("8.2(5)46"), true);
    assert!(rows.iter().all(|row| row.status == "observed"
        && row.severity == "info"
        && row.details["Applicability assessment"][0].starts_with("Not assessed")));
    let mut ambiguous = vpn("8.2(5)46");
    ambiguous
        .details
        .get_mut("Server version advertisement")
        .unwrap()
        .push("9.1(3)2".into());
    assert!(
        assess(&ambiguous, true)
            .iter()
            .all(|r| r.status == "not_assessed")
    );
}
