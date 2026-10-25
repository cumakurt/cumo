// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn name(text: &str) -> Name {
    native_dns_zone::owner(text)
}
fn encoded(name: &Name) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name {
        out.push(label.len() as u8);
        out.extend(label);
    }
    out.push(0);
    out
}
#[test]
fn rfc5155_hash_vector_and_base32hex_match_the_independent_published_example() {
    let parameters = Parameters {
        iterations: 12,
        salt: vec![0xaa, 0xbb, 0xcc, 0xdd],
    };
    let hash = hashed(&name("example"), &parameters).unwrap();
    assert_eq!(base32(&hash), b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
    let hash = hashed(&name("EXAMPLE"), &parameters).unwrap();
    assert_eq!(base32(&hash), b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
}
#[test]
fn bitmap_windows_are_strict_canonical_bounded_and_preserve_unknown_numeric_types() {
    assert_eq!(bitmap(&[0, 1, 0x62, 1, 1, 0x80]).unwrap(), [1, 2, 6, 256]);
    for bad in [
        &[0, 0][..],
        &[0, 33, 1][..],
        &[0, 1, 0][..],
        &[1, 1, 0x80, 0, 1, 0x40][..],
        &[0, 1, 0x80][..],
        &[0, 2, 0x40][..],
    ] {
        assert!(bitmap(bad).is_err());
    }
    assert!(bitmap(&[0, 32].into_iter().chain([0xff; 32]).collect::<Vec<_>>()).is_err());
}
#[test]
fn nsec_next_names_do_not_accept_compression_or_foreign_unprintable_labels() {
    let mut data = encoded(&name("next.example.test"));
    data.extend([0, 6, 0, 0, 0, 0, 0, 1]);
    let (next, types) = nsec(&data).unwrap();
    assert_eq!(next, name("next.example.test"));
    assert_eq!(types, [47]);
    for cut in 0..data.len() {
        assert!(nsec(&data[..cut]).is_err(), "cut {cut}");
    }
    let mut compressed = vec![0xc0, 12];
    compressed.extend([0, 6, 0, 0, 0, 0, 0, 1]);
    assert!(nsec(&compressed).is_err());
    let mut bad = data.clone();
    bad[1] = 0;
    assert!(nsec(&bad).is_err());
    assert!(nsec(&[1, b'a', 0, 0, 1, 0x40]).is_err());
}
#[test]
fn nsec3_records_reject_unbounded_work_unknown_profiles_bad_hashes_and_parameter_changes() {
    let parameters = Parameters {
        iterations: 0,
        salt: vec![],
    };
    let mut data = vec![1, 1, 0, 0, 0, 20];
    data.extend([1; 20]);
    data.extend([0, 1, 0x62]);
    let (next, types, opt) = nsec3(&data, &parameters).unwrap();
    assert_eq!(next, [1; 20]);
    assert_eq!(types, [1, 2, 6]);
    assert!(opt);
    for cut in 0..26 {
        assert!(nsec3(&data[..cut], &parameters).is_err());
    }
    for (index, value) in [(0, 2), (1, 2), (2, 1), (4, 33), (5, 19)] {
        let mut bad = data.clone();
        bad[index] = value;
        assert!(nsec3(&bad, &parameters).is_err(), "index {index}");
    }
    assert!(super::parameters(&[1, 0, 1, 0, 0]).is_err());
    assert!(super::parameters(&[1, 0, 0, 0, 33]).is_err());
}
#[test]
fn cancelled_selected_zone_assessments_remain_unassessed_without_connections_or_hash_work() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        &name("example.test"),
        Instant::now() + std::time::Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    assert!(crate::protocol_checks::validate(&rows));
}
