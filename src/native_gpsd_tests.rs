// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn exchange(reply: &'static [u8]) -> Vec<ResultRow> {
    fixture("GPSD", move |mut socket| {
        assert_eq!(bytes(&mut socket, ENABLE.len()), ENABLE);
        socket.write_all(reply).unwrap();
        assert_eq!(bytes(&mut socket, DISABLE.len()), DISABLE);
        finish(socket);
    })
}
#[test]
fn gpsd_requires_watch_ack_and_retains_only_a_complete_typed_fix_then_disables() {
    let rows = exchange(b"{\"class\":\"VERSION\",\"release\":\"PRIVATE\"}\n{\"class\":\"TPV\",\"mode\":3,\"lat\":99}\n{\"class\":\"WATCH\",\"enable\":true,\"json\":true}\n{\"class\":\"TPV\",\"mode\":1}\n{\"class\":\"TPV\",\"mode\":3,\"lat\":0,\"lon\":0,\"time\":\"2024-02-29T12:30:00.123Z\",\"speed\":2,\"device\":\"PRIVATE\"}\n");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised coordinates"],
        ["latitude=0; longitude=0"]
    );
    assert!(rows[0].details["Advertised speed"][0].contains("3.888 knots"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("GPSD")
    );
}
#[test]
fn gpsd_rejects_duplicate_fields_invalid_calendar_and_ranges_and_still_disables() {
    for payload in [
        b"{\"class\":\"WATCH\",\"enable\":false,\"json\":true}\n".as_slice(),
        b"{\"class\":\"ERROR\",\"message\":\"PRIVATE\"}\n",
        b"{\"class\":\"WATCH\",\"class\":\"WATCH\",\"enable\":true,\"json\":true}\n",
        b"{\"class\":\"WATCH\",\"enable\":true,\"json\":true}\n{\"class\":\"TPV\",\"mode\":3,\"lat\":91,\"lon\":0,\"time\":\"2024-01-01T00:00:00Z\"}\n",
    ] {
        let rows=exchange(payload);
        assert_eq!(rows[0].status,"not_assessed");
        assert!(rows[0].details.contains_key("Subscription cleanup"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
    for time in [
        "2023-02-29T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:00+03:00",
    ] {
        assert!(!utc(time), "{time}");
    }
    for time in ["2000-02-29T23:59:60Z", "2024-01-01T00:00:00.123456789Z"] {
        assert!(utc(time), "{time}");
    }
    for value in [
        r#"{"mode":2,"lat":0,"lon":181,"time":"2024-01-01T00:00:00Z"}"#,
        r#"{"mode":2,"lat":0,"lon":0,"time":"2024-01-01T00:00:00Z","speed":-1}"#,
        r#"{"mode":4}"#,
    ] {
        assert!(fix(serde_json::from_str(value).unwrap()).is_err());
    }
}
