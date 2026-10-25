// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn exchange(response: &'static [u8]) -> Vec<ResultRow> {
    fixture("GKrellM", move |mut socket| {
        assert_eq!(bytes(&mut socket, 14), b"gkrellm 2.3.4\n");
        socket.write_all(response).unwrap();
        finish(socket);
    })
}
#[test]
fn monitoring_snapshot_ends_at_initial_update_and_validates_numeric_units() {
    let rows=exchange(b"<gkrellmd_setup>\n<version>\ngkrellmd 2.3.6\n<hostname>\nnode.invalid\n<sysname>\nExample OS\n<decimal_point>\n,\n<plugin_setup>\nPRIVATE\n</gkrellmd_setup>\n<initial_update>\n<uptime>\n10\n<proc>\n10 1 12 0,25 2\n<mem>\n1000 600 400 0 10 10\n<net>\neth0 1024 2048\n<fs_mounts>\n.clear\n/ PRIVATE_DEVICE ext4 10 2 3 4096\n</initial_update>\n");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised uptime seconds"], ["600"]);
    assert!(
        rows[0].details["Advertised mount capacity"][0]
            .contains("total=40960 bytes; available=8192 bytes")
    );
    assert!(rows[0].details["Advertised process summary"][0].contains("load=0.25"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("GKrellM")
    );
}
#[test]
fn monitoring_snapshot_rejects_incomplete_duplicate_error_and_invalid_counter_frames() {
    for response in [b"<error>\nPRIVATE\n".as_slice(),b"<gkrellmd_setup>\n<version>\ngkrellmd 2.3.6\n<version>\ngkrellmd 2.3.6\n</gkrellmd_setup>\n",b"<gkrellmd_setup>\n<version>\ngkrellmd 2.3.6\n</gkrellmd_setup>\n<initial_update>\n<uptime>\n10\n",b"<gkrellmd_setup>\n<version>\ngkrellmd 2.3.6\n</gkrellmd_setup>\n<initial_update>\n<mem>\n100 101 0 0 0 0\n</initial_update>\n"]{let rows=exchange(response);assert_eq!(rows[0].status,"not_assessed");assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));}
    let setup = Sections::from([("version".into(), vec!["gkrellmd 2.3.6".into()])]);
    for (key, value) in [
        ("uptime", "18446744073709551615"),
        ("proc", "10 11 1 0.1 0"),
        ("proc", "10 1 1 NaN 0"),
        ("net", "eth0 1 -1"),
        ("fs_mounts", "/ disk ext4 10 2 3 0"),
    ] {
        assert!(project(&setup, &Sections::from([(key.into(), vec![value.into()])])).is_err());
    }
}
