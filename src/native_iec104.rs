// SPDX-License-Identifier: AGPL-3.0-only
//! Selected IEC 60870-5-104 link test; application data transfer is never started.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const TEST_ACT: [u8; 6] = [0x68, 4, 0x43, 0, 0, 0];
const TEST_CON: [u8; 6] = [0x68, 4, 0x83, 0, 0, 0];
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let result = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&TEST_ACT)?;
        if session.exact(6)? != TEST_CON {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    })();
    match result {
        Ok(())=>ResultRow{id:"native-iec104-link-test".into(),title:"IEC 60870-5-104 link-test compatibility".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Selected link response".into(),vec!["Complete U-format TESTFR CON after TESTFR ACT; ASDU inventory not requested".into()])]),evidence:"One pinned connection sends only TESTFR ACT and validates the complete expected six-byte U-format confirmation. This test has no nonce; compatibility does not prove device identity, OS, trust, process-data availability or a vulnerability. No STARTDT/STOPDT, interrogation, ASDU, process value, clock adjustment, command or control operation is sent. The connection closes after link metadata validation".into(),..Default::default()},
        Err(error)=>crate::native_wire::failed("native-iec104-link-test","IEC 60870-5-104 link-test compatibility",error),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_transport_fixture::{bytes, finish, run as fixture};
    use std::io::Write;
    #[test]
    fn exact_link_test_confirms_compatibility_without_start_or_asdu() {
        let rows = fixture("IEC-104", |mut socket| {
            assert_eq!(bytes(&mut socket, 6), TEST_ACT);
            socket.write_all(&TEST_CON).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("IEC-104")
        );
    }
    #[test]
    fn echo_start_confirmation_information_frames_and_truncation_never_identify_link() {
        for response in [
            TEST_ACT.to_vec(),
            vec![0x68, 4, 0x0b, 0, 0, 0],
            vec![0x68, 4, 0, 0, 0, 0],
            vec![0x68, 4, 0x83],
            vec![0x68, 5, 0x83, 0, 0, 0],
            vec![0x68, 4, 0x83, 0, 0, 1],
        ] {
            let rows = fixture("IEC104", move |mut socket| {
                assert_eq!(bytes(&mut socket, 6), TEST_ACT);
                socket.write_all(&response).unwrap();
                finish(socket);
            });
            assert_eq!(rows[0].status, "not_assessed");
            assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
        }
    }
    #[test]
    fn cancellation_never_connects_or_sends_frames() {
        let row = run(
            Endpoint {
                address: "127.0.0.1:9".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(row.status, "not_assessed");
        assert!(row.evidence.contains("cancel"));
    }
}
