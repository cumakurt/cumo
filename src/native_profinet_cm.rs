// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only connectionless EPM lookup; returned towers never become targets.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const EPM: [u8; 16] = [
    8, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 8, 0, 0x2b, 0x14, 0xa0, 0xfa,
];
const PNIO: [u8; 16] = [
    1, 0, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11, 0x82, 0x71, 0, 0xa0, 0x24, 0x42, 0xdf, 0x7d,
];
const NDR: [u8; 16] = [
    4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60,
];

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn number(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn align(&mut self) -> Result<(), Error> {
        self.take((4 - self.at % 4) % 4)?;
        Ok(())
    }
    fn done(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}

fn request(activity: &[u8; 16], sequence: u32, handle: &[u8; 20]) -> Vec<u8> {
    let mut body = Vec::new();
    // ALL_ELTS permits stacks whose optional interface-filter inquiry is absent.
    body.extend(0u32.to_le_bytes());
    body.extend(1u32.to_le_bytes()); // Explicit nil object UUID, supported by fixed-layout devices.
    body.extend([0; 16]);
    body.extend(2u32.to_le_bytes()); // Non-null interface pointer.
    body.extend(PNIO);
    body.extend(1u16.to_le_bytes());
    body.extend(0u16.to_le_bytes());
    body.extend(2u32.to_le_bytes()); // Exact version, ignored with ALL_ELTS.
    body.extend(handle);
    body.extend(1u32.to_le_bytes());
    let mut packet = vec![0; 80];
    packet[..5].copy_from_slice(&[4, 0, 0x20, 0, 0x10]);
    packet[24..40].copy_from_slice(&EPM);
    packet[40..56].copy_from_slice(activity);
    packet[60..64].copy_from_slice(&3u32.to_le_bytes());
    packet[64..68].copy_from_slice(&sequence.to_le_bytes());
    packet[68..70].copy_from_slice(&2u16.to_le_bytes());
    packet[70..74].fill(0xff);
    packet[74..76].copy_from_slice(&(body.len() as u16).to_le_bytes());
    packet.extend(body);
    packet
}

fn response<'a>(
    bytes: &'a [u8],
    activity: &[u8; 16],
    sequence: u32,
) -> Result<(u32, &'a [u8]), Error> {
    if bytes.len() < 80 || bytes.len() > 4096 {
        return Err(Error::InvalidResponse);
    }
    if bytes[..2] != [4, 2]
        || bytes[2] & !0x28 != 0 // No fragmentation, broadcast, maybe or last-fragment flag.
        || bytes[3..7] != [0, 0x10, 0, 0]
        || bytes[7] != 0
        || bytes[8..24] != [0; 16]
        || bytes[24..40] != EPM
        || bytes[40..56] != *activity
        || bytes[60..64] != 3u32.to_le_bytes()
        || bytes[64..68] != sequence.to_le_bytes()
        || bytes[68..70] != 2u16.to_le_bytes()
        || bytes[76..80] != [0; 4] // Fragment number, authentication protocol, serial low.
        || usize::from(u16::from_le_bytes([bytes[74], bytes[75]])) != bytes.len() - 80
    {
        return Err(Error::InvalidResponse);
    }
    Ok((
        u32::from_le_bytes(bytes[56..60].try_into().unwrap()),
        &bytes[80..],
    ))
}

struct Entry {
    pnio: bool,
    annotation: String,
    port: u16,
}
fn tower(bytes: &[u8], annotation: String) -> Result<Entry, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    if cursor.word()? != 5 {
        return Err(Error::InvalidResponse);
    }
    let mut floors = Vec::new();
    for _ in 0..5 {
        let length = usize::from(cursor.word()?);
        if length == 0 || length > 32 {
            return Err(Error::InvalidResponse);
        }
        let lhs = cursor.take(length)?;
        let length = usize::from(cursor.word()?);
        if length > 16 {
            return Err(Error::InvalidResponse);
        }
        floors.push((lhs, cursor.take(length)?));
    }
    cursor.done()?;
    let (interface, minor) = floors[0];
    let (transfer, transfer_minor) = floors[1];
    if interface.len() != 19
        || interface[0] != 13
        || minor != [0, 0]
        || transfer.len() != 19
        || transfer[0] != 13
        || transfer[1..17] != NDR
        || transfer[17..] != [2, 0]
        || transfer_minor != [0, 0]
        || floors[2] != (&[10][..], &[0, 0][..])
        || floors[3].0 != [8]
        || floors[3].1.len() != 2
        || floors[4].0 != [9]
        || floors[4].1.len() != 4
    {
        return Err(Error::InvalidResponse);
    }
    let pnio = interface[1..17] == PNIO && interface[17..] == [1, 0];
    if !(pnio || interface[1..17] == EPM && interface[17..] == [3, 0]) {
        return Err(Error::InvalidResponse);
    }
    let port = u16::from_be_bytes(floors[3].1.try_into().unwrap());
    if port == 0 {
        return Err(Error::InvalidResponse);
    }
    // The advertised address is validated structurally and deliberately discarded.
    Ok(Entry {
        pnio,
        annotation,
        port,
    })
}

struct Page {
    handle: [u8; 20],
    entry: Option<Entry>,
    status: u32,
}
fn page(bytes: &[u8]) -> Result<Page, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let handle = cursor.take(20)?.try_into().unwrap();
    let count = cursor.number()?;
    let maximum = cursor.number()?;
    let offset = cursor.number()?;
    let actual = cursor.number()?;
    if count > 1 || maximum > 1 || offset != 0 || actual != count || actual > maximum {
        return Err(Error::InvalidResponse);
    }
    let entry = if count == 1 {
        cursor.take(16)?; // Opaque object instance is not device identity.
        if cursor.number()? == 0 || cursor.number()? != 0 {
            return Err(Error::InvalidResponse);
        }
        let length = cursor.number()? as usize;
        if !(1..=64).contains(&length) {
            return Err(Error::InvalidResponse);
        }
        let label = cursor.take(length)?;
        if label.last() != Some(&0)
            || !label[..length - 1]
                .iter()
                .all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidResponse);
        }
        let annotation =
            String::from_utf8(label[..length - 1].to_vec()).map_err(|_| Error::InvalidResponse)?;
        cursor.align()?;
        let maximum = cursor.number()? as usize;
        let length = cursor.number()? as usize;
        if maximum != length || !(2..=512).contains(&length) {
            return Err(Error::InvalidResponse);
        }
        let entry = tower(cursor.take(length)?, annotation)?;
        cursor.align()?;
        Some(entry)
    } else {
        None
    };
    let status = cursor.number()?;
    cursor.done()?;
    if (status == 0) != entry.is_some() {
        return Err(Error::InvalidResponse);
    }
    Ok(Page {
        handle,
        entry,
        status,
    })
}

pub fn query(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut transport = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut activity = [0; 16];
    for chunk in activity.chunks_exact_mut(4) {
        chunk.copy_from_slice(&crate::native_rpc::nonce()?.to_le_bytes());
    }
    let mut handle = [0; 20];
    let mut boot = None;
    let mut details = BTreeMap::new();
    let mut observed = false;
    for sequence in 0..3 {
        transport.send(&request(&activity, sequence, &handle))?;
        let received = transport.receive()?;
        let (server_boot, body) = response(&received, &activity, sequence)?;
        if boot.is_some_and(|previous| previous != server_boot) {
            return Err(Error::InvalidResponse);
        }
        boot = Some(server_boot);
        let parsed = page(body)?;
        details.insert("Lookup pages".into(), vec![(sequence + 1).to_string()]);
        if let Some(entry) = parsed.entry {
            if entry.pnio {
                details.insert("PNIO interface".into(), vec!["dea00001-6c97-11d1-8271-00a02442df7d v1.0; NDR32 v2.0; connectionless UDP/IPv4 tower".into()]);
                details.insert("Advertised UDP port".into(), vec![entry.port.to_string()]);
                details.insert(
                    "Unverified device annotation".into(),
                    vec![entry.annotation.trim_end().into()],
                );
                observed = true;
                break;
            }
        } else {
            details.insert(
                "Endpoint mapper status".into(),
                vec![parsed.status.to_string()],
            );
            break;
        }
        if parsed.handle == [0; 20] {
            break;
        }
        handle = parsed.handle;
    }
    Ok(ResultRow {
        id: "native-profinet-cm-lookup".into(), title: "PROFINET CM endpoint metadata".into(),
        status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "At most three read-only EPM v3.0 lookup calls (opnum 2), one entry each, over selected unicast UDP with a fresh correlated activity ID and monotonic sequence. Complete unfragmented unauthenticated DCE/RPC v4 headers, stable server boot, strict NDR counts, printable bounded annotations and five-floor PNIO/NDR/CLRPC/UDP/IPv4 towers are required. Only exact selected source address and port are accepted; devices responding from another port, fragmented or big-endian replies remain unsupported. Lookup cursors stay within this bounded exchange and server-side timeout; no continuing inventory is claimed. Annotations and endpoint registrations are unverified advertisements, not product/version identity, effective authorization or vulnerability proof. No PNIO association, controller operation, PLC read/write, insert/delete, broadcast, credentials or advertised endpoint follow occurs".into(),
        recommendation: "Review intended PROFINET management reachability and independently verify advertised device metadata".into(),
    })
}

#[cfg(test)]
#[path = "native_profinet_cm_tests.rs"]
mod tests;
