// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded JSON GPSD fix advertisements; subscription ends with disconnect, never GPS control.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use serde::Deserialize;
use std::{collections::BTreeMap, time::Duration};
const ENABLE: &[u8] = b"?WATCH={\"enable\":true,\"json\":true};\n";
const DISABLE: &[u8] = b"?WATCH={\"enable\":false};\n";
#[derive(Deserialize)]
struct Envelope {
    class: String,
}
#[derive(Deserialize)]
struct Watch {
    enable: bool,
    json: bool,
}
#[derive(Deserialize)]
struct Fix {
    mode: u8,
    lat: Option<f64>,
    lon: Option<f64>,
    time: Option<String>,
    speed: Option<f64>,
}
fn utc(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(20..=30).contains(&bytes.len())
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes.last() != Some(&b'Z')
    {
        return false;
    }
    let number = |a, b| {
        std::str::from_utf8(&bytes[a..b])
            .ok()
            .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|text| text.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
        number(17, 19),
    ) else {
        return false;
    };
    if year == 0 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day == 0 || day > days {
        return false;
    }
    if bytes.len() == 20 {
        return true;
    }
    bytes[19] == b'.'
        && !bytes[20..bytes.len() - 1].is_empty()
        && bytes[20..bytes.len() - 1].iter().all(u8::is_ascii_digit)
}
fn line(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    while bytes.len() < 8192 {
        let byte = session.exact(1)?[0];
        bytes.push(byte);
        if byte == b'\n' {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return Ok(bytes);
        }
    }
    Err(Error::ByteLimit)
}
fn fix(value: Fix) -> Result<Option<BTreeMap<String, Vec<String>>>, Error> {
    if value.mode == 0 || value.mode > 3 {
        return Err(Error::InvalidResponse);
    }
    if value.mode == 1 {
        return Ok(None);
    }
    let (Some(lat), Some(lon), Some(time)) = (value.lat, value.lon, value.time) else {
        return Err(Error::InvalidResponse);
    };
    if !lat.is_finite()
        || !lon.is_finite()
        || !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lon)
        || !utc(&time)
    {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::from([
        ("Advertised fix mode".into(), vec![value.mode.to_string()]),
        (
            "Advertised coordinates".into(),
            vec![format!("latitude={lat}; longitude={lon}")],
        ),
        ("Advertised UTC fix time".into(), vec![time]),
    ]);
    if let Some(speed) = value.speed {
        if !speed.is_finite() || !(0.0..=1_000_000.0).contains(&speed) {
            return Err(Error::InvalidResponse);
        }
        details.insert(
            "Advertised speed".into(),
            vec![format!("{speed} m/s; {:.3} knots", speed * 1.94384449244)],
        );
    }
    Ok(Some(details))
}
fn collect(session: &mut Session<'_>) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut acknowledged = false;
    for _ in 0..32 {
        let bytes = line(session)?;
        let envelope: Envelope =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
        match envelope.class.as_str() {
            "WATCH" => {
                let watch: Watch =
                    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
                if !watch.enable || !watch.json {
                    return Err(Error::InvalidResponse);
                }
                acknowledged = true;
            }
            "TPV" if acknowledged => {
                let value: Fix =
                    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
                if let Some(details) = fix(value)? {
                    return Ok(details);
                }
            }
            "ERROR" => return Err(Error::InvalidResponse),
            _ => (), // Unrequested device, satellite and greeting details are not retained.
        }
    }
    Err(Error::ByteLimit)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(ENABLE)?;
    let result = collect(&mut session);
    let disabled = session.send(DISABLE).is_ok();
    let mut row=match result{
        Ok(details)=>ResultRow{id:"native-gpsd-info".into(),title:"GPSD fix advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned bounded GPSD JSON WATCH subscription, requiring an explicit enabled-JSON acknowledgement before a complete typed TPV fix with valid coordinate ranges, UTC calendar fields and nonnegative finite speed. Unrequested classes, device paths and raw reports were discarded. Values are unverified GPS receiver advertisements; no physical location, freshness or accuracy of the network target is established. No device configuration, raw GPS command, external map/geolocation lookup, credential or returned-target request was sent".into(),recommendation:"Review intentional GPS data exposure and independently verify receiver ownership, fix freshness and access policy".into()},
        Err(error)=>crate::native_wire::failed("native-gpsd-info","GPSD fix advertisements",error),
    };
    row.details.insert("Subscription cleanup".into(),vec![if disabled{"Disable request sent; connection closed without waiting for acknowledgement"}else{"Disable request could not complete within the connection budget; closing the connection ends this client subscription"}.into()]);
    Ok(row)
}
#[cfg(test)]
#[path = "native_gpsd_tests.rs"]
mod tests;
