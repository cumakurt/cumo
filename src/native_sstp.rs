// SPDX-License-Identifier: AGPL-3.0-only
//! SSTP HTTPS-layer negotiation only; never sends SSTP control, PPP or authentication data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
const URI: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
const STREAM_LENGTH: &str = "18446744073709551615";
fn correlation() -> Result<String, Error> {
    let mut bytes = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Crypto)?;
    bytes[6] = (bytes[6] & 15) | 0x40;
    bytes[8] = (bytes[8] & 63) | 0x80;
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!(
        "{{{}-{}-{}-{}-{}}}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
fn outcome(bytes: &[u8]) -> Result<(u16, bool), Error> {
    let head = crate::native_http::strict_stream_head(bytes).ok_or(Error::InvalidResponse)?;
    let accepted = head.status == 200
        && !head.ambiguous.contains("content-length")
        && !head.ambiguous.contains("transfer-encoding")
        && !head.headers.contains_key("transfer-encoding")
        && head
            .headers
            .get("content-length")
            .is_some_and(|value| value == STREAM_LENGTH);
    Ok((head.status, accepted))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::valid_host(endpoint.host).map_err(|_| Error::InvalidResponse)?;
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let nonce = correlation()?;
    session.send(format!("SSTP_DUPLEX_POST {URI} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: Cumo/0.1\r\nSSTPCORRELATIONID: {nonce}\r\nContent-Length: {STREAM_LENGTH}\r\n\r\n",crate::targets::authority(&host),endpoint.address.port()).as_bytes())?;
    let (status, accepted) = outcome(&crate::native_http::read_stream_head(&mut session)?)?;
    Ok(ResultRow{id:"native-sstp-discover".into(),title:"SSTP HTTPS-layer acceptance assessment".into(),status:if accepted{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details:BTreeMap::from([("HTTP response status".into(),vec![status.to_string()]),("HTTPS layer outcome".into(),vec![if accepted{"Selected SSTP HTTP negotiation accepted with the protocol stream-length profile; SSTP/PPP and authentication remain unassessed"}else{"No supported SSTP HTTP negotiation acceptance; generic HTTP 200, denial, redirect or unsupported framing does not establish SSTP support or secure policy"}.into()])]),evidence:"One pinned cancellable TLS connection and fixed SSTP_DUPLEX_POST to the standard SSTP resource with a fresh client correlation UUID. Only bounded complete HTTP/1.1 headers are read; acceptance requires 200 plus one unambiguous protocol stream-length value and no transfer encoding. The large length is compared as text; no corresponding body buffer is allocated and no entity body is sent. Correlation IDs, cookies, authentication challenges, redirects and other server header data are discarded. The connection closes after the HTTPS stage; this may temporarily consume a server connection slot. No SSTP control, PPP, user authentication, credentials, traffic relay or returned-target request is sent. Certificate trust/CN/EKU and end-to-end tunnel availability are not evaluated".into(),recommendation:"Review intended VPN gateway exposure and independently validate certificate trust, authenticated access and full SSTP behavior".into()})
}
#[cfg(test)]
#[path = "native_sstp_tests.rs"]
mod tests;
