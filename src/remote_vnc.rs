// SPDX-License-Identifier: AGPL-3.0-only
//! RFC6143 None-only shared framebuffer capture; never sends input or credentials.
use super::{MAX_SOURCE_PIXELS, MAX_SOURCE_SIDE, Screenshot, check, finish};
use crate::native_wire::Endpoint;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}
struct Wire<'a> {
    io: Box<dyn Io>,
    control: TcpStream,
    deadline: Instant,
    active: &'a mut dyn FnMut() -> bool,
    remaining: usize,
}
impl<'a> Wire<'a> {
    fn connect(
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, String> {
        let budget = check(deadline, active)?.min(Duration::from_millis(650));
        let stream = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
            .map_err(|_| "VNC capture connection failed")?;
        let control = stream
            .try_clone()
            .map_err(|_| "VNC capture connection failed")?;
        let io: Box<dyn Io> = if endpoint.tls {
            Box::new(
                crate::tls::TlsStream::wrap_socket_cancellable(
                    stream,
                    endpoint.host,
                    deadline,
                    &mut *active,
                )
                .map_err(
                    |_| "VNC capture TLS handshake failed; no plaintext fallback was attempted",
                )?,
            )
        } else {
            Box::new(stream)
        };
        Ok(Self {
            io,
            control,
            deadline,
            active,
            remaining: 40 * 1024 * 1024,
        })
    }
    fn exact(&mut self, output: &mut [u8]) -> Result<(), String> {
        if output.len() > self.remaining {
            return Err("VNC capture exceeded its wire byte limit".into());
        }
        let mut offset = 0;
        while offset < output.len() {
            let budget = check(self.deadline, &mut *self.active)?.min(Duration::from_millis(50));
            self.control
                .set_read_timeout(Some(budget))
                .map_err(|_| "VNC capture timeout setup failed")?;
            match self.io.read(&mut output[offset..]) {
                Ok(0) => return Err("VNC framebuffer response was truncated".into()),
                Ok(size) => {
                    offset += size;
                    self.remaining -= size;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return Err("VNC framebuffer transport failed".into()),
            }
        }
        Ok(())
    }
    fn bytes(&mut self, count: usize) -> Result<Vec<u8>, String> {
        if count > self.remaining {
            return Err("VNC capture exceeded its wire byte limit".into());
        }
        let mut bytes = vec![0; count];
        self.exact(&mut bytes)?;
        Ok(bytes)
    }
    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut offset = 0;
        while offset < bytes.len() {
            let budget = check(self.deadline, &mut *self.active)?.min(Duration::from_millis(50));
            self.control
                .set_write_timeout(Some(budget))
                .map_err(|_| "VNC capture timeout setup failed")?;
            match self.io.write(&bytes[offset..]) {
                Ok(0) => return Err("VNC capture transport closed".into()),
                Ok(size) => offset += size,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return Err("VNC capture transport failed".into()),
            }
        }
        Ok(())
    }
}
fn u16be(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}
fn u32be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(super) fn capture(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Screenshot, String> {
    let mut wire = Wire::connect(endpoint, deadline, active)?;
    let banner = wire.bytes(12)?;
    if &banner[..8] != b"RFB 003."
        || banner[11] != b'\n'
        || !banner[8..11].iter().all(u8::is_ascii_digit)
    {
        return Err("The selected endpoint did not return a supported RFB greeting".into());
    }
    let minor = std::str::from_utf8(&banner[8..11])
        .ok()
        .and_then(|text| text.parse::<u16>().ok())
        .ok_or("Invalid RFB version")?;
    let version = match minor {
        8 => 8,
        7 => 7,
        3..=999 => 3,
        _ => return Err("Unsupported RFB protocol version".into()),
    };
    wire.send(format!("RFB 003.{version:03}\n").as_bytes())?;
    if version == 3 {
        match u32be(&wire.bytes(4)?) {
            1 => (),
            0 => return Err("VNC server refused the capture connection".into()),
            _ => return Err("VNC screenshot requires authentication; no credential or unadvertised None selector was sent".into()),
        }
    } else {
        let count = usize::from(wire.bytes(1)?[0]);
        if count == 0 {
            return Err("VNC server refused the capture connection".into());
        }
        if count > 64 {
            return Err("VNC security-type list exceeded capture limits".into());
        }
        let types = wire.bytes(count)?;
        let mut unique = std::collections::BTreeSet::new();
        if types
            .iter()
            .any(|value| *value == 0 || !unique.insert(*value))
        {
            return Err("VNC security-type advertisement was malformed".into());
        }
        if !types.contains(&1) {
            return Err("VNC screenshot requires authentication or an unsupported security envelope; no credentials were sent".into());
        }
        wire.send(&[1])?;
        if version == 8 && u32be(&wire.bytes(4)?) != 0 {
            return Err("VNC server rejected the advertised None security type".into());
        }
    }
    wire.send(&[1])?; // Shared ClientInit: do not disconnect other viewers.
    let init = wire.bytes(24)?;
    let (width, height) = (u16be(&init[..2]), u16be(&init[2..4]));
    let pixels = width
        .checked_mul(height)
        .ok_or("VNC framebuffer dimensions overflowed")?;
    if width == 0
        || height == 0
        || width > MAX_SOURCE_SIDE
        || height > MAX_SOURCE_SIDE
        || pixels > MAX_SOURCE_PIXELS
    {
        return Err("VNC framebuffer dimensions exceed screenshot limits".into());
    }
    if ![8, 16, 32].contains(&init[4])
        || init[5] == 0
        || init[5] > init[4]
        || init[6] > 1
        || init[7] > 1
    {
        return Err("VNC ServerInit pixel format was malformed".into());
    }
    let name_length = u32be(&init[20..24]) as usize;
    if name_length > 4096 {
        return Err("VNC desktop name exceeded capture limits".into());
    }
    wire.bytes(name_length)?; // Discard the unsolicited desktop name.
    wire.send(&[
        0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
    ])?;
    wire.send(&[2, 0, 0, 1, 0, 0, 0, 0])?; // Raw encoding only.
    let mut request = vec![3, 0, 0, 0, 0, 0];
    request.extend((width as u16).to_be_bytes());
    request.extend((height as u16).to_be_bytes());
    wire.send(&request)?;
    let mut rgb = vec![0; pixels * 3];
    let mut coverage = vec![0u8; pixels.div_ceil(8)];
    let mut covered = 0;
    let mut rectangles = 0usize;
    for _ in 0..64 {
        match wire.bytes(1)?[0] {
            0 => {
                let update = wire.bytes(3)?;
                let count = u16be(&update[1..]);
                if update[0] != 0 || rectangles + count > 1024 {
                    return Err("VNC rectangle count or update framing exceeded limits".into());
                }
                rectangles += count;
                for _ in 0..count {
                    let header = wire.bytes(12)?;
                    let (x, y, w, h) = (
                        u16be(&header),
                        u16be(&header[2..]),
                        u16be(&header[4..]),
                        u16be(&header[6..]),
                    );
                    if w == 0
                        || h == 0
                        || x.checked_add(w).is_none_or(|end| end > width)
                        || y.checked_add(h).is_none_or(|end| end > height)
                        || u32be(&header[8..]) != 0
                    {
                        return Err(
                            "VNC sent an unsupported or out-of-bounds framebuffer rectangle".into(),
                        );
                    }
                    let mut line = vec![0; w * 4];
                    for row in y..y + h {
                        wire.exact(&mut line)?;
                        for (column, value) in line.chunks_exact(4).enumerate() {
                            let pixel = row * width + x + column;
                            rgb[pixel * 3..pixel * 3 + 3]
                                .copy_from_slice(&[value[2], value[1], value[0]]);
                            let bit = 1u8 << (pixel % 8);
                            if coverage[pixel / 8] & bit == 0 {
                                coverage[pixel / 8] |= bit;
                                covered += 1;
                            }
                        }
                    }
                }
                if covered == pixels {
                    drop(wire);
                    return finish(
                        width,
                        height,
                        &rgb,
                        "VNC",
                        format!(
                            "Fresh RFB 3.{version} session selected only explicitly advertised None, shared ClientInit, fixed true-color Raw encoding and one full framebuffer request. All {width}x{height} source pixels were received in {rectangles} bounded rectangles before image creation; output may be resized to at most1600x1000. No password, keyboard/pointer input, clipboard request, exclusive viewer, returned endpoint or additional framebuffer request was sent. Desktop name and unsolicited clipboard contents are discarded; image pixels are the actual remote display."
                        ),
                    );
                }
            }
            2 => (), // Bell: no reply.
            3 => {
                // Discard unsolicited ServerCutText, never request/replay it.
                let header = wire.bytes(7)?;
                let length = u32be(&header[3..]) as usize;
                if length > 65536 {
                    return Err("Unsolicited VNC clipboard message exceeded capture limits".into());
                }
                wire.bytes(length)?;
            }
            _ => return Err("VNC server sent an unsupported framebuffer message".into()),
        }
    }
    Err("VNC did not provide a complete bounded framebuffer; no screenshot was created".into())
}

#[cfg(test)]
#[path = "remote_vnc_tests.rs"]
mod tests;
