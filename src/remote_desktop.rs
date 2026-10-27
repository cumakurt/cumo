// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only remote desktop captures, separate from protocol advertisements.
use crate::native_wire::Endpoint;
use std::time::{Duration, Instant};

#[path = "remote_png.rs"]
mod png;
#[path = "remote_rdp.rs"]
mod rdp;
#[path = "remote_vnc.rs"]
mod vnc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Rdp,
    Vnc,
}

pub struct Screenshot {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub protocol: &'static str,
    pub evidence: String,
}

const MAX_PNG: usize = 5 * 1024 * 1024;
const MAX_SOURCE_PIXELS: usize = 8_388_608;
const MAX_SOURCE_SIDE: usize = 8192;
const MAX_OUTPUT_WIDTH: usize = 1600;
const MAX_OUTPUT_HEIGHT: usize = 1000;

pub fn capture(
    endpoint: Endpoint<'_>,
    protocol: Protocol,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Screenshot, String> {
    if !endpoint.is_unicast() {
        return Err("Remote desktop capture requires a selected unicast endpoint".into());
    }
    if !active() {
        return Err("Remote desktop capture cancelled".into());
    }
    if timeout.is_zero() {
        return Err("Remote desktop capture deadline expired".into());
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(15));
    let result = match protocol {
        Protocol::Vnc => vnc::capture(endpoint, deadline, active),
        Protocol::Rdp => rdp::capture(endpoint, deadline, active),
    }?;
    check(deadline, active)?;
    Ok(result)
}

fn check(deadline: Instant, active: &mut dyn FnMut() -> bool) -> Result<Duration, String> {
    if !active() {
        return Err("Remote desktop capture cancelled".into());
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| "Remote desktop capture deadline expired".into())
}

fn finish(
    width: usize,
    height: usize,
    rgb: &[u8],
    protocol: &'static str,
    evidence: String,
) -> Result<Screenshot, String> {
    let (width, height, rgb) = png::resize(width, height, rgb)?;
    let png = png::encode(width, height, &rgb)?;
    if png.len() > MAX_PNG {
        return Err("Remote desktop screenshot exceeds the 5 MiB image limit".into());
    }
    Ok(Screenshot {
        png,
        width: width as u32,
        height: height as u32,
        protocol,
        evidence,
    })
}
