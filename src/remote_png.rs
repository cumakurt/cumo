// SPDX-License-Identifier: AGPL-3.0-only
//! RGB PNG encoder using RFC1950/1951 stored blocks and PNG CRCs; no shell codec.
use super::{MAX_OUTPUT_HEIGHT, MAX_OUTPUT_WIDTH, MAX_SOURCE_PIXELS, MAX_SOURCE_SIDE};

pub(super) fn resize(
    width: usize,
    height: usize,
    rgb: &[u8],
) -> Result<(usize, usize, Vec<u8>), String> {
    let pixels = width
        .checked_mul(height)
        .ok_or("Invalid desktop dimensions")?;
    if width == 0
        || height == 0
        || width > MAX_SOURCE_SIDE
        || height > MAX_SOURCE_SIDE
        || pixels > MAX_SOURCE_PIXELS
        || rgb.len() != pixels * 3
    {
        return Err(
            "Remote desktop framebuffer dimensions or byte count exceed supported limits".into(),
        );
    }
    let (out_width, out_height) = if width <= MAX_OUTPUT_WIDTH && height <= MAX_OUTPUT_HEIGHT {
        (width, height)
    } else if width * MAX_OUTPUT_HEIGHT >= height * MAX_OUTPUT_WIDTH {
        (MAX_OUTPUT_WIDTH, (height * MAX_OUTPUT_WIDTH / width).max(1))
    } else {
        (
            (width * MAX_OUTPUT_HEIGHT / height).max(1),
            MAX_OUTPUT_HEIGHT,
        )
    };
    if (out_width, out_height) == (width, height) {
        return Ok((width, height, rgb.to_vec()));
    }
    let mut output = vec![0; out_width * out_height * 3];
    for y in 0..out_height {
        for x in 0..out_width {
            let source = ((y * height / out_height) * width + x * width / out_width) * 3;
            let target = (y * out_width + x) * 3;
            output[target..target + 3].copy_from_slice(&rgb[source..source + 3]);
        }
    }
    Ok((out_width, out_height, output))
}

fn crc(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}
fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend(kind);
    out.extend(data);
    out.extend(crc(&out[start..]).to_be_bytes());
}

pub(super) fn encode(width: usize, height: usize, rgb: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0
        || height == 0
        || width > MAX_OUTPUT_WIDTH
        || height > MAX_OUTPUT_HEIGHT
        || rgb.len() != width * height * 3
    {
        return Err("Unsupported PNG dimensions or RGB buffer".into());
    }
    let mut scan = Vec::with_capacity(height * (width * 3 + 1));
    for line in rgb.chunks_exact(width * 3) {
        scan.push(0); // PNG filter None.
        scan.extend(line);
    }
    // RFC1950 header: DEFLATE, 32 KiB window, fastest/no compression profile.
    let mut deflate = vec![0x78, 0x01];
    let total = scan.chunks(65535).len();
    for (index, block) in scan.chunks(65535).enumerate() {
        deflate.push(u8::from(index + 1 == total)); // BFINAL, BTYPE=stored.
        let length = block.len() as u16;
        deflate.extend(length.to_le_bytes());
        deflate.extend((!length).to_le_bytes());
        deflate.extend(block);
    }
    let (mut first, mut second) = (1u32, 0u32);
    for byte in scan {
        first = (first + u32::from(byte)) % 65521;
        second = (second + first) % 65521;
    }
    deflate.extend(((second << 16) | first).to_be_bytes());
    let mut output = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = (width as u32).to_be_bytes().to_vec();
    header.extend((height as u32).to_be_bytes());
    header.extend([8, 2, 0, 0, 0]); // 8-bit RGB, deflate, standard filter, no interlace.
    chunk(&mut output, b"IHDR", &header);
    chunk(&mut output, b"IDAT", &deflate);
    chunk(&mut output, b"IEND", &[]);
    Ok(output)
}

#[cfg(test)]
#[path = "remote_png_tests.rs"]
pub(super) mod tests;
