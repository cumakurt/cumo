// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[link(name = "z")]
unsafe extern "C" {
    fn uncompress(
        out: *mut u8,
        length: *mut std::ffi::c_ulong,
        input: *const u8,
        input_length: std::ffi::c_ulong,
    ) -> i32;
}

pub(crate) fn decode(bytes: &[u8]) -> (usize, usize, Vec<u8>) {
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    let mut at = 8;
    let (mut width, mut height) = (0, 0);
    let mut data = Vec::new();
    while at < bytes.len() {
        let length = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let kind = &bytes[at + 4..at + 8];
        let body = &bytes[at + 8..at + 8 + length];
        let actual =
            u32::from_be_bytes(bytes[at + 8 + length..at + 12 + length].try_into().unwrap());
        assert_eq!(actual, crc(&bytes[at + 4..at + 8 + length]));
        match kind {
            b"IHDR" => {
                width = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
                height = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                assert_eq!(&body[8..], &[8, 2, 0, 0, 0]);
            }
            b"IDAT" => data.extend(body),
            b"IEND" => {
                assert_eq!(length, 0);
                assert_eq!(at + 12, bytes.len());
            }
            _ => panic!("unexpected PNG chunk"),
        }
        at += length + 12;
    }
    let mut out = vec![0; height * (width * 3 + 1)];
    let mut length = out.len() as std::ffi::c_ulong;
    // SAFETY: buffers/lengths cover complete allocated input/output spans.
    assert_eq!(
        unsafe {
            uncompress(
                out.as_mut_ptr(),
                &mut length,
                data.as_ptr(),
                data.len() as std::ffi::c_ulong,
            )
        },
        0
    );
    assert_eq!(length as usize, out.len());
    let rgb = out
        .chunks_exact(width * 3 + 1)
        .flat_map(|line| {
            assert_eq!(line[0], 0);
            line[1..].iter().copied()
        })
        .collect();
    (width, height, rgb)
}
#[test]
fn stored_deflate_png_decodes_with_independent_zlib_and_preserves_known_pixels() {
    assert_eq!(crc(b"123456789"), 0xcbf43926);
    let rgb = [255, 0, 0, 0, 255, 0, 0, 0, 255, 250, 128, 13];
    let bytes = encode(2, 2, &rgb).unwrap();
    let (width, height, decoded) = decode(&bytes);
    assert_eq!((width, height), (2, 2));
    assert_eq!(decoded, rgb);
    let rgb = vec![123; 256 * 256 * 3];
    let bytes = encode(256, 256, &rgb).unwrap();
    assert_eq!(decode(&bytes).2, rgb);
}
#[test]
fn resize_preserves_aspect_and_caps_actual_image_bytes_without_fabricated_pixels() {
    let rgb = vec![72; 1920 * 1080 * 3];
    let (width, height, scaled) = resize(1920, 1080, &rgb).unwrap();
    assert_eq!((width, height), (1600, 900));
    assert!(scaled.iter().all(|value| *value == 72));
    assert!(encode(width, height, &scaled).unwrap().len() <= super::super::MAX_PNG);
    assert!(resize(0, 0, &[]).is_err());
    assert!(resize(1, 1, &[0, 0]).is_err());
    assert!(encode(1, 1, &[0, 0]).is_err());
}
