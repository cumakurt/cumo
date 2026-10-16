// SPDX-License-Identifier: AGPL-3.0-only
//! Small digest helpers used by credential checks. No external crypto crate.

pub fn sha1(data: &[u8]) -> [u8; 20] {
    hash32(
        data, 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0, true,
    )
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let blocks = pad(data, true);
    for block in blocks.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a: [u32; 8] = state;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6];
            a[6] = a[5];
            a[5] = a[4];
            a[4] = a[3].wrapping_add(t1);
            a[3] = a[2];
            a[2] = a[1];
            a[1] = a[0];
            a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            state[i] = state[i].wrapping_add(a[i]);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn md5(data: &[u8]) -> [u8; 16] {
    md4_family(
        data,
        [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476],
        false,
    )
}

pub fn md4(data: &[u8]) -> [u8; 16] {
    md4_family(data, [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476], true)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac(key, data, 64, sha256)
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    hmac(key, data, 64, md5)
}

pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (left, right) in t.iter_mut().zip(u) {
            *left ^= right;
        }
    }
    t
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut value = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            value |= u32::from(*byte) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(TABLE[((value >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'=' {
            break;
        }
        let mut group = [0u8; 4];
        let mut count = 0;
        while count < 4 && index < bytes.len() && bytes[index] != b'=' {
            group[count] = value(bytes[index])?;
            count += 1;
            index += 1;
        }
        if count == 0 {
            break;
        }
        let packed = (u32::from(group[0]) << 18)
            | (u32::from(group[1]) << 12)
            | (u32::from(group[2]) << 6)
            | u32::from(group[3]);
        out.push((packed >> 16) as u8);
        if count > 2 {
            out.push((packed >> 8) as u8);
        }
        if count > 3 {
            out.push(packed as u8);
        }
        while index < bytes.len() && bytes[index] == b'=' {
            index += 1;
        }
    }
    Some(out)
}

fn hmac<const N: usize>(
    key: &[u8],
    data: &[u8],
    block: usize,
    hash: fn(&[u8]) -> [u8; N],
) -> [u8; N] {
    let mut key_block = vec![0u8; block];
    if key.len() > block {
        let digested = hash(key);
        key_block[..N].copy_from_slice(&digested);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = key_block.clone();
    let mut outer = key_block;
    for byte in &mut inner {
        *byte ^= 0x36;
    }
    for byte in &mut outer {
        *byte ^= 0x5c;
    }
    inner.extend_from_slice(data);
    let inner_hash = hash(&inner);
    outer.extend_from_slice(&inner_hash);
    hash(&outer)
}

#[allow(clippy::needless_range_loop, clippy::too_many_arguments)]
fn hash32(data: &[u8], a0: u32, b0: u32, c0: u32, d0: u32, e0: u32, sha1_mode: bool) -> [u8; 20] {
    let mut state = [a0, b0, c0, d0, e0];
    let blocks = pad(data, sha1_mode);
    for block in blocks.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            let mixed = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = if sha1_mode {
                mixed.rotate_left(1)
            } else {
                mixed
            };
        }
        let mut a = state;
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((a[1] & a[2]) | (!a[1] & a[3]), 0x5A827999),
                20..=39 => (a[1] ^ a[2] ^ a[3], 0x6ED9EBA1),
                40..=59 => ((a[1] & a[2]) | (a[1] & a[3]) | (a[2] & a[3]), 0x8F1BBCDC),
                _ => (a[1] ^ a[2] ^ a[3], 0xCA62C1D6),
            };
            let temp = a[0]
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(a[4])
                .wrapping_add(k)
                .wrapping_add(w[i]);
            a[4] = a[3];
            a[3] = a[2];
            a[2] = a[1].rotate_left(30);
            a[1] = a[0];
            a[0] = temp;
        }
        for i in 0..5 {
            state[i] = state[i].wrapping_add(a[i]);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn md4_family(data: &[u8], init: [u32; 4], md4: bool) -> [u8; 16] {
    let mut state = init;
    let mut message = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_le_bytes());
    let k: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let s: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    for block in message.chunks(64) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut a = state;
        if md4 {
            let shifts = [3, 7, 11, 19, 3, 5, 9, 13, 3, 9, 11, 15];
            for round in 0..3 {
                for i in 0..16 {
                    let (f, index, shift) = match round {
                        0 => ((a[1] & a[2]) | (!a[1] & a[3]), i, shifts[i % 4]),
                        1 => (
                            (a[1] & a[2]) | (a[1] & a[3]) | (a[2] & a[3]),
                            (i * 4 + i / 4) % 16,
                            shifts[4 + i % 4],
                        ),
                        _ => (
                            a[1] ^ a[2] ^ a[3],
                            [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i],
                            shifts[8 + i % 4],
                        ),
                    };
                    let extra = match round {
                        1 => 0x5A827999,
                        2 => 0x6ED9EBA1,
                        _ => 0,
                    };
                    let next = a[0]
                        .wrapping_add(f)
                        .wrapping_add(x[index])
                        .wrapping_add(extra)
                        .rotate_left(shift);
                    a[0] = a[3];
                    a[3] = a[2];
                    a[2] = a[1];
                    a[1] = next;
                }
            }
        } else {
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((a[1] & a[2]) | (!a[1] & a[3]), i),
                    16..=31 => ((a[1] & a[3]) | (a[2] & !a[3]), (5 * i + 1) % 16),
                    32..=47 => (a[1] ^ a[2] ^ a[3], (3 * i + 5) % 16),
                    _ => (a[2] ^ (a[1] | !a[3]), (7 * i) % 16),
                };
                let next = a[1].wrapping_add(
                    a[0].wrapping_add(f)
                        .wrapping_add(k[i])
                        .wrapping_add(x[g])
                        .rotate_left(s[i]),
                );
                a[0] = a[3];
                a[3] = a[2];
                a[2] = a[1];
                a[1] = next;
            }
        }
        for i in 0..4 {
            state[i] = state[i].wrapping_add(a[i]);
        }
    }
    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn pad(data: &[u8], big_length: bool) -> Vec<u8> {
    let mut message = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&if big_length {
        bits.to_be_bytes()
    } else {
        bits.to_le_bytes()
    });
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_digest_vectors() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(
            hex(&hmac_sha256(
                b"key",
                b"The quick brown fox jumps over the lazy dog"
            )),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
