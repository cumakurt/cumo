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

// ---------------------------------------------------------------------------
// AES-128 (encryption only) and AES-CMAC.
//
// SMB 3.x replaces HMAC-SHA256 packet signing with AES-128-CMAC and derives the
// signing key with the SP800-108 counter-mode KDF, so both primitives are
// needed to open a session against a modern server. Only the encryption
// direction of AES is implemented: CMAC and the KDF never decrypt.
// ---------------------------------------------------------------------------

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes_xtime(value: u8) -> u8 {
    (value << 1) ^ if value & 0x80 != 0 { 0x1b } else { 0 }
}

/// Expanded AES-128 key schedule. Only encryption round keys are produced.
struct Aes128 {
    round_keys: [u8; 176],
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Self {
        let mut round_keys = [0u8; 176];
        round_keys[..16].copy_from_slice(key);
        let mut rcon = 1u8;
        for word in 4..44 {
            let mut temp = [
                round_keys[(word - 1) * 4],
                round_keys[(word - 1) * 4 + 1],
                round_keys[(word - 1) * 4 + 2],
                round_keys[(word - 1) * 4 + 3],
            ];
            if word % 4 == 0 {
                temp = [
                    AES_SBOX[temp[1] as usize] ^ rcon,
                    AES_SBOX[temp[2] as usize],
                    AES_SBOX[temp[3] as usize],
                    AES_SBOX[temp[0] as usize],
                ];
                rcon = aes_xtime(rcon);
            }
            for byte in 0..4 {
                round_keys[word * 4 + byte] = round_keys[(word - 4) * 4 + byte] ^ temp[byte];
            }
        }
        Self { round_keys }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        for (byte, key_byte) in block.iter_mut().zip(self.round_keys[..16].iter()) {
            *byte ^= key_byte;
        }
        for round in 1..11 {
            // SubBytes + ShiftRows: row r is rotated left by r.
            let mut shifted = [0u8; 16];
            for column in 0..4 {
                for row in 0..4 {
                    shifted[row + 4 * column] =
                        AES_SBOX[block[row + 4 * ((column + row) % 4)] as usize];
                }
            }
            if round != 10 {
                for column in 0..4 {
                    let a = [
                        shifted[4 * column],
                        shifted[4 * column + 1],
                        shifted[4 * column + 2],
                        shifted[4 * column + 3],
                    ];
                    shifted[4 * column] = aes_xtime(a[0]) ^ aes_xtime(a[1]) ^ a[1] ^ a[2] ^ a[3];
                    shifted[4 * column + 1] =
                        a[0] ^ aes_xtime(a[1]) ^ aes_xtime(a[2]) ^ a[2] ^ a[3];
                    shifted[4 * column + 2] =
                        a[0] ^ a[1] ^ aes_xtime(a[2]) ^ aes_xtime(a[3]) ^ a[3];
                    shifted[4 * column + 3] =
                        aes_xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ aes_xtime(a[3]);
                }
            }
            for byte in 0..16 {
                block[byte] = shifted[byte] ^ self.round_keys[round * 16 + byte];
            }
        }
    }
}

/// RFC 4493 AES-128-CMAC.
pub fn aes_128_cmac(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(key);
    let mut subkey = [0u8; 16];
    cipher.encrypt_block(&mut subkey);
    let mut k1 = [0u8; 16];
    let mut carry = 0u8;
    for index in (0..16).rev() {
        k1[index] = (subkey[index] << 1) | carry;
        carry = subkey[index] >> 7;
    }
    if carry != 0 {
        k1[15] ^= 0x87;
    }
    let mut k2 = [0u8; 16];
    let mut carry = 0u8;
    for index in (0..16).rev() {
        k2[index] = (k1[index] << 1) | carry;
        carry = k1[index] >> 7;
    }
    if carry != 0 {
        k2[15] ^= 0x87;
    }

    // A complete final block is XORed with K1; a partial one is padded with
    // 0x80 and XORed with K2 (RFC 4493 section 2.4).
    let blocks = data.len().div_ceil(16).max(1);
    let last_complete = !data.is_empty() && data.len().is_multiple_of(16);
    let mut state = [0u8; 16];
    for block in 0..blocks.saturating_sub(1) {
        let start = block * 16;
        for byte in 0..16 {
            state[byte] ^= data[start + byte];
        }
        cipher.encrypt_block(&mut state);
    }
    let mut last = [0u8; 16];
    let start = blocks.saturating_sub(1) * 16;
    let tail = data.get(start..).unwrap_or_default();
    last[..tail.len()].copy_from_slice(tail);
    if last_complete {
        for byte in 0..16 {
            last[byte] ^= k1[byte];
        }
    } else {
        last[tail.len()] = 0x80;
        for byte in 0..16 {
            last[byte] ^= k2[byte];
        }
    }
    for byte in 0..16 {
        state[byte] ^= last[byte];
    }
    cipher.encrypt_block(&mut state);
    state
}

/// SP800-108 counter-mode KDF with CMAC-AES-128, as used by SMB 3.x to derive
/// signing and encryption keys from the session key (MS-SMB2 3.1.4.2).
#[allow(dead_code)] // used by tests and the pending SMB 3.1.1 signing path
pub fn sp800_108_cmac(key: &[u8; 16], label: &str, context: &str) -> [u8; 16] {
    sp800_108_cmac_bytes(key, label, context.as_bytes())
}

// ---------------------------------------------------------------------------
// SHA-512, required by SMB 3.1.1 pre-authorization integrity.
//
// Implemented and vector-tested now so the 3.1.1 work does not need a new
// primitive; see docs/smb-scan.md for the remaining transcript work.
// ---------------------------------------------------------------------------
const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

#[allow(dead_code)]
fn sha512_compress(state: &mut [u64; 8], block: &[u8]) {
    let mut w = [0u64; 80];
    for (index, chunk) in block.chunks_exact(8).enumerate() {
        w[index] = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    for index in 16..80 {
        let s0 =
            w[index - 15].rotate_right(1) ^ w[index - 15].rotate_right(8) ^ (w[index - 15] >> 7);
        let s1 =
            w[index - 2].rotate_right(19) ^ w[index - 2].rotate_right(61) ^ (w[index - 2] >> 6);
        w[index] = w[index - 16]
            .wrapping_add(s0)
            .wrapping_add(w[index - 7])
            .wrapping_add(s1);
    }
    let mut v = *state;
    for index in 0..80 {
        let s1 = v[4].rotate_right(14) ^ v[4].rotate_right(18) ^ v[4].rotate_right(41);
        let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
        let temp1 = v[7]
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K512[index])
            .wrapping_add(w[index]);
        let s0 = v[0].rotate_right(28) ^ v[0].rotate_right(34) ^ v[0].rotate_right(39);
        let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        let temp2 = s0.wrapping_add(maj);
        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3].wrapping_add(temp1);
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = temp1.wrapping_add(temp2);
    }
    for index in 0..8 {
        state[index] = state[index].wrapping_add(v[index]);
    }
}

#[allow(dead_code)]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    const INITIAL: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut state = INITIAL;
    let mut blocks = data.chunks_exact(128);
    for block in &mut blocks {
        sha512_compress(&mut state, block);
    }
    let remainder = blocks.remainder();
    let mut tail = remainder.to_vec();
    tail.push(0x80);
    while tail.len() % 128 != 112 {
        tail.push(0);
    }
    // 128-bit big-endian bit length, but only the low 64 bits can be non-zero
    // for any input this crate accepts (bounded network messages).
    tail.extend_from_slice(&[0u8; 8]);
    tail.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in tail.chunks_exact(128) {
        sha512_compress(&mut state, block);
    }
    let mut out = [0u8; 64];
    for (index, word) in state.iter().enumerate() {
        out[index * 8..index * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// SP800-108 counter-mode KDF with CMAC and a raw byte context, used by SMB 3.1.1
/// to derive the signing key from the session key and the pre-authorization hash.
pub fn sp800_108_cmac_bytes(key: &[u8; 16], label: &str, context: &[u8]) -> [u8; 16] {
    let mut input = Vec::with_capacity(4 + label.len() + 1 + context.len() + 4);
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(label.as_bytes());
    input.push(0);
    input.extend_from_slice(context);
    input.extend_from_slice(&128u32.to_be_bytes());
    aes_128_cmac(key, &input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_and_cmac_match_published_vectors() {
        // FIPS-197 appendix C.1.
        let cipher = Aes128::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]);
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        cipher.encrypt_block(&mut block);
        assert_eq!(
            hex(&block),
            "69c4e0d86a7b0430d8cdb78070b4c55a",
            "FIPS-197 AES-128 vector"
        );

        // RFC 4493 section 4 test vectors.
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let message = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            hex(&aes_128_cmac(&key, b"")),
            "bb1d6929e95937287fa37d129b756746"
        );
        assert_eq!(
            hex(&aes_128_cmac(&key, &message)),
            "070a16b46b4d4144f79bdd9dd04a287c"
        );
        // 40-byte message: exercises the padded final block path.
        let long = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        ];
        assert_eq!(
            hex(&aes_128_cmac(&key, &long)),
            "dfa66747de9ae63030ca32611497c827"
        );
        // 64-byte message: exercises multiple complete blocks. Bytes 40..64 are
        // the RFC 4493 continuation, not a repetition of the first block.
        let mut longest = long.to_vec();
        longest.extend_from_slice(&[
            0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f,
            0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ]);
        assert_eq!(longest.len(), 64);
        assert_eq!(
            hex(&aes_128_cmac(&key, &longest)),
            "51f0bebf7e3b9d92fc49741779363cfe"
        );
    }

    #[test]
    fn sha512_matches_published_vectors() {
        assert_eq!(
            hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // Exactly one block, exercising the padding boundary.
        assert_eq!(
            hex(&sha512(&[b'a'; 128])),
            "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321"
        );
        let long = vec![b'a'; 1000];
        assert_eq!(
            hex(&sha512(&long)),
            "67ba5535a46e3f86dbfbed8cbbaf0125c76ed549ff8b0b9e03e0c88cf90fa634fa7b12b47d77b694de488ace8d9a65967dc96df599727d3292a8d9d447709c97"
        );
    }

    #[test]
    fn sp800_108_cross_checked_against_reference_implementation() {
        // Reference value computed with python-cryptography's CMAC over
        // [1]_2 || "SMB2AESCMAC" || 0x00 || "SmbSign" || [128]_2.
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        assert_eq!(
            hex(&sp800_108_cmac(&key, "SMB2AESCMAC", "SmbSign")),
            "3ce37ca910b795e9591191018470555d"
        );
    }

    #[test]
    fn sp800_108_derivation_is_deterministic_and_separates_labels() {
        let key = [0x11u8; 16];
        let signing = sp800_108_cmac(&key, "SMB2AESCMAC", "SmbSign");
        assert_eq!(signing, sp800_108_cmac(&key, "SMB2AESCMAC", "SmbSign"));
        let inbound = sp800_108_cmac(&key, "SMB2AESCCM", "ServerIn ");
        let outbound = sp800_108_cmac(&key, "SMB2AESCCM", "ServerOut");
        assert_ne!(signing, inbound);
        assert_ne!(inbound, outbound, "directions must not share a key");
    }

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
