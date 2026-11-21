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

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    hmac(key, data, 64, sha1)
}

/// RFC 3962 uses the first 96 bits of HMAC-SHA1 as its keyed checksum.
pub fn hmac_sha1_96(key: &[u8], data: &[u8]) -> [u8; 12] {
    hmac_sha1(key, data)[..12].try_into().unwrap()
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

/// Expanded AES key schedule. Supports the 128, 192 and 256-bit key sizes so
/// the same primitive covers both Kerberos AES enctypes (aes128-cts and
/// aes256-cts). Only the encryption direction is needed: AES-CTS decrypts by
/// walking the block cipher backwards through CBC, which still only calls the
/// forward permutation.
struct Aes {
    round_keys: [u8; 240],
    rounds: usize,
    /// Derived from AES_SBOX once per key so decryption does not rebuild it for
    /// every block.
    inverse_sbox: [u8; 256],
}

impl Aes {
    fn new(key: &[u8]) -> Option<Self> {
        let length = key.len();
        let words = match length {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = words + 6;
        let mut round_keys = [0u8; 240];
        round_keys[..length].copy_from_slice(key);
        let mut rcon = 1u8;
        for word in words..4 * (rounds + 1) {
            let mut temp = [
                round_keys[(word - 1) * 4],
                round_keys[(word - 1) * 4 + 1],
                round_keys[(word - 1) * 4 + 2],
                round_keys[(word - 1) * 4 + 3],
            ];
            if word % words == 0 {
                temp = [
                    AES_SBOX[temp[1] as usize] ^ rcon,
                    AES_SBOX[temp[2] as usize],
                    AES_SBOX[temp[3] as usize],
                    AES_SBOX[temp[0] as usize],
                ];
                rcon = aes_xtime(rcon);
            } else if words > 6 && word % words == 4 {
                temp = [
                    AES_SBOX[temp[0] as usize],
                    AES_SBOX[temp[1] as usize],
                    AES_SBOX[temp[2] as usize],
                    AES_SBOX[temp[3] as usize],
                ];
            }
            for byte in 0..4 {
                round_keys[word * 4 + byte] = round_keys[(word - words) * 4 + byte] ^ temp[byte];
            }
        }
        let mut inverse_sbox = [0u8; 256];
        for (index, value) in AES_SBOX.iter().enumerate() {
            inverse_sbox[*value as usize] = index as u8;
        }
        Some(Self {
            round_keys,
            rounds,
            inverse_sbox,
        })
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        for (byte, key_byte) in block.iter_mut().zip(self.round_keys[..16].iter()) {
            *byte ^= key_byte;
        }
        for round in 1..=self.rounds {
            // SubBytes + ShiftRows: row r is rotated left by r.
            let mut shifted = [0u8; 16];
            for column in 0..4 {
                for row in 0..4 {
                    shifted[row + 4 * column] =
                        AES_SBOX[block[row + 4 * ((column + row) % 4)] as usize];
                }
            }
            if round != self.rounds {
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

    /// Decryption is only used by AES-CTS, which needs the inverse permutation
    /// of the last block. The inverse S-box is derived from the forward one at
    /// call time so there is a single table to keep correct.
    fn decrypt_block(&self, block: &mut [u8; 16]) {
        for (byte, key_byte) in block
            .iter_mut()
            .zip(self.round_keys[self.rounds * 16..].iter())
        {
            *byte ^= key_byte;
        }
        for round in (0..self.rounds).rev() {
            let mut shifted = [0u8; 16];
            for column in 0..4 {
                for row in 0..4 {
                    shifted[row + 4 * ((column + row) % 4)] = block[row + 4 * column];
                }
            }
            for byte in 0..16 {
                block[byte] =
                    self.inverse_sbox[shifted[byte] as usize] ^ self.round_keys[round * 16 + byte];
            }
            if round != 0 {
                for column in 0..4 {
                    let a = [
                        block[4 * column],
                        block[4 * column + 1],
                        block[4 * column + 2],
                        block[4 * column + 3],
                    ];
                    block[4 * column] = aes_mul(a[0], 14)
                        ^ aes_mul(a[1], 11)
                        ^ aes_mul(a[2], 13)
                        ^ aes_mul(a[3], 9);
                    block[4 * column + 1] = aes_mul(a[0], 9)
                        ^ aes_mul(a[1], 14)
                        ^ aes_mul(a[2], 11)
                        ^ aes_mul(a[3], 13);
                    block[4 * column + 2] = aes_mul(a[0], 13)
                        ^ aes_mul(a[1], 9)
                        ^ aes_mul(a[2], 14)
                        ^ aes_mul(a[3], 11);
                    block[4 * column + 3] = aes_mul(a[0], 11)
                        ^ aes_mul(a[1], 13)
                        ^ aes_mul(a[2], 9)
                        ^ aes_mul(a[3], 14);
                }
            }
        }
    }
}

/// Multiplication in GF(2^8) modulo the AES polynomial, used by InvMixColumns.
fn aes_mul(value: u8, factor: u8) -> u8 {
    let mut a = value;
    let mut b = factor;
    let mut result = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        a = aes_xtime(a);
        b >>= 1;
    }
    result
}

fn aes_cbc_encrypt(cipher: &Aes, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut state = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        for byte in 0..16 {
            block[byte] ^= state[byte];
        }
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        state = block;
    }
    out
}

/// RFC 3962 AES-CBC with ciphertext stealing (CS3). The ciphertext is exactly
/// as long as the plaintext; with a single block or less the input is
/// zero-padded to one block, as the RFC permits.
pub fn aes_cts_encrypt(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes::new(key)?;
    if plaintext.is_empty() {
        return Some(Vec::new());
    }
    if plaintext.len() <= 16 {
        let mut block = [0u8; 16];
        block[..plaintext.len()].copy_from_slice(plaintext);
        for byte in 0..16 {
            block[byte] ^= iv[byte];
        }
        cipher.encrypt_block(&mut block);
        return Some(block.to_vec());
    }
    let blocks = plaintext.len().div_ceil(16);
    let mut padded = plaintext.to_vec();
    padded.resize(blocks * 16, 0);
    let ciphertext = aes_cbc_encrypt(&cipher, iv, &padded);
    let remainder = plaintext.len() % 16;
    let carry = if remainder == 0 { 16 } else { remainder };
    let mut out = Vec::with_capacity(plaintext.len());
    out.extend_from_slice(&ciphertext[..(blocks - 2) * 16]);
    out.extend_from_slice(&ciphertext[(blocks - 1) * 16..blocks * 16]);
    out.extend_from_slice(&ciphertext[(blocks - 2) * 16..(blocks - 2) * 16 + carry]);
    Some(out)
}

pub fn aes_cts_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes::new(key)?;
    if ciphertext.is_empty() {
        return Some(Vec::new());
    }
    if ciphertext.len() <= 16 {
        let mut block = [0u8; 16];
        block[..ciphertext.len()].copy_from_slice(ciphertext);
        cipher.decrypt_block(&mut block);
        for byte in 0..16 {
            block[byte] ^= iv[byte];
        }
        return Some(block.to_vec());
    }
    let blocks = ciphertext.len().div_ceil(16);
    let remainder = ciphertext.len() % 16;
    if remainder == 0 {
        // CBC with the last two ciphertext blocks swapped.
        let mut reordered = ciphertext.to_vec();
        let last = (blocks - 1) * 16;
        let previous = (blocks - 2) * 16;
        for byte in 0..16 {
            reordered.swap(last + byte, previous + byte);
        }
        let mut state = *iv;
        let mut out = Vec::with_capacity(ciphertext.len());
        for chunk in reordered.chunks(16) {
            let mut block: [u8; 16] = chunk.try_into().ok()?;
            let encrypted = block;
            cipher.decrypt_block(&mut block);
            for byte in 0..16 {
                block[byte] ^= state[byte];
            }
            out.extend_from_slice(&block);
            state = encrypted;
        }
        return Some(out);
    }
    // Received: c0 .. c(n-3), c(n-1), and the first `remainder` bytes of c(n-2).
    let mut state = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext[..(blocks - 2) * 16].chunks(16) {
        let mut block: [u8; 16] = chunk.try_into().ok()?;
        let encrypted = block;
        cipher.decrypt_block(&mut block);
        for byte in 0..16 {
            block[byte] ^= state[byte];
        }
        out.extend_from_slice(&block);
        state = encrypted;
    }
    let last_full: [u8; 16] = ciphertext[(blocks - 2) * 16..(blocks - 1) * 16]
        .try_into()
        .ok()?;
    let partial = &ciphertext[(blocks - 1) * 16..];
    let mut decrypted_last = last_full;
    cipher.decrypt_block(&mut decrypted_last);
    // The padded final plaintext block ends in zeros, so the missing tail of
    // c(n-1) is the tail of D(c(n-1)).
    let mut second_last = [0u8; 16];
    second_last[..remainder].copy_from_slice(partial);
    second_last[remainder..].copy_from_slice(&decrypted_last[remainder..]);
    let mut final_plain: [u8; 16] = second_last;
    cipher.decrypt_block(&mut final_plain);
    for byte in 0..16 {
        final_plain[byte] ^= state[byte];
    }
    out.extend_from_slice(&final_plain);
    for byte in 0..remainder {
        out.push(decrypted_last[byte] ^ second_last[byte]);
    }
    Some(out)
}

/// RFC 3961 n-fold, used to stretch short key-derivation constants to the
/// cipher block size. The input is treated as a big-endian bit string,
/// repeated at successive 13-bit right rotations and summed with end-around
/// carry.
pub fn n_fold(input: &[u8], output_bits: usize) -> Option<Vec<u8>> {
    if input.is_empty() || output_bits == 0 || !output_bits.is_multiple_of(8) {
        return None;
    }
    let input_bits = input.len() * 8;
    let mut bits = Vec::with_capacity(input_bits * 8);
    for byte in input {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    let gcd = {
        let (mut a, mut b) = (input_bits, output_bits);
        while b != 0 {
            let remainder = a % b;
            a = b;
            b = remainder;
        }
        a
    };
    let total = input_bits / gcd * output_bits;
    let mut padded = Vec::with_capacity(total);
    for repetition in 0..total / input_bits {
        let rotation = (13 * repetition) % input_bits;
        for index in 0..input_bits {
            // Rotate the input right by `rotation` bits.
            padded.push(bits[(index + input_bits - rotation) % input_bits]);
        }
    }
    let mut chunks = Vec::with_capacity(total / output_bits);
    for chunk in padded.chunks(output_bits) {
        chunks.push(chunk.to_vec());
    }
    let mut result = vec![0u8; output_bits];
    let mut carry = 0u32;
    for position in (0..output_bits).rev() {
        let mut sum = carry;
        for chunk in &chunks {
            sum += u32::from(chunk[position]);
        }
        result[position] = (sum & 1) as u8;
        carry = sum >> 1;
    }
    // End-around carry: any remaining carry is added back at the least
    // significant bit and propagated.
    while carry != 0 {
        let mut position = output_bits;
        loop {
            if position == 0 {
                return None;
            }
            position -= 1;
            if result[position] == 0 {
                result[position] = 1;
                carry -= 1;
                break;
            }
            result[position] = 0;
        }
    }
    let mut out = vec![0u8; output_bits / 8];
    for (index, bit) in result.iter().enumerate() {
        out[index / 8] |= bit << (7 - index % 8);
    }
    Some(out)
}

/// RFC 3961 DR: encrypt the n-folded constant with the base key, chaining the
/// previous output block until enough key material exists, then truncate.
pub fn kerberos_dr(key: &[u8], constant: &[u8], seed_bits: usize) -> Option<Vec<u8>> {
    let cipher = Aes::new(key)?;
    let folded = n_fold(constant, 128)?;
    let mut block: [u8; 16] = folded.try_into().ok()?;
    let mut out = Vec::with_capacity(seed_bits / 8);
    while out.len() * 8 < seed_bits {
        let mut encrypted = block;
        cipher.encrypt_block(&mut encrypted);
        out.extend_from_slice(&encrypted);
        block = encrypted;
    }
    out.truncate(seed_bits / 8);
    Some(out)
}

/// RFC 3961 DK. random-to-key is the identity function for AES.
pub fn kerberos_dk(key: &[u8], constant: &[u8]) -> Option<Vec<u8>> {
    kerberos_dr(key, constant, key.len() * 8)
}

/// RFC 3962 string-to-key: PBKDF2-HMAC-SHA1 followed by DK(., "kerberos").
///
/// Kept for the password-derived Kerberos path; the SMB scan authenticates from
/// an existing credential cache, so nothing calls it yet.
#[allow(dead_code)]
pub fn kerberos_string_to_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Option<Vec<u8>> {
    if !matches!(key_len, 16 | 32) || iterations == 0 {
        return None;
    }
    let mut derived = Vec::with_capacity(key_len);
    let mut block_index = 1u32;
    while derived.len() < key_len {
        let mut block = Vec::with_capacity(salt.len() + 4);
        block.extend_from_slice(salt);
        block.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha1(password, &block);
        let mut accumulator = u;
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for (left, right) in accumulator.iter_mut().zip(u) {
                *left ^= right;
            }
        }
        derived.extend_from_slice(&accumulator);
        block_index += 1;
    }
    derived.truncate(key_len);
    kerberos_dk(&derived, b"kerberos")
}

/// Kerberos key usage constants (RFC 4120 section 7.5.1) that this client uses.
pub const KEY_USAGE_TGS_REQ_AUTH_CKSUM: u32 = 6;
pub const KEY_USAGE_TGS_REQ_AUTH: u32 = 7;
pub const KEY_USAGE_TGS_REP_ENCPART: u32 = 8;
pub const KEY_USAGE_AP_REQ_AUTH: u32 = 11;
pub const KEY_USAGE_AP_REP_ENCPART: u32 = 12;

/// RFC 3961 simplified-profile encryption for aes128-cts-hmac-sha1-96 (etype
/// 17) and aes256-cts-hmac-sha1-96 (etype 18).
pub fn kerberos_encrypt(
    etype: u16,
    key: &[u8],
    usage: u32,
    confounder: &[u8; 16],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let key_len = match etype {
        17 => 16,
        18 => 32,
        _ => return None,
    };
    if key.len() != key_len {
        return None;
    }
    let mut ke_constant = usage.to_be_bytes().to_vec();
    ke_constant.push(0xaa);
    let mut ki_constant = usage.to_be_bytes().to_vec();
    ki_constant.push(0x55);
    let ke = kerberos_dk(key, &ke_constant)?;
    let ki = kerberos_dk(key, &ki_constant)?;
    let mut plain = confounder.to_vec();
    plain.extend_from_slice(plaintext);
    let mut ciphertext = aes_cts_encrypt(&ke, &[0u8; 16], &plain)?;
    ciphertext.extend_from_slice(&hmac_sha1_96(&ki, &plain));
    Some(ciphertext)
}

/// Decrypt and integrity-check an RFC 3961 simplified-profile ciphertext. The
/// confounder is removed before the plaintext is returned.
pub fn kerberos_decrypt(etype: u16, key: &[u8], usage: u32, ciphertext: &[u8]) -> Option<Vec<u8>> {
    let key_len = match etype {
        17 => 16,
        18 => 32,
        _ => return None,
    };
    if key.len() != key_len || ciphertext.len() < 16 + 12 {
        return None;
    }
    let mut ke_constant = usage.to_be_bytes().to_vec();
    ke_constant.push(0xaa);
    let mut ki_constant = usage.to_be_bytes().to_vec();
    ki_constant.push(0x55);
    let ke = kerberos_dk(key, &ke_constant)?;
    let ki = kerberos_dk(key, &ki_constant)?;
    let split = ciphertext.len() - 12;
    let plain = aes_cts_decrypt(&ke, &[0u8; 16], &ciphertext[..split])?;
    let expected = hmac_sha1_96(&ki, &plain);
    let difference = expected
        .iter()
        .zip(&ciphertext[split..])
        .fold(0u8, |n, (a, b)| n | (a ^ b));
    if difference != 0 || plain.len() < 16 {
        return None;
    }
    Some(plain[16..].to_vec())
}

/// Keyed checksum used by the TGS-REQ authenticator (RFC 3961 simplified
/// profile). Returns the checksum type and the 96-bit value.
pub fn kerberos_checksum(
    etype: u16,
    key: &[u8],
    usage: u32,
    data: &[u8],
) -> Option<(u16, [u8; 12])> {
    let checksum_type = match etype {
        17 => 15,
        18 => 16,
        _ => return None,
    };
    let mut kc_constant = usage.to_be_bytes().to_vec();
    kc_constant.push(0x99);
    let kc = kerberos_dk(key, &kc_constant)?;
    Some((checksum_type, hmac_sha1_96(&kc, data)))
}

/// Active Directory DRS salt for a user principal: the realm in upper case
/// immediately followed by the account name. Used to derive a long-term key
/// from a password; vector-tested but not yet wired to a password flow.
#[allow(dead_code)]
pub fn ad_drs_salt(realm: &str, username: &str) -> String {
    format!("{}{username}", realm.to_uppercase())
}

/// RFC 4493 AES-128-CMAC.
pub fn aes_128_cmac(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let cipher = Aes::new(key).expect("AES-128 key");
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

/// SP800-108 counter-mode KDF with HMAC-SHA256, the PRF SMB 3.x actually uses
/// (`samba_gnutls_sp800_108_derive_key(..., GNUTLS_MAC_SHA256, ...)` in Samba).
///
/// `label` is used verbatim, including the NUL terminator: SMB derives
/// `KDF(SessionKey, "SMBSigningKey\0", PreAuthHash, 128)`. The CMAC variant
/// above is not the SMB PRF and must not be substituted here.
pub fn sp800_108_hmac_sha256(key: &[u8], label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    assert!(length <= 64, "bounded SMB key derivation");
    let mut out = Vec::with_capacity(length);
    let mut counter = 1u32;
    while out.len() < length {
        let mut input = Vec::with_capacity(4 + label.len() + 1 + context.len() + 4);
        input.extend_from_slice(&counter.to_be_bytes());
        input.extend_from_slice(label);
        input.push(0);
        input.extend_from_slice(context);
        input.extend_from_slice(&((length as u32) * 8).to_be_bytes());
        out.extend_from_slice(&hmac_sha256(key, &input));
        counter += 1;
    }
    out.truncate(length);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_and_cmac_match_published_vectors() {
        // FIPS-197 appendix C.1.
        let cipher = Aes::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ])
        .unwrap();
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
    fn aes256_and_cts_match_published_vectors() {
        // FIPS-197 appendix C.3 (AES-256).
        let cipher = Aes::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ])
        .unwrap();
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let plain = hex(&block);
        cipher.encrypt_block(&mut block);
        assert_eq!(hex(&block), "8ea2b7ca516745bfeafc49904b496089");
        cipher.decrypt_block(&mut block);
        assert_eq!(hex(&block), plain, "decrypt must invert encrypt");

        // RFC 3962 appendix B: AES-128 CBC-CTS with a zero IV.
        let key = *b"chicken teriyaki";
        let cases: [(&[u8], &str); 5] = [
            (b"I would like the ", "c6353568f2bf8cb4d8a580362da7ff7f97"),
            (
                b"I would like the General Gau's ",
                "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
            ),
            (
                b"I would like the General Gau's C",
                "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
            ),
            (
                b"I would like the General Gau's Chicken, please,",
                "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5",
            ),
            (
                b"I would like the General Gau's Chicken, please, and wonton soup.",
                "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
            ),
        ];
        for (plaintext, expected) in cases {
            let ciphertext = aes_cts_encrypt(&key, &[0u8; 16], plaintext).unwrap();
            assert_eq!(hex(&ciphertext), expected, "CTS vector");
            assert_eq!(ciphertext.len(), plaintext.len());
            let roundtrip = aes_cts_decrypt(&key, &[0u8; 16], &ciphertext).unwrap();
            assert_eq!(&roundtrip[..plaintext.len()], plaintext);
        }
        // Every length from 17 to 96 must round-trip, not just the vectors.
        for length in 17..=96usize {
            let data: Vec<u8> = (0..length).map(|value| value as u8).collect();
            let ciphertext = aes_cts_encrypt(&key, &[0u8; 16], &data).unwrap();
            assert_eq!(ciphertext.len(), data.len());
            let roundtrip = aes_cts_decrypt(&key, &[0u8; 16], &ciphertext).unwrap();
            assert_eq!(&roundtrip[..length], data.as_slice(), "length {length}");
        }
        // Input shorter than one block is padded to exactly one block.
        let short = aes_cts_encrypt(&key, &[0u8; 16], b"x").unwrap();
        assert_eq!(short.len(), 16);
        assert_eq!(
            &aes_cts_decrypt(&key, &[0u8; 16], &short).unwrap()[..1],
            b"x"
        );
    }

    #[test]
    fn n_fold_matches_rfc3961_vectors() {
        assert_eq!(hex(&n_fold(b"012345", 64).unwrap()), "be072631276b1955");
        assert_eq!(hex(&n_fold(b"password", 56).unwrap()), "78a07b6caf85fa");
        assert_eq!(
            hex(&n_fold(b"kerberos", 128).unwrap()),
            "6b65726265726f737b9b5b2b93132b93"
        );
        assert_eq!(
            hex(&n_fold(b"kerberos", 168).unwrap()),
            "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4"
        );
        assert_eq!(
            hex(&n_fold(b"kerberos", 256).unwrap()),
            "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4"
        );
        assert_eq!(
            hex(&n_fold(b"Rough Consensus, and Running Code", 64).unwrap()),
            "bb6ed30870b7f0e0"
        );
        assert_eq!(
            hex(&n_fold(b"Q", 168).unwrap()),
            "518a54a215a8452a518a54a215a8452a518a54a215"
        );
        assert_eq!(
            hex(&n_fold(b"ba", 168).unwrap()),
            "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"
        );
    }

    #[test]
    fn kerberos_string_to_key_matches_rfc3962_vectors() {
        // RFC 3962 appendix B: PBKDF2 output and the DK-derived AES key.
        let cases: [(&[u8], &[u8], u32, &str); 5] = [
            (
                b"password",
                b"ATHENA.MIT.EDUraeburn",
                1,
                "42263c6e89f4fc28b8df68ee09799f15",
            ),
            (
                b"password",
                b"ATHENA.MIT.EDUraeburn",
                2,
                "c651bf29e2300ac27fa469d693bdda13",
            ),
            (
                b"password",
                b"ATHENA.MIT.EDUraeburn",
                1200,
                "4c01cd46d632d01e6dbe230a01ed642a",
            ),
            (
                b"password",
                b"\x12\x34\x56\x78\x78\x56\x34\x12",
                5,
                "e9b23d52273747dd5c35cb55be619d8e",
            ),
            (
                b"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                b"pass phrase equals block size",
                1200,
                "59d1bb789a828b1aa54ef9c2883f69ed",
            ),
        ];
        for (password, salt, iterations, expected) in cases {
            let key = kerberos_string_to_key(password, salt, iterations, 16).unwrap();
            assert_eq!(hex(&key), expected, "AES-128 string-to-key");
        }
        // RFC 3962 also publishes the 256-bit keys for the same inputs.
        let key = kerberos_string_to_key(b"password", b"ATHENA.MIT.EDUraeburn", 1, 32).unwrap();
        assert_eq!(
            hex(&key),
            "fe697b52bc0d3ce14432ba036a92e65bbb522809 90a2fa27883998d72af30161".replace(' ', "")
        );
        // The UTF-8 g-clef passphrase (RFC 3962 appendix B, 50 iterations).
        let key =
            kerberos_string_to_key("\u{1d11e}".as_bytes(), b"EXAMPLE.COMpianist", 50, 16).unwrap();
        assert_eq!(hex(&key), "f149c1f2e154a73452d43e7fe62a56e5");
    }

    #[test]
    fn kerberos_profile_encryption_round_trips_and_authenticates() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
        let confounder = [0x42u8; 16];
        let plaintext = b"kerberos profile plaintext, not a multiple of the block size";
        let ciphertext = kerberos_encrypt(17, &key, 11, &confounder, plaintext).unwrap();
        // Confounder and checksum add exactly one block plus 12 bytes.
        assert_eq!(ciphertext.len(), 16 + plaintext.len() + 12);
        assert_eq!(
            kerberos_decrypt(17, &key, 11, &ciphertext).unwrap(),
            plaintext
        );
        // The usage number is bound into the key, so a different usage fails.
        assert!(kerberos_decrypt(17, &key, 12, &ciphertext).is_none());
        // A tampered checksum fails.
        let mut tampered = ciphertext.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(kerberos_decrypt(17, &key, 11, &tampered).is_none());
        // A tampered body fails the MAC as well.
        tampered = ciphertext.clone();
        tampered[0] ^= 1;
        assert!(kerberos_decrypt(17, &key, 11, &tampered).is_none());
        // AES-256 profile.
        let key256: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let ciphertext = kerberos_encrypt(18, &key256, 7, &confounder, plaintext).unwrap();
        assert_eq!(
            kerberos_decrypt(18, &key256, 7, &ciphertext).unwrap(),
            plaintext
        );
        // Unsupported enctypes are refused rather than silently downgraded.
        assert!(kerberos_encrypt(23, &key, 11, &confounder, plaintext).is_none());
    }

    #[test]
    fn kerberos_checksum_matches_reference_implementation() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
        let (checksum_type, value) =
            kerberos_checksum(17, &key, 6, b"KDC-REQ-BODY with usage six").unwrap();
        assert_eq!(checksum_type, 15, "hmac-sha1-96-aes128");
        // Cross-checked with impacket's checksum profile.
        assert_eq!(hex(&value), "cee5244255f7068405ccba9b");
        let key256: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        assert_eq!(
            kerberos_checksum(18, &key256, 6, b"x").unwrap().0,
            16,
            "hmac-sha1-96-aes256"
        );
        assert!(kerberos_checksum(23, &key, 6, b"x").is_none());
    }

    #[test]
    fn kerberos_profile_encryption_matches_reference_implementation() {
        // Cross-checked against impacket's RFC 3961 simplified profile, which
        // implements the same derivation independently.
        let key: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
        let confounder = [0x42u8; 16];
        let plaintext = b"kerberos profile plaintext, not a multiple of the block size";
        assert_eq!(
            hex(&kerberos_encrypt(17, &key, 11, &confounder, plaintext).unwrap()),
            "fdb614085cc450048895c71e47e9d15ad0f6fae17f3802bcd027852198bba88421c38caf8f344190c668e9f171780ec3e7ed79b32c9d9faa3dc737c13ade62586c1f290d78a58b019ba254fc4c0960597597e3447d2f3c3c"
        );
        let key256: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        assert_eq!(
            hex(&kerberos_encrypt(18, &key256, 11, &confounder, plaintext).unwrap()),
            "668b4a091791f4662fafad646b5ddd7597344df5843f17687e9c756ad3fa4d5b7c0d4bbbcbaa0c4ea6b762443878de69c4a9d4f600615e2cbe3b0d0191a958f3822edef8c8311cfeecfb9d9a73d6420d40f04ce33512c488"
        );
    }

    #[test]
    fn ad_drs_salt_is_realm_then_account() {
        assert_eq!(ad_drs_salt("cumo.test", "Analyst"), "CUMO.TESTAnalyst");
        assert_eq!(ad_drs_salt("LAB", "root"), "LABroot");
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
