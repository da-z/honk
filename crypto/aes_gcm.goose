// honk: Pure-Goose AES-128-GCM & AES-256-GCM AEAD (FIPS 197 + NIST SP 800-38D + CNSA 2.0).
//
// Zero OpenSSL, zero C crypto FFI. Tag verification is constant-time and guarded by
// zero-axiom AnTT-verified `honk_ct_eq_ok` (`core/honk_core.goose`).

import core.honk_core;

fn aes_sbox(x: u8) -> u8 {
    let sb: u8[256] = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    ];
    return sb[x];
}

fn aes_xtime(a: u8) -> u8 {
    let hi = (a >> 7) & 1;
    return ((a << 1) & 255) ^ (hi * 0x1b);
}

fn aes128_expand(key: const u8[:], rk: u8[:]) {
    let rcon: u8[10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for i in 0..16 { rk[i] = key[i]; }
    for r in 0..10 {
        let prev = r * 16;
        let cur = (r + 1) * 16;
        rk[cur + 0] = rk[prev + 0] ^ aes_sbox(rk[prev + 13]) ^ rcon[r];
        rk[cur + 1] = rk[prev + 1] ^ aes_sbox(rk[prev + 14]);
        rk[cur + 2] = rk[prev + 2] ^ aes_sbox(rk[prev + 15]);
        rk[cur + 3] = rk[prev + 3] ^ aes_sbox(rk[prev + 12]);
        for j in 4..16 {
            rk[cur + j] = rk[prev + j] ^ rk[cur + j - 4];
        }
    }
}

fn aes256_expand(key: const u8[:], rk: u8[:]) {
    let rcon: u8[7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    for i in 0..32 { rk[i] = key[i]; }
    // Generate words 8..59 (240 bytes = 15 round keys of 16 bytes for 14-round AES-256)
    var rci: i64 = 0;
    for w in 8..60 {
        let off = w * 4;
        let prev = (w - 1) * 4;
        let prev8 = (w - 8) * 4;
        var t0 = rk[prev + 0];
        var t1 = rk[prev + 1];
        var t2 = rk[prev + 2];
        var t3 = rk[prev + 3];
        if (w % 8) == 0 {
            let r0 = aes_sbox(t1) ^ rcon[rci];
            let r1 = aes_sbox(t2);
            let r2 = aes_sbox(t3);
            let r3 = aes_sbox(t0);
            t0 = r0; t1 = r1; t2 = r2; t3 = r3;
            rci = rci + 1;
        } else if (w % 8) == 4 {
            t0 = aes_sbox(t0);
            t1 = aes_sbox(t1);
            t2 = aes_sbox(t2);
            t3 = aes_sbox(t3);
        }
        rk[off + 0] = rk[prev8 + 0] ^ t0;
        rk[off + 1] = rk[prev8 + 1] ^ t1;
        rk[off + 2] = rk[prev8 + 2] ^ t2;
        rk[off + 3] = rk[prev8 + 3] ^ t3;
    }
}

fn aes_encrypt_block_nr(rk: const u8[:], nr: i64, inp: const u8[:], out: u8[:]) {
    var s: u8[16] = [0; 16];
    for i in 0..16 { s[i] = inp[i] ^ rk[i]; }
    for round in 1..(nr + 1) {
        // SubBytes + ShiftRows
        var t: u8[16] = [0; 16];
        t[0]  = aes_sbox(s[0]);  t[1]  = aes_sbox(s[5]);  t[2]  = aes_sbox(s[10]); t[3]  = aes_sbox(s[15]);
        t[4]  = aes_sbox(s[4]);  t[5]  = aes_sbox(s[9]);  t[6]  = aes_sbox(s[14]); t[7]  = aes_sbox(s[3]);
        t[8]  = aes_sbox(s[8]);  t[9]  = aes_sbox(s[13]); t[10] = aes_sbox(s[2]);  t[11] = aes_sbox(s[7]);
        t[12] = aes_sbox(s[12]); t[13] = aes_sbox(s[1]);  t[14] = aes_sbox(s[6]);  t[15] = aes_sbox(s[11]);

        if round < nr {
            // MixColumns
            for c in 0..4 {
                let b = c * 4;
                let a0 = t[b]; let a1 = t[b + 1]; let a2 = t[b + 2]; let a3 = t[b + 3];
                let x = a0 ^ a1 ^ a2 ^ a3;
                s[b + 0] = a0 ^ x ^ aes_xtime(a0 ^ a1);
                s[b + 1] = a1 ^ x ^ aes_xtime(a1 ^ a2);
                s[b + 2] = a2 ^ x ^ aes_xtime(a2 ^ a3);
                s[b + 3] = a3 ^ x ^ aes_xtime(a3 ^ a0);
            }
        } else {
            for i in 0..16 { s[i] = t[i]; }
        }
        let roff = round * 16;
        for i in 0..16 { s[i] = s[i] ^ rk[roff + i]; }
    }
    for i in 0..16 { out[i] = s[i]; }
}

fn aes128_encrypt_block(rk: const u8[:], inp: const u8[:], out: u8[:]) {
    aes_encrypt_block_nr(rk, 10, inp, out);
}

fn gcm_ld_u64_be(b: const u8[:], off: i64) -> u64 {
    var v: u64 = 0;
    for i in 0..8 { v = (v << 8) | (b[off + i] as u64); }
    return v;
}

fn gcm_st_u64_be(b: u8[:], off: i64, v: u64) {
    for i in 0..8 { b[off + 7 - i] = ((v >> ((i * 8) as u64)) & 255) as u8; }
}

// Constant-time GF(2^128) multiplication (NIST SP 800-38D §6.3, R = 0xE1 << 120).
fn ghash_mul(x: u8[:], h: const u8[:]) {
    var z_hi: u64 = 0; var z_lo: u64 = 0;
    var v_hi = gcm_ld_u64_be(h, 0);
    var v_lo = gcm_ld_u64_be(h, 8);
    let x_hi = gcm_ld_u64_be(x, 0);
    let x_lo = gcm_ld_u64_be(x, 8);

    for i in 0..128 {
        let bit: u64 = if i < 64 {
            (x_hi >> ((63 - i) as u64)) & 1
        } else {
            (x_lo >> ((127 - i) as u64)) & 1
        };
        let bmask = 0 - bit;
        z_hi = z_hi ^ (v_hi & bmask);
        z_lo = z_lo ^ (v_lo & bmask);

        let lsb = v_lo & 1;
        let rmask = 0 - lsb;
        v_lo = (v_lo >> 1) | ((v_hi & 1) << 63);
        v_hi = (v_hi >> 1) ^ (0xE100000000000000 & rmask);
    }
    gcm_st_u64_be(x, 0, z_hi);
    gcm_st_u64_be(x, 8, z_lo);
}

fn ghash_update(acc: u8[:], h: const u8[:], data: const u8[:], dlen: i64) {
    var off: i64 = 0;
    while off < dlen {
        let take = if dlen - off < 16 { dlen - off } else { 16 };
        for i in 0..take { acc[i] = acc[i] ^ data[off + i]; }
        ghash_mul(acc, h);
        off = off + take;
    }
}

fn gcm_gctr_nr(rk: const u8[:], nr: i64, iv: const u8[:], inp: const u8[:], out: u8[:], n: i64) {
    var cb: u8[16] = [0; 16];
    for i in 0..12 { cb[i] = iv[i]; }
    var ctr: u32 = 2; // J0 has ctr=1; encryption starts at inc32(J0) = 2
    var ks: u8[16] = [0; 16];
    var off: i64 = 0;
    while off < n {
        cb[12] = ((ctr >> 24) & 255) as u8;
        cb[13] = ((ctr >> 16) & 255) as u8;
        cb[14] = ((ctr >> 8) & 255) as u8;
        cb[15] = (ctr & 255) as u8;
        aes_encrypt_block_nr(rk, nr, cb, ks);
        let take = if n - off < 16 { n - off } else { 16 };
        for i in 0..take { out[off + i] = inp[off + i] ^ ks[i]; }
        off = off + take;
        ctr = ctr + 1;
    }
}

fn gcm_compute_tag_nr(rk: const u8[:], nr: i64, iv: const u8[:], aad: const u8[:], ct: const u8[:], ct_len: i64, tag: u8[:]) {
    var zero16: u8[16] = [0; 16];
    var H: u8[16] = [0; 16];
    aes_encrypt_block_nr(rk, nr, zero16, H);

    var acc: u8[16] = [0; 16];
    ghash_update(acc, H, aad, aad.len);
    ghash_update(acc, H, ct, ct_len);

    var lenblk: u8[16] = [0; 16];
    gcm_st_u64_be(lenblk, 0, (aad.len as u64) * 8);
    gcm_st_u64_be(lenblk, 8, (ct_len as u64) * 8);
    for i in 0..16 { acc[i] = acc[i] ^ lenblk[i]; }
    ghash_mul(acc, H);

    var j0: u8[16] = [0; 16];
    for i in 0..12 { j0[i] = iv[i]; }
    j0[15] = 1;
    var s0: u8[16] = [0; 16];
    aes_encrypt_block_nr(rk, nr, j0, s0);
    for i in 0..16 { tag[i] = acc[i] ^ s0[i]; }
}

fn honk_aes128_gcm_seal(
    key: const u8[:], iv: const u8[:], aad: const u8[:],
    pt: const u8[:], ct: u8[:], tag: u8[:]
) {
    var rk: u8[176] = [0; 176];
    aes128_expand(key, rk);
    gcm_gctr_nr(rk, 10, iv, pt, ct, pt.len);
    gcm_compute_tag_nr(rk, 10, iv, aad, ct, pt.len, tag);
}

fn honk_aes128_gcm_open(
    key: const u8[:], iv: const u8[:], aad: const u8[:],
    ct: const u8[:], ct_len: i64, tag: const u8[:], pt: u8[:]
) -> bool {
    var rk: u8[176] = [0; 176];
    aes128_expand(key, rk);
    var expect: u8[16] = [0; 16];
    gcm_compute_tag_nr(rk, 10, iv, aad, ct, ct_len, expect);
    var diff: i32 = 0;
    for i in 0..16 {
        diff = diff | (expect[i] ^ tag[i]);
    }
    if !honk_ct_eq_ok(diff) { return false; }
    gcm_gctr_nr(rk, 10, iv, ct, pt, ct_len);
    return true;
}

fn honk_aes256_gcm_seal(
    key: const u8[:], iv: const u8[:], aad: const u8[:],
    pt: const u8[:], ct: u8[:], tag: u8[:]
) {
    var rk: u8[240] = [0; 240];
    aes256_expand(key, rk);
    gcm_gctr_nr(rk, 14, iv, pt, ct, pt.len);
    gcm_compute_tag_nr(rk, 14, iv, aad, ct, pt.len, tag);
}

fn honk_aes256_gcm_open(
    key: const u8[:], iv: const u8[:], aad: const u8[:],
    ct: const u8[:], ct_len: i64, tag: const u8[:], pt: u8[:]
) -> bool {
    var rk: u8[240] = [0; 240];
    aes256_expand(key, rk);
    var expect: u8[16] = [0; 16];
    gcm_compute_tag_nr(rk, 14, iv, aad, ct, ct_len, expect);
    var diff: i32 = 0;
    for i in 0..16 {
        diff = diff | (expect[i] ^ tag[i]);
    }
    if !honk_ct_eq_ok(diff) { return false; }
    gcm_gctr_nr(rk, 14, iv, ct, pt, ct_len);
    return true;
}
