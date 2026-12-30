// honk: Pure-Goose SHA-512 (FIPS 180-4) & Ed25519 Digital Signatures (RFC 8032).
//
// Zero OpenSSL, zero C crypto FFI. Reuses constant-time GF(2^255 - 19) field arithmetic
// from `x25519.goose` and guards scalar clamping & final tag verification with zero-axiom
// AnTT-verified `honk_x25519_clamp_ok` and `honk_ct_eq_ok`.

import x25519;
import honk_core from "../core";

fn sha512_rotr(x: u64, n: u64) -> u64 {
    return (x >> n) | (x << (64 - n));
}

fn sha512_ld_u64_be(b: const u8[:], off: i64) -> u64 {
    var v: u64 = 0;
    for i in 0..8 { v = (v << 8) | (b[off + i] as u64); }
    return v;
}

fn sha512_st_u64_be(b: u8[:], off: i64, v: u64) {
    for i in 0..8 { b[off + 7 - i] = ((v >> ((i * 8) as u64)) & 255) as u8; }
}

fn sha512_compress(h: u64[:], blk: const u8[:], boff: i64) {
    let K: u64[80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
    ];
    var w: u64[80] = [0; 80];
    for i in 0..16 { w[i] = sha512_ld_u64_be(blk, boff + i * 8); }
    for i in 16..80 {
        let s0 = sha512_rotr(w[i - 15], 1) ^ sha512_rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
        let s1 = sha512_rotr(w[i - 2], 19) ^ sha512_rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hv = h[7];
    for i in 0..80 {
        let S1 = sha512_rotr(e, 14) ^ sha512_rotr(e, 18) ^ sha512_rotr(e, 41);
        let ch = (e & f) ^ ((e ^ 0xFFFFFFFFFFFFFFFF) & g);
        let t1 = hv + S1 + ch + K[i] + w[i];
        let S0 = sha512_rotr(a, 28) ^ sha512_rotr(a, 34) ^ sha512_rotr(a, 39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hv = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] = h[0] + a; h[1] = h[1] + b; h[2] = h[2] + c; h[3] = h[3] + d;
    h[4] = h[4] + e; h[5] = h[5] + f; h[6] = h[6] + g; h[7] = h[7] + hv;
}

fn honk_sha512(msg: const u8[:], out: u8[:]) {
    var h: u64[8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
    ];
    let n = msg.len;
    var off: i64 = 0;
    while off + 128 <= n {
        sha512_compress(h, msg, off);
        off = off + 128;
    }
    var pbuf: u8[256] = [0; 256];
    let rem = n - off;
    for i in 0..rem { pbuf[i] = msg[off + i]; }
    pbuf[rem] = 0x80;
    let total_pad: i64 = if rem < 112 { 128 } else { 256 };
    let bit_len = (n as u64) * 8;
    sha512_st_u64_be(pbuf, total_pad - 8, bit_len);
    sha512_compress(h, pbuf, 0);
    if total_pad == 256 { sha512_compress(h, pbuf, 128); }
    for i in 0..8 { sha512_st_u64_be(out, i * 8, h[i]); }
}

// ---- Ed25519 Curve Constants & Extended Point Arithmetic ----

fn ed_const_D(o: i64[:]) {
    let v: i64[16] = [
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
    ];
    for i in 0..16 { o[i] = v[i]; }
}

fn ed_const_D2(o: i64[:]) {
    let v: i64[16] = [
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
    ];
    for i in 0..16 { o[i] = v[i]; }
}

fn ed_const_I(o: i64[:]) {
    let v: i64[16] = [
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
    ];
    for i in 0..16 { o[i] = v[i]; }
}

fn ed_const_BX(o: i64[:]) {
    let v: i64[16] = [
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
    ];
    for i in 0..16 { o[i] = v[i]; }
}

fn ed_const_BY(o: i64[:]) {
    let v: i64[16] = [
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
    ];
    for i in 0..16 { o[i] = v[i]; }
}

// Extended point stored as 4 consecutive 16-limb field elements: X=0..16, Y=16..32, Z=32..48, T=48..64.
fn ed_pt_cswap(p: i64[:], q: i64[:], b: i64) {
    fe_cswap(p[0..16],  q[0..16],  b);
    fe_cswap(p[16..32], q[16..32], b);
    fe_cswap(p[32..48], q[32..48], b);
    fe_cswap(p[48..64], q[48..64], b);
}

fn ed_add(p: i64[:], q: const i64[:]) {
    var a: i64[16] = [0; 16]; var b: i64[16] = [0; 16];
    var c: i64[16] = [0; 16]; var d: i64[16] = [0; 16];
    var e: i64[16] = [0; 16]; var f: i64[16] = [0; 16];
    var g: i64[16] = [0; 16]; var h: i64[16] = [0; 16];
    var t: i64[16] = [0; 16]; var d2: i64[16] = [0; 16];
    ed_const_D2(d2);

    fe_sub(a, p[16..32], p[0..16]);
    fe_sub(t, q[16..32], q[0..16]);
    fe_mul(a, a, t);
    fe_add(b, p[0..16], p[16..32]);
    fe_add(t, q[0..16], q[16..32]);
    fe_mul(b, b, t);
    fe_mul(c, p[48..64], q[48..64]);
    fe_mul(c, c, d2);
    fe_mul(d, p[32..48], q[32..48]);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);

    fe_mul(p[0..16],  e, f);
    fe_mul(p[16..32], h, g);
    fe_mul(p[32..48], g, f);
    fe_mul(p[48..64], e, h);
}

fn ed_scalarmult(p: i64[:], q_in: const i64[:], s: const u8[:]) {
    var q: i64[64] = [0; 64];
    for i in 0..64 { q[i] = q_in[i]; }
    fe_zero(p[0..16]); fe_one(p[16..32]); fe_one(p[32..48]); fe_zero(p[48..64]);
    var bit_idx: i64 = 255;
    while bit_idx >= 0 {
        let b = ((s[bit_idx >> 3] >> ((bit_idx & 7) as u8)) & 1) as i64;
        ed_pt_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_pt_cswap(p, q, b);
        bit_idx = bit_idx - 1;
    }
}

fn ed_scalarbase(p: i64[:], s: const u8[:]) {
    var q: i64[64] = [0; 64];
    ed_const_BX(q[0..16]);
    ed_const_BY(q[16..32]);
    fe_one(q[32..48]);
    fe_mul(q[48..64], q[0..16], q[16..32]);
    ed_scalarmult(p, q, s);
}

fn ed_par25519(a: const i64[:]) -> u8 {
    var d: u8[32] = [0; 32];
    fe_to_bytes(d, a);
    return d[0] & 1;
}

fn ed_pack(r: u8[:], p: const i64[:]) {
    var tx: i64[16] = [0; 16]; var ty: i64[16] = [0; 16]; var zi: i64[16] = [0; 16];
    fe_inv(zi, p[32..48]);
    fe_mul(tx, p[0..16], zi);
    fe_mul(ty, p[16..32], zi);
    fe_to_bytes(r, ty);
    r[31] = r[31] ^ (ed_par25519(tx) << 7);
}

fn ed_neq25519(a: const i64[:], b: const i64[:]) -> bool {
    var c: u8[32] = [0; 32]; var d: u8[32] = [0; 32];
    fe_to_bytes(c, a);
    fe_to_bytes(d, b);
    var diff: i32 = 0;
    for i in 0..32 { diff = diff | (c[i] ^ d[i]); }
    return !honk_ct_eq_ok(diff);
}

fn ed_unpackneg(r: i64[:], p: const u8[:]) -> bool {
    var t: i64[16] = [0; 16]; var chk: i64[16] = [0; 16]; var num: i64[16] = [0; 16];
    var den: i64[16] = [0; 16]; var den2: i64[16] = [0; 16]; var den4: i64[16] = [0; 16];
    var den6: i64[16] = [0; 16]; var gf1: i64[16] = [0; 16]; var gf0: i64[16] = [0; 16];
    var d_c: i64[16] = [0; 16]; var i_c: i64[16] = [0; 16];
    fe_one(gf1); fe_zero(gf0); ed_const_D(d_c); ed_const_I(i_c);

    fe_one(r[32..48]);
    fe_from_bytes(r[16..32], p);
    fe_sq(num, r[16..32]);
    fe_mul(den, num, d_c);
    fe_sub(num, num, r[32..48]);
    fe_add(den, r[32..48], den);

    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);

    fe_pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(r[0..16], t, den);

    fe_sq(chk, r[0..16]);
    fe_mul(chk, chk, den);
    if ed_neq25519(chk, num) {
        fe_mul(r[0..16], r[0..16], i_c);
    }
    fe_sq(chk, r[0..16]);
    fe_mul(chk, chk, den);
    if ed_neq25519(chk, num) {
        return false;
    }
    if ed_par25519(r[0..16]) == (p[31] >> 7) {
        fe_sub(r[0..16], gf0, r[0..16]);
    }
    fe_mul(r[48..64], r[0..16], r[16..32]);
    return true;
}

// Reduce 64-byte little-endian integer `x` modulo group order L = 2^252 + 27742317777372353535851937790883648493.
fn ed_modL(r: u8[:], x: i64[:]) {
    let L: i64[32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
    ];
    var i: i64 = 63;
    while i >= 32 {
        var carry: i64 = 0;
        let lim = i - 12;
        for j in (i - 32)..lim {
            x[j] = x[j] + carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] = x[j] - (carry << 8);
        }
        x[lim] = x[lim] + carry;
        x[i] = 0;
        i = i - 1;
    }
    var carry: i64 = 0;
    for j in 0..32 {
        x[j] = x[j] + carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] = x[j] & 255;
    }
    for j in 0..32 { x[j] = x[j] - carry * L[j]; }
    for j in 0..32 {
        x[j + 1] = x[j + 1] + (x[j] >> 8);
        r[j] = (x[j] & 255) as u8;
    }
}

fn ed_reduce(r: u8[:]) {
    var x: i64[64] = [0; 64];
    for i in 0..64 { x[i] = r[i] as i64; }
    for i in 0..64 { r[i] = 0; }
    ed_modL(r, x);
}

// ---- Public Ed25519 API (RFC 8032) ----

fn honk_ed25519_keygen(seed: const u8[:], pk: u8[:]) -> bool {
    var d: u8[64] = [0; 64];
    honk_sha512(seed[0..32], d);
    d[0]  = d[0] & 248;
    d[31] = (d[31] & 127) | 64;
    if !honk_x25519_clamp_ok(d[0], d[31]) { return false; }
    var p: i64[64] = [0; 64];
    ed_scalarbase(p, d);
    ed_pack(pk, p);
    return true;
}

fn honk_ed25519_sign(seed: const u8[:], pk: const u8[:], msg: const u8[:], sig: u8[:]) -> bool {
    var d: u8[64] = [0; 64];
    honk_sha512(seed[0..32], d);
    d[0]  = d[0] & 248;
    d[31] = (d[31] & 127) | 64;
    if !honk_x25519_clamp_ok(d[0], d[31]) { return false; }

    // r = SHA-512(d[32..64] || msg) mod L
    var buf: u8[>..] = [];
    buf.resize(32 + msg.len, 0);
    for i in 0..32 { buf[i] = d[32 + i]; }
    for i in 0..msg.len { buf[32 + i] = msg[i]; }
    var r_hash: u8[64] = [0; 64];
    honk_sha512(buf, r_hash);
    ed_reduce(r_hash);

    var R_pt: i64[64] = [0; 64];
    ed_scalarbase(R_pt, r_hash);
    ed_pack(sig[0..32], R_pt);

    // k = SHA-512(R || pk || msg) mod L
    var hbuf: u8[>..] = [];
    hbuf.resize(64 + msg.len, 0);
    for i in 0..32 { hbuf[i] = sig[i]; }
    for i in 0..32 { hbuf[32 + i] = pk[i]; }
    for i in 0..msg.len { hbuf[64 + i] = msg[i]; }
    var hram: u8[64] = [0; 64];
    honk_sha512(hbuf, hram);
    ed_reduce(hram);

    // S = (r + k * a) mod L
    var x: i64[64] = [0; 64];
    for i in 0..32 { x[i] = r_hash[i] as i64; }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] = x[i + j] + (hram[i] as i64) * (d[j] as i64);
        }
    }
    ed_modL(sig[32..64], x);
    return true;
}

fn honk_ed25519_verify(pk: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    var q: i64[64] = [0; 64];
    if !ed_unpackneg(q, pk) { return false; }

    var hbuf: u8[>..] = [];
    hbuf.resize(64 + msg.len, 0);
    for i in 0..32 { hbuf[i] = sig[i]; }
    for i in 0..32 { hbuf[32 + i] = pk[i]; }
    for i in 0..msg.len { hbuf[64 + i] = msg[i]; }
    var h: u8[64] = [0; 64];
    honk_sha512(hbuf, h);
    ed_reduce(h);

    var p: i64[64] = [0; 64];
    var sB: i64[64] = [0; 64];
    ed_scalarmult(p, q, h);
    ed_scalarbase(sB, sig[32..64]);
    ed_add(p, sB);

    var t: u8[32] = [0; 32];
    ed_pack(t, p);
    var diff: i32 = 0;
    for i in 0..32 { diff = diff | (t[i] ^ sig[i]); }
    return honk_ct_eq_ok(diff);
}
