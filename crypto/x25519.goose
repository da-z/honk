// honk: Pure-Goose X25519 Elliptic-Curve Diffie-Hellman (RFC 7748) & GF(2^255 - 19) Field Arithmetic.
//
// Constant-time 16x16-bit signed-limb (`i64[16]`) field arithmetic (overflow-free, branchless cswap,
// zero secret-dependent memory accesses), guarded by AnTT-verified `honk_x25519_clamp_ok`.

import core.honk_core;

fn fe_zero(o: i64[:]) { for i in 0..16 { o[i] = 0; } }
fn fe_one(o: i64[:])  { o[0] = 1; for i in 1..16 { o[i] = 0; } }
fn fe_copy(o: i64[:], a: const i64[:]) { for i in 0..16 { o[i] = a[i]; } }

fn fe_add(o: i64[:], a: const i64[:], b: const i64[:]) {
    for i in 0..16 { o[i] = a[i] + b[i]; }
}

fn fe_sub(o: i64[:], a: const i64[:], b: const i64[:]) {
    for i in 0..16 { o[i] = a[i] - b[i]; }
}

fn fe_carry(o: i64[:]) {
    for i in 0..16 {
        o[i] = o[i] + 65536;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] = o[i + 1] + (c - 1);
        } else {
            o[0] = o[0] + 38 * (c - 1);
        }
        o[i] = o[i] - (c << 16);
    }
}

fn fe_cswap(p: i64[:], q: i64[:], b: i64) {
    let c = 0 - (b & 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] = p[i] ^ t;
        q[i] = q[i] ^ t;
    }
}

fn fe_mul(o: i64[:], a: const i64[:], b: const i64[:]) {
    var t: i64[31] = [0; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] = t[i + j] + a[i] * b[j];
        }
    }
    for i in 0..15 { t[i] = t[i] + 38 * t[i + 16]; }
    for i in 0..16 { o[i] = t[i]; }
    fe_carry(o);
    fe_carry(o);
}

fn fe_sq(o: i64[:], a: const i64[:]) {
    fe_mul(o, a, a);
}

fn fe_from_bytes(o: i64[:], s: const u8[:]) {
    for i in 0..16 {
        o[i] = (s[2 * i] as i64) | ((s[2 * i + 1] as i64) << 8);
    }
    o[15] = o[15] & 0x7fff;
}

fn fe_to_bytes(o: u8[:], n: const i64[:]) {
    var t: i64[16] = [0; 16];
    var m: i64[16] = [0; 16];
    for i in 0..16 { t[i] = n[i]; }
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] = m[i - 1] & 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] = m[14] & 0xffff;
        fe_cswap(t, m, 1 - b);
    }
    for i in 0..16 {
        o[2 * i]     = (t[i] & 255) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 255) as u8;
    }
}

// Compute a^(p-2) mod p = a^(-1) mod (2^255 - 19).
fn fe_inv(o: i64[:], i_in: const i64[:]) {
    var c: i64[16] = [0; 16];
    fe_copy(c, i_in);
    var a: i64 = 253;
    while a >= 0 {
        fe_sq(c, c);
        if a != 2 && a != 4 { fe_mul(c, c, i_in); }
        a = a - 1;
    }
    fe_copy(o, c);
}

// Compute a^((p-5)/8) mod p = a^(2^252 - 3) (used by Ed25519 point decompression).
fn fe_pow2523(o: i64[:], i_in: const i64[:]) {
    var c: i64[16] = [0; 16];
    fe_copy(c, i_in);
    var a: i64 = 250;
    while a >= 0 {
        fe_sq(c, c);
        if a != 1 { fe_mul(c, c, i_in); }
        a = a - 1;
    }
    fe_copy(o, c);
}

// RFC 7748 X25519 scalar multiplication: out = k * u on Curve25519.
fn honk_x25519(out: u8[:], k: const u8[:], u: const u8[:]) -> bool {
    var z: u8[32] = [0; 32];
    for i in 0..32 { z[i] = k[i]; }
    z[0]  = z[0] & 248;
    z[31] = (z[31] & 127) | 64;
    if !honk_x25519_clamp_ok(z[0], z[31]) { return false; }

    var x: i64[16] = [0; 16];
    fe_from_bytes(x, u);

    var a: i64[16] = [0; 16]; fe_one(a);
    var b: i64[16] = [0; 16]; fe_copy(b, x);
    var c: i64[16] = [0; 16]; fe_zero(c);
    var d: i64[16] = [0; 16]; fe_one(d);
    var e: i64[16] = [0; 16];
    var f: i64[16] = [0; 16];
    var a24: i64[16] = [0; 16];
    a24[0] = 0xdb41; a24[1] = 1; // 121665 = (486662 - 2) / 4

    var bit_idx: i64 = 254;
    while bit_idx >= 0 {
        let r = ((z[bit_idx >> 3] >> ((bit_idx & 7) as u8)) & 1) as i64;
        fe_cswap(a, b, r);
        fe_cswap(c, d, r);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_add(c, b, d);
        fe_sub(b, b, d);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_sq(b, a);
        fe_sub(c, d, f);
        fe_mul(a, c, a24);
        fe_add(a, a, d);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e);
        fe_cswap(a, b, r);
        fe_cswap(c, d, r);
        bit_idx = bit_idx - 1;
    }
    fe_inv(c, c);
    fe_mul(a, a, c);
    fe_to_bytes(out, a);
    // RFC 7748 §6.1 / RFC 8446 §7.4.2: reject all-zero shared secret (low-order peer point)
    var nz: u32 = 0;
    for i in 0..32 { nz = nz | out[i]; }
    return nz != 0;
}

// Derive X25519 public key from 32-byte private scalar (basepoint u = 9).
fn honk_x25519_public(pk: u8[:], sk: const u8[:]) -> bool {
    var base: u8[32] = [0; 32];
    base[0] = 9;
    return honk_x25519(pk, sk, base);
}
