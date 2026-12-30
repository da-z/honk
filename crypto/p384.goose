// honk: Pure-Goose NIST P-384 (secp384r1) ECDHE & ECDSA-SHA384 (CNSA 1.0 / FIPS 186-5).
//
// Zero OpenSSL, zero C crypto FFI. Uses 12-limb base-2^32 Montgomery arithmetic (CIOS)
// for both prime field mod p and group order mod n, with Jacobian projective point math.

import crypto.sha384;
import core.honk_core;

const P384_P0P: u64 = 0x00000001;
const P384_N0P: u64 = 0xe88fdc45;
const P384_P: u32[12] = [0xffffffff, 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
const P384_P_M2: u32[12] = [0xfffffffd, 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
const P384_R_P: u32[12] = [0x00000001, 0xffffffff, 0xffffffff, 0x00000000, 0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000];
const P384_R2_P: u32[12] = [0x00000001, 0xfffffffe, 0x00000000, 0x00000002, 0x00000000, 0xfffffffe, 0x00000000, 0x00000002, 0x00000001, 0x00000000, 0x00000000, 0x00000000];
const P384_N: u32[12] = [0xccc52973, 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
const P384_N_M2: u32[12] = [0xccc52971, 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
const P384_R_N: u32[12] = [0x333ad68d, 0x1313e695, 0xb74f5885, 0xa7e5f24d, 0x0bc8d220, 0x389cb27e, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000];
const P384_R2_N: u32[12] = [0x19b409a9, 0x2d319b24, 0xdf1aa419, 0xff3d81e5, 0xfcb82947, 0xbc3e483a, 0x4aab1cc5, 0xd40d4917, 0x28266895, 0x3fb05b7a, 0x2b39bf21, 0x0c84ee01];
const P384_B: u32[12] = [0xd3ec2aef, 0x2a85c8ed, 0x8a2ed19d, 0xc656398d, 0x5013875a, 0x0314088f, 0xfe814112, 0x181d9c6e, 0xe3f82d19, 0x988e056b, 0xe23ee7e4, 0xb3312fa7];
const P384_GX: u32[12] = [0x72760ab7, 0x3a545e38, 0xbf55296c, 0x5502f25d, 0x82542a38, 0x59f741e0, 0x8ba79b98, 0x6e1d3b62, 0xf320ad74, 0x8eb1c71e, 0xbe8b0537, 0xaa87ca22];
const P384_GY: u32[12] = [0x90ea0e5f, 0x7a431d7c, 0x1d7e819d, 0x0a60b1ce, 0xb5f0b8c0, 0xe9da3113, 0x289a147c, 0xf8f41dbd, 0x9292dc29, 0x5d9e98bf, 0x96262c6f, 0x3617de4a];

// ---- 384-bit limb helpers ----

fn p384_is_zero(a: const u32[:]) -> bool {
    var acc: u32 = 0;
    for i in 0..12 { acc = acc | a[i]; }
    return acc == 0;
}

fn p384_cmp(a: const u32[:], b: const u32[:]) -> i32 {
    for k in 0..12 {
        let i = 11 - k;
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
    }
    return 0;
}

fn p384_copy(dst: u32[:], src: const u32[:]) {
    for i in 0..12 { dst[i] = src[i]; }
}

fn p384_cmov(dst: u32[:], src: const u32[:], cond: u32) {
    let mask: u32 = 0 - cond; // 0xFFFFFFFF if cond==1 else 0
    for i in 0..12 {
        dst[i] = (dst[i] & (~mask)) | (src[i] & mask);
    }
}

fn p384_from_be(out: u32[:], b: const u8[:], off: i64) {
    for i in 0..12 {
        let bo = off + (11 - i) * 4;
        out[i] = ((b[bo] as u32) << 24) | ((b[bo + 1] as u32) << 16)
               | ((b[bo + 2] as u32) << 8) | (b[bo + 3] as u32);
    }
}

fn p384_to_be(out: u8[:], off: i64, a: const u32[:]) {
    for i in 0..12 {
        let bo = off + (11 - i) * 4;
        let w = a[i];
        out[bo]     = ((w >> 24) & 255) as u8;
        out[bo + 1] = ((w >> 16) & 255) as u8;
        out[bo + 2] = ((w >> 8) & 255) as u8;
        out[bo + 3] = (w & 255) as u8;
    }
}

// Generic constant-time modular addition: out = (a + b) mod m
fn p384_mod_add(out: u32[:], a: const u32[:], b: const u32[:], m: const u32[:]) {
    var s: u32[12] = [0; 12];
    var c: u64 = 0;
    for i in 0..12 {
        let t: u64 = (a[i] as u64) + (b[i] as u64) + c;
        s[i] = (t & 0xffffffff) as u32;
        c = t >> 32;
    }
    var d: u32[12] = [0; 12];
    var br: u64 = 0;
    for i in 0..12 {
        let t: u64 = (s[i] as u64) - (m[i] as u64) - br;
        d[i] = (t & 0xffffffff) as u32;
        br = (t >> 63) & 1;
    }
    // Use d if c == 1 or br == 0 (i.e. s >= m)
    let use_d: u32 = ((c | (1 - br)) & 1) as u32;
    p384_copy(out, s);
    p384_cmov(out, d, use_d);
}

// Generic constant-time modular subtraction: out = (a - b) mod m
fn p384_mod_sub(out: u32[:], a: const u32[:], b: const u32[:], m: const u32[:]) {
    var d: u32[12] = [0; 12];
    var br: u64 = 0;
    for i in 0..12 {
        let t: u64 = (a[i] as u64) - (b[i] as u64) - br;
        d[i] = (t & 0xffffffff) as u32;
        br = (t >> 63) & 1;
    }
    var s: u32[12] = [0; 12];
    var c: u64 = 0;
    for i in 0..12 {
        let t: u64 = (d[i] as u64) + (m[i] as u64) + c;
        s[i] = (t & 0xffffffff) as u32;
        c = t >> 32;
    }
    p384_copy(out, d);
    p384_cmov(out, s, (br & 1) as u32);
}

// Generic constant-time CIOS Montgomery multiplication: out = a * b * R^-1 mod m
fn p384_mont_mul(out: u32[:], a: const u32[:], b: const u32[:], m: const u32[:], m0p: u64) {
    var t: u32[14] = [0; 14];
    for i in 0..12 {
        let ai: u64 = a[i] as u64;
        var c: u64 = 0;
        for j in 0..12 {
            let v: u64 = (t[j] as u64) + ai * (b[j] as u64) + c;
            t[j] = (v & 0xffffffff) as u32;
            c = v >> 32;
        }
        let v12: u64 = (t[12] as u64) + c;
        t[12] = (v12 & 0xffffffff) as u32;
        t[13] = (v12 >> 32) as u32;

        let u: u64 = ((t[0] as u64) * m0p) & 0xffffffff;
        let v0: u64 = (t[0] as u64) + u * (m[0] as u64);
        c = v0 >> 32;
        for j in 1..12 {
            let v: u64 = (t[j] as u64) + u * (m[j] as u64) + c;
            t[j - 1] = (v & 0xffffffff) as u32;
            c = v >> 32;
        }
        let vn: u64 = (t[12] as u64) + c;
        t[11] = (vn & 0xffffffff) as u32;
        t[12] = ((t[13] as u64) + (vn >> 32)) as u32;
        t[13] = 0;
    }
    // Conditional subtract m if t[12] != 0 or t[0..12] >= m
    var d: u32[12] = [0; 12];
    var br: u64 = 0;
    for i in 0..12 {
        let v: u64 = (t[i] as u64) - (m[i] as u64) - br;
        d[i] = (v & 0xffffffff) as u32;
        br = (v >> 63) & 1;
    }
    let use_d: u32 = (((t[12] as u64) | (1 - br)) & 1) as u32;
    for i in 0..12 { out[i] = t[i]; }
    p384_cmov(out, d, use_d);
}

// Generic constant-time modular exponentiation in Montgomery form: out = base_m^exp mod m
fn p384_mont_pow(out: u32[:], base_m: const u32[:], exp: const u32[:], m: const u32[:], m0p: u64, one_m: const u32[:]) {
    var acc: u32[12] = [0; 12];
    p384_copy(acc, one_m);
    var tmp: u32[12] = [0; 12];
    for k in 0..384 {
        let bit_idx = 383 - k;
        let w = exp[bit_idx >> 5];
        let bit: u32 = (w >> ((bit_idx & 31) as u32)) & 1;
        p384_mont_mul(acc, acc, acc, m, m0p);
        p384_mont_mul(tmp, acc, base_m, m, m0p);
        p384_cmov(acc, tmp, bit);
    }
    p384_copy(out, acc);
}

// Field mod p helpers (Montgomery domain)
fn fp_to_mont(out: u32[:], a: const u32[:]) { p384_mont_mul(out, a, P384_R2_P, P384_P, P384_P0P); }
fn fp_from_mont(out: u32[:], a: const u32[:]) {
    let one: u32[12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    p384_mont_mul(out, a, one, P384_P, P384_P0P);
}
fn fp_add(o: u32[:], a: const u32[:], b: const u32[:]) { p384_mod_add(o, a, b, P384_P); }
fn fp_sub(o: u32[:], a: const u32[:], b: const u32[:]) { p384_mod_sub(o, a, b, P384_P); }
fn fp_mul(o: u32[:], a: const u32[:], b: const u32[:]) { p384_mont_mul(o, a, b, P384_P, P384_P0P); }
fn fp_sqr(o: u32[:], a: const u32[:]) { p384_mont_mul(o, a, a, P384_P, P384_P0P); }
fn fp_inv(o: u32[:], a: const u32[:]) { p384_mont_pow(o, a, P384_P_M2, P384_P, P384_P0P, P384_R_P); }

// Scalar mod n helpers (Montgomery domain)
fn fn_to_mont(out: u32[:], a: const u32[:]) { p384_mont_mul(out, a, P384_R2_N, P384_N, P384_N0P); }
fn fn_from_mont(out: u32[:], a: const u32[:]) {
    let one: u32[12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    p384_mont_mul(out, a, one, P384_N, P384_N0P);
}
fn fn_add(o: u32[:], a: const u32[:], b: const u32[:]) { p384_mod_add(o, a, b, P384_N); }
fn fn_mul(o: u32[:], a: const u32[:], b: const u32[:]) { p384_mont_mul(o, a, b, P384_N, P384_N0P); }
fn fn_inv(o: u32[:], a: const u32[:]) { p384_mont_pow(o, a, P384_N_M2, P384_N, P384_N0P, P384_R_N); }

// ---- Jacobian Projective Point Arithmetic (a = -3, Montgomery coordinates) ----

struct P384Jac {
    x: u32[12],
    y: u32[12],
    z: u32[12], // z == 0 represents point at infinity
}

fn p384_jac_inf() -> P384Jac {
    return P384Jac { x: [0; 12], y: P384_R_P, z: [0; 12] };
}

fn p384_jac_double(r: P384Jac&, p: const P384Jac&) {
    if p384_is_zero(p.z) || p384_is_zero(p.y) {
        r.x = [0; 12]; r.y = P384_R_P; r.z = [0; 12];
        return;
    }
    var delta: u32[12] = [0; 12];
    var gamma: u32[12] = [0; 12];
    var beta: u32[12] = [0; 12];
    var alpha: u32[12] = [0; 12];
    var t1: u32[12] = [0; 12];
    var t2: u32[12] = [0; 12];
    var rx: u32[12] = [0; 12];
    var ry: u32[12] = [0; 12];
    var rz: u32[12] = [0; 12];

    fp_sqr(delta, p.z);            // Z^2
    fp_sqr(gamma, p.y);            // Y^2
    fp_mul(beta, p.x, gamma);      // X * Y^2
    // alpha = 3 * (X - delta) * (X + delta)
    fp_sub(t1, p.x, delta);
    fp_add(t2, p.x, delta);
    fp_mul(alpha, t1, t2);
    fp_add(t1, alpha, alpha);
    fp_add(alpha, t1, alpha);
    // rx = alpha^2 - 8*beta
    fp_sqr(rx, alpha);
    fp_add(t1, beta, beta);        // 2*beta
    fp_add(t1, t1, t1);            // 4*beta
    fp_add(t2, t1, t1);            // 8*beta
    fp_sub(rx, rx, t2);
    // rz = (Y + Z)^2 - gamma - delta = 2*Y*Z
    fp_mul(rz, p.y, p.z);
    fp_add(rz, rz, rz);
    // ry = alpha * (4*beta - rx) - 8*gamma^2
    fp_sub(t1, t1, rx);
    fp_mul(ry, alpha, t1);
    fp_sqr(t2, gamma);
    fp_add(t2, t2, t2);
    fp_add(t2, t2, t2);
    fp_add(t2, t2, t2);
    fp_sub(ry, ry, t2);

    p384_copy(r.x, rx);
    p384_copy(r.y, ry);
    p384_copy(r.z, rz);
}

fn p384_jac_add(r: P384Jac&, p: const P384Jac&, q: const P384Jac&) {
    if p384_is_zero(p.z) {
        p384_copy(r.x, q.x); p384_copy(r.y, q.y); p384_copy(r.z, q.z);
        return;
    }
    if p384_is_zero(q.z) {
        p384_copy(r.x, p.x); p384_copy(r.y, p.y); p384_copy(r.z, p.z);
        return;
    }
    var z1z1: u32[12] = [0; 12];
    var z2z2: u32[12] = [0; 12];
    var u1: u32[12] = [0; 12];
    var u2: u32[12] = [0; 12];
    var s1: u32[12] = [0; 12];
    var s2: u32[12] = [0; 12];
    var h: u32[12] = [0; 12];
    var rr: u32[12] = [0; 12];
    var t1: u32[12] = [0; 12];
    var t2: u32[12] = [0; 12];

    fp_sqr(z1z1, p.z);
    fp_sqr(z2z2, q.z);
    fp_mul(u1, p.x, z2z2);
    fp_mul(u2, q.x, z1z1);
    fp_mul(t1, q.z, z2z2);
    fp_mul(s1, p.y, t1);
    fp_mul(t2, p.z, z1z1);
    fp_mul(s2, q.y, t2);

    fp_sub(h, u2, u1);
    fp_sub(rr, s2, s1);
    if p384_is_zero(h) {
        if p384_is_zero(rr) {
            p384_jac_double(r, p);
        } else {
            r.x = [0; 12]; r.y = P384_R_P; r.z = [0; 12];
        }
        return;
    }
    var hh: u32[12] = [0; 12];
    var hhh: u32[12] = [0; 12];
    var v: u32[12] = [0; 12];
    var rx: u32[12] = [0; 12];
    var ry: u32[12] = [0; 12];
    var rz: u32[12] = [0; 12];

    fp_sqr(hh, h);
    fp_mul(hhh, h, hh);
    fp_mul(v, u1, hh);

    fp_sqr(rx, rr);
    fp_sub(rx, rx, hhh);
    fp_sub(rx, rx, v);
    fp_sub(rx, rx, v);

    fp_sub(t1, v, rx);
    fp_mul(ry, rr, t1);
    fp_mul(t2, s1, hhh);
    fp_sub(ry, ry, t2);

    fp_mul(t1, p.z, q.z);
    fp_mul(rz, t1, h);

    p384_copy(r.x, rx);
    p384_copy(r.y, ry);
    p384_copy(r.z, rz);
}

fn p384_jac_cmov(dst: P384Jac&, src: const P384Jac&, cond: u32) {
    p384_cmov(dst.x, src.x, cond);
    p384_cmov(dst.y, src.y, cond);
    p384_cmov(dst.z, src.z, cond);
}

// Constant-time scalar multiplication: out = k * P (k in 12 u32 limbs)
fn p384_scalar_mul(out: P384Jac&, k: const u32[:], pt: const P384Jac&) {
    var acc = p384_jac_inf();
    var tmp = p384_jac_inf();
    for step in 0..384 {
        let bit_idx = 383 - step;
        let bit: u32 = (k[bit_idx >> 5] >> ((bit_idx & 31) as u32)) & 1;
        p384_jac_double(acc, acc);
        p384_jac_add(tmp, acc, pt);
        p384_jac_cmov(acc, tmp, bit);
    }
    p384_copy(out.x, acc.x);
    p384_copy(out.y, acc.y);
    p384_copy(out.z, acc.z);
}

fn p384_gen_jac() -> P384Jac {
    var g = p384_jac_inf();
    fp_to_mont(g.x, P384_GX);
    fp_to_mont(g.y, P384_GY);
    p384_copy(g.z, P384_R_P);
    return g;
}

fn p384_jac_to_affine(x_out: u32[:], y_out: u32[:], p: const P384Jac&) -> bool {
    if p384_is_zero(p.z) { return false; }
    var zinv: u32[12] = [0; 12];
    var zinv2: u32[12] = [0; 12];
    var zinv3: u32[12] = [0; 12];
    var xm: u32[12] = [0; 12];
    var ym: u32[12] = [0; 12];
    fp_inv(zinv, p.z);
    fp_sqr(zinv2, zinv);
    fp_mul(zinv3, zinv2, zinv);
    fp_mul(xm, p.x, zinv2);
    fp_mul(ym, p.y, zinv3);
    fp_from_mont(x_out, xm);
    fp_from_mont(y_out, ym);
    return true;
}

// Validate uncompressed SEC1 point 0x04 || X[48] || Y[48] is on P-384 (AnTT-guarded)
fn p384_parse_point(pt_out: P384Jac&, pk: const u8[:]) -> bool {
    if pk.len != 97 || !honk_p384_point_ok(pk[0], pk.len as i32) { return false; }
    var x: u32[12] = [0; 12];
    var y: u32[12] = [0; 12];
    p384_from_be(x, pk, 1);
    p384_from_be(y, pk, 49);
    if p384_cmp(x, P384_P) >= 0 || p384_cmp(y, P384_P) >= 0 { return false; }

    var xm: u32[12] = [0; 12];
    var ym: u32[12] = [0; 12];
    var bm: u32[12] = [0; 12];
    var lhs: u32[12] = [0; 12];
    var rhs: u32[12] = [0; 12];
    var x3: u32[12] = [0; 12];
    var x2: u32[12] = [0; 12];
    var three_x: u32[12] = [0; 12];
    fp_to_mont(xm, x);
    fp_to_mont(ym, y);
    fp_to_mont(bm, P384_B);
    fp_sqr(lhs, ym);
    fp_sqr(x2, xm);
    fp_mul(x3, x2, xm);
    fp_add(three_x, xm, xm);
    fp_add(three_x, three_x, xm);
    fp_sub(rhs, x3, three_x);
    fp_add(rhs, rhs, bm);
    if p384_cmp(lhs, rhs) != 0 { return false; }

    p384_copy(pt_out.x, xm);
    p384_copy(pt_out.y, ym);
    p384_copy(pt_out.z, P384_R_P);
    return true;
}

// ---- Public ECDHE P-384 API ----

fn honk_p384_public(pk_out: u8[:], sk: const u8[:]) -> bool {
    var k: u32[12] = [0; 12];
    p384_from_be(k, sk, 0);
    if p384_is_zero(k) || p384_cmp(k, P384_N) >= 0 { return false; }
    let g = p384_gen_jac();
    var q = p384_jac_inf();
    p384_scalar_mul(q, k, g);
    var ax: u32[12] = [0; 12];
    var ay: u32[12] = [0; 12];
    if !p384_jac_to_affine(ax, ay, q) { return false; }
    pk_out[0] = 0x04;
    p384_to_be(pk_out, 1, ax);
    p384_to_be(pk_out, 49, ay);
    return true;
}

fn honk_p384_ecdh(ss_out: u8[:], sk: const u8[:], peer_pk: const u8[:]) -> bool {
    var k: u32[12] = [0; 12];
    p384_from_be(k, sk, 0);
    if p384_is_zero(k) || p384_cmp(k, P384_N) >= 0 { return false; }
    var peer = p384_jac_inf();
    if !p384_parse_point(peer, peer_pk) { return false; }
    var shared = p384_jac_inf();
    p384_scalar_mul(shared, k, peer);
    var ax: u32[12] = [0; 12];
    var ay: u32[12] = [0; 12];
    if !p384_jac_to_affine(ax, ay, shared) { return false; }
    p384_to_be(ss_out, 0, ax);
    return true;
}

// ---- ASN.1 DER INTEGER encoding/decoding for ECDSA P-384 ----

fn der_append_uint(out: u8[>..]&, val: const u8[:]) {
    var start: i64 = 0;
    while start < 47 && val[start] == 0 { start = start + 1; }
    let need_pad = (val[start] & 0x80) != 0;
    let ilen: i64 = (48 - start) + (if need_pad { 1 } else { 0 });
    out.push(0x02);
    out.push(ilen as u8);
    if need_pad { out.push(0x00); }
    for i in start..48 { out.push(val[i]); }
}

fn der_parse_uint48(der: const u8[:], pos: i64&, out: u8[:]) -> bool {
    if pos + 2 > der.len || der[pos] != 0x02 { return false; }
    let ilen: i64 = der[pos + 1] as i64;
    pos = pos + 2;
    if ilen <= 0 || ilen > 49 || pos + ilen > der.len { return false; }
    var s = pos;
    var rem = ilen;
    if der[s] == 0x00 {
        if rem == 1 { return false; } // zero not valid for ECDSA r, s
        s = s + 1;
        rem = rem - 1;
    }
    if rem > 48 { return false; }
    for i in 0..48 { out[i] = 0; }
    let zpad = 48 - rem;
    for i in 0..rem { out[zpad + i] = der[s + i]; }
    pos = pos + ilen;
    return true;
}

// ---- Public ECDSA P-384 with SHA-384 API (TLS 1.3 ecdsa_secp384r1_sha384 = 0x0503) ----

fn honk_ecdsa_p384_sign_der(sk: const u8[:], msg: const u8[:], k_rand: const u8[:], sig_der: u8[>..]&) -> bool {
    var d: u32[12] = [0; 12];
    p384_from_be(d, sk, 0);
    if p384_is_zero(d) || p384_cmp(d, P384_N) >= 0 { return false; }

    // Hash message with SHA-384 -> z mod n
    var h: u8[48] = [0; 48];
    tls_sha384(msg, h);
    var z: u32[12] = [0; 12];
    p384_from_be(z, h, 0);
    if p384_cmp(z, P384_N) >= 0 { p384_mod_sub(z, z, P384_N, P384_N); }

    // Nonce k = (k_rand mod (n - 1)) + 1 (or hedge with SHA-384(sk || h || k_rand))
    var hedge_in: u8[144] = [0; 144];
    for i in 0..48 { hedge_in[i] = sk[i]; hedge_in[48 + i] = h[i]; hedge_in[96 + i] = k_rand[i]; }
    var kh: u8[48] = [0; 48];
    tls_sha384(hedge_in, kh);
    var k: u32[12] = [0; 12];
    p384_from_be(k, kh, 0);
    if p384_cmp(k, P384_N) >= 0 { p384_mod_sub(k, k, P384_N, P384_N); }
    if p384_is_zero(k) { k[0] = 1; }

    // R = k * G -> r = R.x mod n
    let g = p384_gen_jac();
    var rpt = p384_jac_inf();
    p384_scalar_mul(rpt, k, g);
    var rx: u32[12] = [0; 12];
    var ry: u32[12] = [0; 12];
    if !p384_jac_to_affine(rx, ry, rpt) { return false; }
    var r: u32[12] = [0; 12];
    p384_copy(r, rx);
    if p384_cmp(r, P384_N) >= 0 { p384_mod_sub(r, r, P384_N, P384_N); }
    if p384_is_zero(r) { return false; }

    // s = k^-1 * (z + r * d) mod n
    var km: u32[12] = [0; 12]; var kinv_m: u32[12] = [0; 12];
    var rm: u32[12] = [0; 12]; var dm: u32[12] = [0; 12]; var zm: u32[12] = [0; 12];
    var rd: u32[12] = [0; 12]; var sum: u32[12] = [0; 12]; var sm: u32[12] = [0; 12];
    var s: u32[12] = [0; 12];
    fn_to_mont(km, k);
    fn_inv(kinv_m, km);
    fn_to_mont(rm, r);
    fn_to_mont(dm, d);
    fn_to_mont(zm, z);
    fn_mul(rd, rm, dm);
    fn_add(sum, zm, rd);
    fn_mul(sm, kinv_m, sum);
    fn_from_mont(s, sm);
    if p384_is_zero(s) { return false; }

    // Encode ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
    var r_be: u8[48] = [0; 48];
    var s_be: u8[48] = [0; 48];
    p384_to_be(r_be, 0, r);
    p384_to_be(s_be, 0, s);
    var body: u8[>..] = [];
    der_append_uint(body, r_be);
    der_append_uint(body, s_be);
    sig_der.resize(0, 0);
    sig_der.push(0x30);
    sig_der.push(body.len as u8);
    for i in 0..body.len { sig_der.push(body[i]); }
    return true;
}

fn honk_ecdsa_p384_verify_der(pk: const u8[:], msg: const u8[:], sig_der: const u8[:]) -> bool {
    var q = p384_jac_inf();
    if !p384_parse_point(q, pk) { return false; }
    if sig_der.len < 8 || sig_der[0] != 0x30 { return false; }
    let seq_len: i64 = sig_der[1] as i64;
    if 2 + seq_len != sig_der.len { return false; }
    var pos: i64 = 2;
    var r_be: u8[48] = [0; 48];
    var s_be: u8[48] = [0; 48];
    if !der_parse_uint48(sig_der, pos, r_be) { return false; }
    if !der_parse_uint48(sig_der, pos, s_be) { return false; }
    if pos != sig_der.len { return false; }

    var r: u32[12] = [0; 12];
    var s: u32[12] = [0; 12];
    p384_from_be(r, r_be, 0);
    p384_from_be(s, s_be, 0);
    if p384_is_zero(r) || p384_cmp(r, P384_N) >= 0 { return false; }
    if p384_is_zero(s) || p384_cmp(s, P384_N) >= 0 { return false; }

    var h: u8[48] = [0; 48];
    tls_sha384(msg, h);
    var z: u32[12] = [0; 12];
    p384_from_be(z, h, 0);
    if p384_cmp(z, P384_N) >= 0 { p384_mod_sub(z, z, P384_N, P384_N); }

    // w = s^-1 mod n; u1 = z*w mod n; u2 = r*w mod n
    var sm: u32[12] = [0; 12]; var wm: u32[12] = [0; 12];
    var zm: u32[12] = [0; 12]; var rm: u32[12] = [0; 12];
    var u1m: u32[12] = [0; 12]; var u2m: u32[12] = [0; 12];
    var u1: u32[12] = [0; 12]; var u2: u32[12] = [0; 12];
    fn_to_mont(sm, s);
    fn_inv(wm, sm);
    fn_to_mont(zm, z);
    fn_to_mont(rm, r);
    fn_mul(u1m, zm, wm);
    fn_mul(u2m, rm, wm);
    fn_from_mont(u1, u1m);
    fn_from_mont(u2, u2m);

    // P = u1*G + u2*Q
    let g = p384_gen_jac();
    var p1 = p384_jac_inf();
    var p2 = p384_jac_inf();
    var psum = p384_jac_inf();
    p384_scalar_mul(p1, u1, g);
    p384_scalar_mul(p2, u2, q);
    p384_jac_add(psum, p1, p2);
    var ax: u32[12] = [0; 12];
    var ay: u32[12] = [0; 12];
    if !p384_jac_to_affine(ax, ay, psum) { return false; }
    if p384_cmp(ax, P384_N) >= 0 { p384_mod_sub(ax, ax, P384_N, P384_N); }
    return p384_cmp(ax, r) == 0;
}
