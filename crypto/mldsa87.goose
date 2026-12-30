// honk: Pure-Goose FIPS 204 ML-DSA-87 (CNSA 2.0 Category 5 Post-Quantum Digital Signature).
//
// Zero OpenSSL, zero liboqs, zero C crypto FFI.
// Parameters: q=8380417, d=13, k=8, l=7, eta=2, tau=60, beta=120, gamma1=2^19, gamma2=261888, omega=75, lambda=256.
// Key/sig sizes: pk = 2592 B, sk = 4896 B, sig = 4627 B.
// Implements FIPS 204 Algorithms 1-3 (ML-DSA.KeyGen, ML-DSA.Sign, ML-DSA.Verify) for TLS 1.3 (0x0906).

import crypto.mlkem768;
import core.honk_core;

const DSA_Q: i64 = 8380417;
const DSA_K: i64 = 8;
const DSA_L: i64 = 7;
const DSA_TAU: i64 = 60;
const DSA_BETA: i64 = 120;
const DSA_GAMMA1: i64 = 524288;   // 2^19
const DSA_GAMMA2: i64 = 261888;   // (q - 1) / 32
const DSA_OMEGA: i64 = 75;
const DSA_INV256: i64 = 8347681;  // 256^-1 mod 8380417

fn dsa_modq(x: i64) -> i64 {
    var r = x % DSA_Q;
    if r < 0 { r = r + DSA_Q; }
    return r;
}

fn dsa_bitrev8(x: i64) -> i64 {
    var r: i64 = 0;
    for i in 0..8 {
        if ((x >> i) & 1) != 0 { r = r | (1 << (7 - i)); }
    }
    return r;
}

fn dsa_init_zetas(zetas: i64[:]) {
    var p: i64[256] = [0; 256];
    p[0] = 1;
    for i in 1..256 { p[i] = (p[i - 1] * 1753) % DSA_Q; }
    for i in 0..256 { zetas[i] = p[dsa_bitrev8(i)]; }
}

// FIPS 204 Algorithm 41: NTT
fn dsa_ntt(w: i64[:], zetas: const i64[:]) {
    var k: i64 = 0;
    var len: i64 = 128;
    while len >= 1 {
        var start: i64 = 0;
        while start < 256 {
            k = k + 1;
            let z = zetas[k];
            for j in start..(start + len) {
                let t = (z * w[j + len]) % DSA_Q;
                w[j + len] = dsa_modq(w[j] - t);
                w[j] = dsa_modq(w[j] + t);
            }
            start = start + 2 * len;
        }
        len = len >> 1;
    }
}

// FIPS 204 Algorithm 42: NTT^-1
fn dsa_inv_ntt(w: i64[:], zetas: const i64[:]) {
    var k: i64 = 256;
    var len: i64 = 1;
    while len < 256 {
        var start: i64 = 0;
        while start < 256 {
            k = k - 1;
            let z = DSA_Q - zetas[k];
            for j in start..(start + len) {
                let t = w[j];
                w[j] = dsa_modq(t + w[j + len]);
                w[j + len] = (z * dsa_modq(t - w[j + len])) % DSA_Q;
            }
            start = start + 2 * len;
        }
        len = len << 1;
    }
    for j in 0..256 { w[j] = (w[j] * DSA_INV256) % DSA_Q; }
}

fn dsa_mul_acc(acc: i64[:], a: const i64[:], b: const i64[:]) {
    for i in 0..256 {
        acc[i] = (acc[i] + (a[i] * b[i]) % DSA_Q) % DSA_Q;
    }
}

// ---- FIPS 204 Rounding & Hints ----

fn dsa_mod_pm(r: i64, a: i64) -> i64 {
    var v = r % a;
    if v < 0 { v = v + a; }
    if v > (a >> 1) { v = v - a; }
    return v;
}

// Algorithm 35: Power2Round(r) -> (r1, r0) with r = r1 * 2^13 + r0, -2^12 < r0 <= 2^12
fn dsa_power2round(r: i64, r1: i64&, r0: i64&) {
    let rp = dsa_modq(r);
    let r0v = dsa_mod_pm(rp, 8192);
    r0 = r0v;
    r1 = (rp - r0v) >> 13;
}

// Algorithm 36: Decompose(r) for gamma2 = 261888 (2*gamma2 = 523776)
fn dsa_decompose(r: i64, r1: i64&, r0: i64&) {
    let rp = dsa_modq(r);
    let two_g2 = 2 * DSA_GAMMA2;
    let r0v = dsa_mod_pm(rp, two_g2);
    if rp - r0v == DSA_Q - 1 {
        r1 = 0;
        r0 = r0v - 1;
    } else {
        r1 = (rp - r0v) / two_g2;
        r0 = r0v;
    }
}

// Algorithm 39: MakeHint(z, r)
fn dsa_make_hint(z: i64, r: i64) -> i64 {
    var r1: i64 = 0; var r0: i64 = 0;
    var v1: i64 = 0; var v0: i64 = 0;
    dsa_decompose(r, r1, r0);
    dsa_decompose(r + z, v1, v0);
    if r1 != v1 { return 1; }
    return 0;
}

// Algorithm 40: UseHint(h, r) for m = (q - 1) / (2 * gamma2) = 16
fn dsa_use_hint(h: i64, r: i64) -> i64 {
    var r1: i64 = 0; var r0: i64 = 0;
    dsa_decompose(r, r1, r0);
    if h == 1 {
        if r0 > 0 { return (r1 + 1) & 15; }
        return (r1 + 15) & 15;
    }
    return r1;
}

fn dsa_abs_pm(x: i64) -> i64 {
    let v = dsa_mod_pm(x, DSA_Q);
    if v < 0 { return -v; }
    return v;
}

// ---- FIPS 204 Sampling ----

// Algorithm 30: RejNTTPoly(rho || s || r)
fn dsa_rej_ntt_poly(rho: const u8[:], s_idx: u8, r_idx: u8, out: i64[:]) {
    var seed: u8[34] = [0; 34];
    for i in 0..32 { seed[i] = rho[i]; }
    seed[32] = s_idx;
    seed[33] = r_idx;
    var xof: u8[1008] = [0; 1008]; // 6 SHAKE128 blocks; needs ~768 B
    honk_shake128(seed, xof, 1008);
    var j: i64 = 0;
    var pos: i64 = 0;
    while j < 256 && pos + 2 < 1008 {
        let b0: i64 = xof[pos];
        let b1: i64 = xof[pos + 1];
        let b2: i64 = xof[pos + 2] & 127;
        let v = b0 | (b1 << 8) | (b2 << 16);
        if v < DSA_Q {
            out[j] = v;
            j = j + 1;
        }
        pos = pos + 3;
    }
}

// Algorithm 31: RejBoundedPoly(rho' || le16(nonce)) for eta = 2
fn dsa_rej_bounded_poly(rho_p: const u8[:], nonce: i64, out: i64[:]) {
    var seed: u8[66] = [0; 66];
    for i in 0..64 { seed[i] = rho_p[i]; }
    seed[64] = (nonce & 255) as u8;
    seed[65] = ((nonce >> 8) & 255) as u8;
    var xof: u8[408] = [0; 408]; // 3 SHAKE256 blocks = 816 nibbles (needs ~273)
    honk_shake256(seed, xof, 408);
    var j: i64 = 0;
    var pos: i64 = 0;
    while j < 256 && pos < 408 {
        let b: i64 = xof[pos];
        let z0 = b & 15;
        let z1 = b >> 4;
        if z0 < 15 && j < 256 {
            out[j] = dsa_modq(2 - (z0 % 5));
            j = j + 1;
        }
        if z1 < 15 && j < 256 {
            out[j] = dsa_modq(2 - (z1 % 5));
            j = j + 1;
        }
        pos = pos + 1;
    }
}

// Algorithm 29: SampleInBall(c_tilde[64]) with tau = 60
fn dsa_sample_in_ball(c_tilde: const u8[:], out: i64[:]) {
    for i in 0..256 { out[i] = 0; }
    var xof: u8[272] = [0; 272]; // 2 SHAKE256 blocks
    honk_shake256(c_tilde[0..64], xof, 272);
    var signs: u64 = 0;
    for i in 0..8 { signs = signs | ((xof[i] as u64) << ((i * 8) as u64)); }
    var pos: i64 = 8;
    for i in (256 - DSA_TAU)..256 {
        var j: i64 = 256;
        while j > i && pos < 272 {
            j = xof[pos];
            pos = pos + 1;
        }
        out[i] = out[j];
        let sbit = signs & 1;
        signs = signs >> 1;
        if sbit == 1 { out[j] = DSA_Q - 1; } else { out[j] = 1; }
    }
}

// Algorithm 34: ExpandMask(rho''[64], mu) for gamma1 = 2^19 (20 bits/coeff -> 640 B/poly)
fn dsa_expand_mask_poly(rho_pp: const u8[:], nonce: i64, out: i64[:]) {
    var seed: u8[66] = [0; 66];
    for i in 0..64 { seed[i] = rho_pp[i]; }
    seed[64] = (nonce & 255) as u8;
    seed[65] = ((nonce >> 8) & 255) as u8;
    var v: u8[640] = [0; 640];
    honk_shake256(seed, v, 640);
    for i in 0..128 {
        let o = i * 5;
        let b0: i64 = v[o]; let b1: i64 = v[o + 1]; let b2: i64 = v[o + 2];
        let b3: i64 = v[o + 3]; let b4: i64 = v[o + 4];
        let c0 = b0 | (b1 << 8) | ((b2 & 15) << 16);
        let c1 = (b2 >> 4) | (b3 << 4) | (b4 << 12);
        out[2 * i]     = dsa_modq(DSA_GAMMA1 - c0);
        out[2 * i + 1] = dsa_modq(DSA_GAMMA1 - c1);
    }
}

// ---- FIPS 204 Bit Packing / Unpacking ----

// Pack t1 (10 bits/coeff -> 320 B)
fn dsa_pack_t1(a: const i64[:], out: u8[:], off: i64) {
    for i in 0..64 {
        let c0 = a[4 * i]; let c1 = a[4 * i + 1]; let c2 = a[4 * i + 2]; let c3 = a[4 * i + 3];
        let o = off + 5 * i;
        out[o]     = (c0 & 255) as u8;
        out[o + 1] = (((c0 >> 8) & 3) | ((c1 & 63) << 2)) as u8;
        out[o + 2] = (((c1 >> 6) & 15) | ((c2 & 15) << 4)) as u8;
        out[o + 3] = (((c2 >> 4) & 63) | ((c3 & 3) << 6)) as u8;
        out[o + 4] = ((c3 >> 2) & 255) as u8;
    }
}

fn dsa_unpack_t1(inp: const u8[:], off: i64, out: i64[:]) {
    for i in 0..64 {
        let o = off + 5 * i;
        let b0: i64 = inp[o]; let b1: i64 = inp[o + 1]; let b2: i64 = inp[o + 2];
        let b3: i64 = inp[o + 3]; let b4: i64 = inp[o + 4];
        out[4 * i]     = b0 | ((b1 & 3) << 8);
        out[4 * i + 1] = (b1 >> 2) | ((b2 & 15) << 6);
        out[4 * i + 2] = (b2 >> 4) | ((b3 & 63) << 4);
        out[4 * i + 3] = (b3 >> 6) | (b4 << 2);
    }
}

// Pack t0 (13 bits/coeff, stored as 2^12 - t0 -> 416 B)
fn dsa_pack_t0(a: const i64[:], out: u8[:], off: i64) {
    for i in 0..32 {
        var c: i64[8] = [0; 8];
        for j in 0..8 { c[j] = 4096 - a[8 * i + j]; }
        let o = off + 13 * i;
        out[o]      = (c[0] & 255) as u8;
        out[o + 1]  = (((c[0] >> 8) & 31) | ((c[1] & 7) << 5)) as u8;
        out[o + 2]  = ((c[1] >> 3) & 255) as u8;
        out[o + 3]  = (((c[1] >> 11) & 3) | ((c[2] & 63) << 2)) as u8;
        out[o + 4]  = (((c[2] >> 6) & 127) | ((c[3] & 1) << 7)) as u8;
        out[o + 5]  = ((c[3] >> 1) & 255) as u8;
        out[o + 6]  = (((c[3] >> 9) & 15) | ((c[4] & 15) << 4)) as u8;
        out[o + 7]  = ((c[4] >> 4) & 255) as u8;
        out[o + 8]  = (((c[4] >> 12) & 1) | ((c[5] & 127) << 1)) as u8;
        out[o + 9]  = (((c[5] >> 7) & 63) | ((c[6] & 3) << 6)) as u8;
        out[o + 10] = ((c[6] >> 2) & 255) as u8;
        out[o + 11] = (((c[6] >> 10) & 7) | ((c[7] & 31) << 3)) as u8;
        out[o + 12] = ((c[7] >> 5) & 255) as u8;
    }
}

fn dsa_unpack_t0(inp: const u8[:], off: i64, out: i64[:]) {
    for i in 0..32 {
        let o = off + 13 * i;
        let b0: i64 = inp[o]; let b1: i64 = inp[o + 1]; let b2: i64 = inp[o + 2];
        let b3: i64 = inp[o + 3]; let b4: i64 = inp[o + 4]; let b5: i64 = inp[o + 5];
        let b6: i64 = inp[o + 6]; let b7: i64 = inp[o + 7]; let b8: i64 = inp[o + 8];
        let b9: i64 = inp[o + 9]; let b10: i64 = inp[o + 10]; let b11: i64 = inp[o + 11];
        let b12: i64 = inp[o + 12];
        out[8 * i]     = dsa_modq(4096 - (b0 | ((b1 & 31) << 8)));
        out[8 * i + 1] = dsa_modq(4096 - ((b1 >> 5) | (b2 << 3) | ((b3 & 3) << 11)));
        out[8 * i + 2] = dsa_modq(4096 - ((b3 >> 2) | ((b4 & 127) << 6)));
        out[8 * i + 3] = dsa_modq(4096 - ((b4 >> 7) | (b5 << 1) | ((b6 & 15) << 9)));
        out[8 * i + 4] = dsa_modq(4096 - ((b6 >> 4) | (b7 << 4) | ((b8 & 1) << 12)));
        out[8 * i + 5] = dsa_modq(4096 - ((b8 >> 1) | ((b9 & 63) << 7)));
        out[8 * i + 6] = dsa_modq(4096 - ((b9 >> 6) | (b10 << 2) | ((b11 & 7) << 10)));
        out[8 * i + 7] = dsa_modq(4096 - ((b11 >> 3) | (b12 << 5)));
    }
}

// Pack s1, s2 (eta = 2 -> 3 bits/coeff, stored as 2 - s -> 96 B)
fn dsa_pack_eta2(a: const i64[:], out: u8[:], off: i64) {
    for i in 0..32 {
        var c: i64[8] = [0; 8];
        for j in 0..8 { c[j] = 2 - dsa_mod_pm(a[8 * i + j], DSA_Q); }
        let o = off + 3 * i;
        out[o]     = (c[0] | (c[1] << 3) | ((c[2] & 3) << 6)) as u8;
        out[o + 1] = ((c[2] >> 2) | (c[3] << 1) | (c[4] << 4) | ((c[5] & 1) << 7)) as u8;
        out[o + 2] = ((c[5] >> 1) | (c[6] << 2) | (c[7] << 5)) as u8;
    }
}

fn dsa_unpack_eta2(inp: const u8[:], off: i64, out: i64[:]) {
    for i in 0..32 {
        let o = off + 3 * i;
        let b0: i64 = inp[o]; let b1: i64 = inp[o + 1]; let b2: i64 = inp[o + 2];
        out[8 * i]     = dsa_modq(2 - (b0 & 7));
        out[8 * i + 1] = dsa_modq(2 - ((b0 >> 3) & 7));
        out[8 * i + 2] = dsa_modq(2 - ((b0 >> 6) | ((b1 & 1) << 2)));
        out[8 * i + 3] = dsa_modq(2 - ((b1 >> 1) & 7));
        out[8 * i + 4] = dsa_modq(2 - ((b1 >> 4) & 7));
        out[8 * i + 5] = dsa_modq(2 - ((b1 >> 7) | ((b2 & 3) << 1)));
        out[8 * i + 6] = dsa_modq(2 - ((b2 >> 2) & 7));
        out[8 * i + 7] = dsa_modq(2 - (b2 >> 5));
    }
}

// Pack z (gamma1 = 2^19 -> 20 bits/coeff, stored as gamma1 - z -> 640 B)
fn dsa_pack_z(a: const i64[:], out: u8[:], off: i64) {
    for i in 0..128 {
        let c0 = DSA_GAMMA1 - dsa_mod_pm(a[2 * i], DSA_Q);
        let c1 = DSA_GAMMA1 - dsa_mod_pm(a[2 * i + 1], DSA_Q);
        let o = off + 5 * i;
        out[o]     = (c0 & 255) as u8;
        out[o + 1] = ((c0 >> 8) & 255) as u8;
        out[o + 2] = (((c0 >> 16) & 15) | ((c1 & 15) << 4)) as u8;
        out[o + 3] = ((c1 >> 4) & 255) as u8;
        out[o + 4] = ((c1 >> 12) & 255) as u8;
    }
}

fn dsa_unpack_z(inp: const u8[:], off: i64, out: i64[:]) {
    for i in 0..128 {
        let o = off + 5 * i;
        let b0: i64 = inp[o]; let b1: i64 = inp[o + 1]; let b2: i64 = inp[o + 2];
        let b3: i64 = inp[o + 3]; let b4: i64 = inp[o + 4];
        let c0 = b0 | (b1 << 8) | ((b2 & 15) << 16);
        let c1 = (b2 >> 4) | (b3 << 4) | (b4 << 12);
        out[2 * i]     = dsa_modq(DSA_GAMMA1 - c0);
        out[2 * i + 1] = dsa_modq(DSA_GAMMA1 - c1);
    }
}

// Pack w1 (4 bits/coeff for gamma2 = (q-1)/32 -> 128 B/poly, 1024 B for k=8)
fn dsa_pack_w1(w1: const i64[:], out: u8[:]) {
    for r in 0..8 {
        for i in 0..128 {
            let c0 = w1[r * 256 + 2 * i];
            let c1 = w1[r * 256 + 2 * i + 1];
            out[r * 128 + i] = ((c0 & 15) | ((c1 & 15) << 4)) as u8;
        }
    }
}

// ---- Public FIPS 204 ML-DSA-87 API ----

// Algorithm 6: ML-DSA-87.KeyGen_internal(xi[32] -> pk[2592], sk[4896])
fn honk_mldsa87_keygen(xi: const u8[:], pk: u8[:], sk: u8[:]) {
    var zetas: i64[256] = [0; 256];
    dsa_init_zetas(zetas);

    var h_in: u8[34] = [0; 34];
    for i in 0..32 { h_in[i] = xi[i]; }
    h_in[32] = 8; // k = 8
    h_in[33] = 7; // l = 7
    var seed_exp: u8[128] = [0; 128];
    honk_shake256(h_in, seed_exp, 128);
    let rho   = seed_exp[0..32];
    let rho_p = seed_exp[32..96];
    let key_k = seed_exp[96..128];

    // Sample s1[7], s2[8] and pack into sk
    var s1_hat: i64[1792] = [0; 1792]; // 7 * 256
    var tmp: i64[256] = [0; 256];
    for i in 0..7 {
        dsa_rej_bounded_poly(rho_p, i, tmp);
        dsa_pack_eta2(tmp, sk, 128 + i * 96);
        dsa_ntt(tmp, zetas);
        for c in 0..256 { s1_hat[i * 256 + c] = tmp[c]; }
    }
    var s2: i64[2048] = [0; 2048]; // 8 * 256
    for i in 0..8 {
        dsa_rej_bounded_poly(rho_p, 7 + i, tmp);
        dsa_pack_eta2(tmp, sk, 128 + 672 + i * 96);
        for c in 0..256 { s2[i * 256 + c] = tmp[c]; }
    }

    // t = INTT(A_hat * s1_hat) + s2; Power2Round(t) -> (t1, t0)
    for i in 0..32 { pk[i] = rho[i]; }
    var a_ij: i64[256] = [0; 256];
    var t_i: i64[256] = [0; 256];
    var s_j: i64[256] = [0; 256];
    var t1_i: i64[256] = [0; 256];
    var t0_i: i64[256] = [0; 256];
    for i in 0..8 {
        for c in 0..256 { t_i[c] = 0; }
        for j in 0..7 {
            dsa_rej_ntt_poly(rho, j as u8, i as u8, a_ij);
            for c in 0..256 { s_j[c] = s1_hat[j * 256 + c]; }
            dsa_mul_acc(t_i, a_ij, s_j);
        }
        dsa_inv_ntt(t_i, zetas);
        for c in 0..256 {
            let tv = dsa_modq(t_i[c] + s2[i * 256 + c]);
            var r1: i64 = 0; var r0: i64 = 0;
            dsa_power2round(tv, r1, r0);
            t1_i[c] = r1;
            t0_i[c] = r0;
        }
        dsa_pack_t1(t1_i, pk, 32 + i * 320);
        dsa_pack_t0(t0_i, sk, 128 + 672 + 768 + i * 416);
    }

    // tr = SHAKE256(pk, 64)
    var tr: u8[64] = [0; 64];
    honk_shake256(pk[0..2592], tr, 64);
    for i in 0..32 { sk[i] = rho[i]; sk[32 + i] = key_k[i]; }
    for i in 0..64 { sk[64 + i] = tr[i]; }
}

// Algorithm 2 + 7: Pure ML-DSA-87.Sign(sk[4896], msg, ctx, rnd[32] -> sig[4627])
fn honk_mldsa87_sign(sk: const u8[:], msg: const u8[:], ctx: const u8[:], rnd: const u8[:], sig: u8[:]) -> bool {
    if sk.len < 4896 || ctx.len > 255 || rnd.len < 32 || sig.len < 4627 { return false; }
    var zetas: i64[256] = [0; 256];
    dsa_init_zetas(zetas);

    let rho   = sk[0..32];
    let key_k = sk[32..64];
    let tr    = sk[64..128];

    // Unpack s1, s2, t0 into NTT domain
    var s1_hat: i64[1792] = [0; 1792];
    var s2_hat: i64[2048] = [0; 2048];
    var t0_hat: i64[2048] = [0; 2048];
    var tmp: i64[256] = [0; 256];
    for i in 0..7 {
        dsa_unpack_eta2(sk, 128 + i * 96, tmp);
        dsa_ntt(tmp, zetas);
        for c in 0..256 { s1_hat[i * 256 + c] = tmp[c]; }
    }
    for i in 0..8 {
        dsa_unpack_eta2(sk, 800 + i * 96, tmp);
        dsa_ntt(tmp, zetas);
        for c in 0..256 { s2_hat[i * 256 + c] = tmp[c]; }
    }
    for i in 0..8 {
        dsa_unpack_t0(sk, 1568 + i * 416, tmp);
        dsa_ntt(tmp, zetas);
        for c in 0..256 { t0_hat[i * 256 + c] = tmp[c]; }
    }

    // Precompute A_hat[8][7][256] once for all rejection iterations
    var a_hat: i64[>..] = [];
    a_hat.resize(8 * 7 * 256, 0);
    for i in 0..8 {
        for j in 0..7 {
            dsa_rej_ntt_poly(rho, j as u8, i as u8, tmp);
            let base = (i * 7 + j) * 256;
            for c in 0..256 { a_hat[base + c] = tmp[c]; }
        }
    }

    // mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    var mu_in: u8[>..] = [];
    mu_in.resize(64 + 2 + ctx.len + msg.len, 0);
    for i in 0..64 { mu_in[i] = tr[i]; }
    mu_in[64] = 0;
    mu_in[65] = ctx.len as u8;
    for i in 0..ctx.len { mu_in[66 + i] = ctx[i]; }
    for i in 0..msg.len { mu_in[66 + ctx.len + i] = msg[i]; }
    var mu: u8[64] = [0; 64];
    honk_shake256(mu_in, mu, 64);

    // rho'' = SHAKE256(K || rnd || mu, 64)
    var rpp_in: u8[128] = [0; 128];
    for i in 0..32 { rpp_in[i] = key_k[i]; rpp_in[32 + i] = rnd[i]; }
    for i in 0..64 { rpp_in[64 + i] = mu[i]; }
    var rho_pp: u8[64] = [0; 64];
    honk_shake256(rpp_in, rho_pp, 64);

    var y_arr: i64[1792] = [0; 1792];
    var y_hat: i64[1792] = [0; 1792];
    var w_arr: i64[2048] = [0; 2048];
    var w1_arr: i64[2048] = [0; 2048];
    var w1_bytes: u8[1024] = [0; 1024];
    var ch_in: u8[1088] = [0; 1088];
    for i in 0..64 { ch_in[i] = mu[i]; }
    var c_tilde: u8[64] = [0; 64];
    var c_hat: i64[256] = [0; 256];
    var z_arr: i64[1792] = [0; 1792];
    var cs2_arr: i64[2048] = [0; 2048];
    var h_arr: i64[2048] = [0; 2048];
    var a_ij: i64[256] = [0; 256];
    var y_j: i64[256] = [0; 256];
    var w_i: i64[256] = [0; 256];

    var kappa: i64 = 0;
    for iter in 0..1024 {
        for j in 0..7 {
            dsa_expand_mask_poly(rho_pp, kappa + j, tmp);
            for c in 0..256 { y_arr[j * 256 + c] = tmp[c]; }
            dsa_ntt(tmp, zetas);
            for c in 0..256 { y_hat[j * 256 + c] = tmp[c]; }
        }
        kappa = kappa + 7;

        // w = INTT(A_hat * y_hat), w1 = HighBits(w)
        for i in 0..8 {
            for c in 0..256 { w_i[c] = 0; }
            for j in 0..7 {
                let base = (i * 7 + j) * 256;
                for c in 0..256 { a_ij[c] = a_hat[base + c]; y_j[c] = y_hat[j * 256 + c]; }
                dsa_mul_acc(w_i, a_ij, y_j);
            }
            dsa_inv_ntt(w_i, zetas);
            for c in 0..256 {
                w_arr[i * 256 + c] = w_i[c];
                var r1: i64 = 0; var r0: i64 = 0;
                dsa_decompose(w_i[c], r1, r0);
                w1_arr[i * 256 + c] = r1;
            }
        }
        dsa_pack_w1(w1_arr, w1_bytes);
        for i in 0..1024 { ch_in[64 + i] = w1_bytes[i]; }
        honk_shake256(ch_in, c_tilde, 64);

        dsa_sample_in_ball(c_tilde, c_hat);
        dsa_ntt(c_hat, zetas);

        // z = y + INTT(c_hat * s1_hat); check ||z||_inf < gamma1 - beta
        var ok = true;
        for j in 0..7 {
            for c in 0..256 { tmp[c] = (c_hat[c] * s1_hat[j * 256 + c]) % DSA_Q; }
            dsa_inv_ntt(tmp, zetas);
            for c in 0..256 {
                let zv = dsa_modq(y_arr[j * 256 + c] + tmp[c]);
                z_arr[j * 256 + c] = zv;
                if dsa_abs_pm(zv) >= DSA_GAMMA1 - DSA_BETA { ok = false; }
            }
        }
        if !ok { continue; }

        // r0 = LowBits(w - cs2); check ||r0||_inf < gamma2 - beta
        for i in 0..8 {
            for c in 0..256 { tmp[c] = (c_hat[c] * s2_hat[i * 256 + c]) % DSA_Q; }
            dsa_inv_ntt(tmp, zetas);
            for c in 0..256 {
                cs2_arr[i * 256 + c] = tmp[c];
                var r1: i64 = 0; var r0: i64 = 0;
                dsa_decompose(dsa_modq(w_arr[i * 256 + c] - tmp[c]), r1, r0);
                let ar0 = if r0 < 0 { -r0 } else { r0 };
                if ar0 >= DSA_GAMMA2 - DSA_BETA { ok = false; }
            }
        }
        if !ok { continue; }

        // ct0 = INTT(c_hat * t0_hat); check ||ct0||_inf < gamma2 and weight(h) <= omega
        var h_cnt: i64 = 0;
        for i in 0..8 {
            for c in 0..256 { tmp[c] = (c_hat[c] * t0_hat[i * 256 + c]) % DSA_Q; }
            dsa_inv_ntt(tmp, zetas);
            for c in 0..256 {
                if dsa_abs_pm(tmp[c]) >= DSA_GAMMA2 { ok = false; }
                let rv = dsa_modq(w_arr[i * 256 + c] - cs2_arr[i * 256 + c] + tmp[c]);
                let hv = dsa_make_hint(dsa_modq(-tmp[c]), rv);
                h_arr[i * 256 + c] = hv;
                h_cnt = h_cnt + hv;
            }
        }
        if !ok || h_cnt > DSA_OMEGA { continue; }

        // Encode signature: c_tilde[64] || z[4480] || HintBitPack(h)[83]
        for i in 0..64 { sig[i] = c_tilde[i]; }
        for j in 0..7 {
            for c in 0..256 { tmp[c] = z_arr[j * 256 + c]; }
            dsa_pack_z(tmp, sig, 64 + j * 640);
        }
        let h_off: i64 = 64 + 4480;
        for i in 0..83 { sig[h_off + i] = 0; }
        var idx: i64 = 0;
        for i in 0..8 {
            for c in 0..256 {
                if h_arr[i * 256 + c] != 0 {
                    sig[h_off + idx] = c as u8;
                    idx = idx + 1;
                }
            }
            sig[h_off + DSA_OMEGA + i] = idx as u8;
        }
        return true;
    }
    return false;
}

// Algorithm 3 + 8: Pure ML-DSA-87.Verify(pk[2592], msg, sig[4627], ctx)
fn honk_mldsa87_verify(pk: const u8[:], msg: const u8[:], sig: const u8[:], ctx: const u8[:]) -> bool {
    if pk.len < 2592 || sig.len < 4627 || ctx.len > 255 { return false; }
    var zetas: i64[256] = [0; 256];
    dsa_init_zetas(zetas);

    let rho = pk[0..32];
    let c_tilde = sig[0..64];

    // Unpack z and check ||z||_inf < gamma1 - beta
    var z_hat: i64[1792] = [0; 1792];
    var tmp: i64[256] = [0; 256];
    for j in 0..7 {
        dsa_unpack_z(sig, 64 + j * 640, tmp);
        for c in 0..256 {
            if !honk_mldsa_z_ok(dsa_abs_pm(tmp[c]) as i32) { return false; }
        }
        dsa_ntt(tmp, zetas);
        for c in 0..256 { z_hat[j * 256 + c] = tmp[c]; }
    }

    // HintBitUnpack (strict FIPS 204 Algorithm 21 check, AnTT-guarded)
    let h_off: i64 = 64 + 4480;
    var h_arr: i64[2048] = [0; 2048];
    var idx: i64 = 0;
    for i in 0..8 {
        let lim: i64 = sig[h_off + DSA_OMEGA + i];
        if !honk_mldsa_hint_ok(lim as i32, idx as i32) { return false; }
        let first = idx;
        while idx < lim {
            if idx > first && sig[h_off + idx] <= sig[h_off + idx - 1] { return false; }
            let pos: i64 = sig[h_off + idx];
            h_arr[i * 256 + pos] = 1;
            idx = idx + 1;
        }
    }
    for j in idx..DSA_OMEGA {
        if sig[h_off + j] != 0 { return false; }
    }

    // tr = SHAKE256(pk, 64); mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    var tr: u8[64] = [0; 64];
    honk_shake256(pk[0..2592], tr, 64);
    var mu_in: u8[>..] = [];
    mu_in.resize(64 + 2 + ctx.len + msg.len, 0);
    for i in 0..64 { mu_in[i] = tr[i]; }
    mu_in[64] = 0;
    mu_in[65] = ctx.len as u8;
    for i in 0..ctx.len { mu_in[66 + i] = ctx[i]; }
    for i in 0..msg.len { mu_in[66 + ctx.len + i] = msg[i]; }
    var mu: u8[64] = [0; 64];
    honk_shake256(mu_in, mu, 64);

    // c_hat = NTT(SampleInBall(c_tilde))
    var c_hat: i64[256] = [0; 256];
    dsa_sample_in_ball(c_tilde, c_hat);
    dsa_ntt(c_hat, zetas);

    // w'_1 = UseHint(h, INTT(A_hat * z_hat - c_hat * NTT(t1 * 2^13)))
    var w1_arr: i64[2048] = [0; 2048];
    var a_ij: i64[256] = [0; 256];
    var z_j: i64[256] = [0; 256];
    var w_i: i64[256] = [0; 256];
    var t1_i: i64[256] = [0; 256];
    for i in 0..8 {
        for c in 0..256 { w_i[c] = 0; }
        for j in 0..7 {
            dsa_rej_ntt_poly(rho, j as u8, i as u8, a_ij);
            for c in 0..256 { z_j[c] = z_hat[j * 256 + c]; }
            dsa_mul_acc(w_i, a_ij, z_j);
        }
        dsa_unpack_t1(pk, 32 + i * 320, t1_i);
        for c in 0..256 { t1_i[c] = (t1_i[c] << 13) % DSA_Q; }
        dsa_ntt(t1_i, zetas);
        for c in 0..256 {
            let ct1 = (c_hat[c] * t1_i[c]) % DSA_Q;
            w_i[c] = dsa_modq(w_i[c] - ct1);
        }
        dsa_inv_ntt(w_i, zetas);
        for c in 0..256 {
            w1_arr[i * 256 + c] = dsa_use_hint(h_arr[i * 256 + c], w_i[c]);
        }
    }

    var w1_bytes: u8[1024] = [0; 1024];
    dsa_pack_w1(w1_arr, w1_bytes);
    var ch_in: u8[1088] = [0; 1088];
    for i in 0..64 { ch_in[i] = mu[i]; }
    for i in 0..1024 { ch_in[64 + i] = w1_bytes[i]; }
    var c_check: u8[64] = [0; 64];
    honk_shake256(ch_in, c_check, 64);

    var diff: u32 = 0;
    for i in 0..64 { diff = diff | (c_check[i] ^ c_tilde[i]); }
    return diff == 0;
}
