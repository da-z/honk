// honk: Pure-Goose FIPS 202 (Keccak/SHA-3/SHAKE) + FIPS 203 ML-KEM-768 (Post-Quantum KEM).
//
// Zero OpenSSL, zero liboqs, zero C crypto FFI. Implements exact FIPS 203 final standard:
//   - KeyGen_internal, Encaps_internal, Decaps_internal (with §7.2 ek modulus check & FO implicit rejection)
//   - Used by TLS 1.3 hybrid key exchange `X25519MLKEM768` (group 0x11ec, 1216 B client / 1120 B server)

import core.honk_core;

// ---- 1. FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE-128, SHAKE-256 ----

fn kck_rotl64(x: u64, n: u64) -> u64 {
    return if n == 0 { x } else { (x << n) | (x >> (64 - n)) };
}

fn kck_ld_u64_le(b: const u8[:], off: i64) -> u64 {
    var v: u64 = 0;
    for i in 0..8 { v = v | ((b[off + i] as u64) << ((i * 8) as u64)); }
    return v;
}

fn kck_st_u64_le(b: u8[:], off: i64, v: u64) {
    for i in 0..8 { b[off + i] = ((v >> ((i * 8) as u64)) & 255) as u8; }
}

fn keccak_f1600(st: u64[:]) {
    let rc: u64[24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ];
    let rho: u64[24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    ];
    let piln: i64[24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    ];
    var bc: u64[5] = [0; 5];
    for r in 0..24 {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ kck_rotl64(bc[(i + 1) % 5], 1);
            for j in 0..5 { st[j * 5 + i] = st[j * 5 + i] ^ t; }
        }
        // Rho + Pi
        var t = st[1];
        for i in 0..24 {
            let j = piln[i];
            let tmp = st[j];
            st[j] = kck_rotl64(t, rho[i]);
            t = tmp;
        }
        // Chi
        for j in 0..5 {
            let b = j * 5;
            for i in 0..5 { bc[i] = st[b + i]; }
            for i in 0..5 {
                st[b + i] = bc[i] ^ ((bc[(i + 1) % 5] ^ 0xFFFFFFFFFFFFFFFF) & bc[(i + 2) % 5]);
            }
        }
        // Iota
        st[0] = st[0] ^ rc[r];
    }
}

fn keccak_sponge(inp: const u8[:], rate: i64, dom: u8, out: u8[:], out_len: i64) {
    var st: u64[25] = [0; 25];
    var off: i64 = 0;
    let n = inp.len;
    while off + rate <= n {
        for i in 0..(rate / 8) {
            st[i] = st[i] ^ kck_ld_u64_le(inp, off + i * 8);
        }
        keccak_f1600(st);
        off = off + rate;
    }
    var blk: u8[200] = [0; 200];
    let rem = n - off;
    for i in 0..rem { blk[i] = inp[off + i]; }
    blk[rem] = blk[rem] ^ dom;
    blk[rate - 1] = blk[rate - 1] ^ 0x80;
    for i in 0..(rate / 8) {
        st[i] = st[i] ^ kck_ld_u64_le(blk, i * 8);
    }
    keccak_f1600(st);

    var ooff: i64 = 0;
    var sbuf: u8[200] = [0; 200];
    while ooff < out_len {
        for i in 0..(rate / 8) { kck_st_u64_le(sbuf, i * 8, st[i]); }
        let take = if out_len - ooff < rate { out_len - ooff } else { rate };
        for i in 0..take { out[ooff + i] = sbuf[i]; }
        ooff = ooff + take;
        if ooff < out_len { keccak_f1600(st); }
    }
}

fn honk_sha3_256(inp: const u8[:], out: u8[:]) {
    keccak_sponge(inp, 136, 0x06, out, 32);
}

fn honk_sha3_512(inp: const u8[:], out: u8[:]) {
    keccak_sponge(inp, 72, 0x06, out, 64);
}

fn honk_shake128(inp: const u8[:], out: u8[:], out_len: i64) {
    keccak_sponge(inp, 168, 0x1f, out, out_len);
}

fn honk_shake256(inp: const u8[:], out: u8[:], out_len: i64) {
    keccak_sponge(inp, 136, 0x1f, out, out_len);
}

// ---- 2. FIPS 203 ML-KEM-768 Field & NTT Arithmetic (q = 3329, n = 256, k = 3) ----

const MLKEM_Q: i32 = 3329;

// Constant-time Barrett reduction mod 3329 (zero division, zero secret branches; KyberSlash-safe)
fn mlk_modq(x: i32) -> i32 {
    let x64: i64 = x;
    let t = (x64 * 1290167) >> 32;
    var r = x64 - t * 3329;
    r = r - 3329;
    r = r + (3329 & (r >> 63));
    r = r + (3329 & (r >> 63));
    return r as i32;
}

fn mlk_bitrev7(x: i32) -> i32 {
    var r: i32 = 0;
    for i in 0..7 {
        r = (r << 1) | ((x >> i) & 1);
    }
    return r;
}

fn mlk_pow_mod(base: i32, exp: i32) -> i32 {
    var res: i32 = 1;
    var b: i32 = base % 3329;
    var e: i32 = exp;
    while e > 0 {
        if (e & 1) != 0 { res = (res * b) % 3329; }
        b = (b * b) % 3329;
        e = e >> 1;
    }
    return res;
}

fn mlk_init_zetas(zetas: i32[:], gammas: i32[:]) {
    for i in 0..128 {
        let br = mlk_bitrev7(i as i32);
        zetas[i] = mlk_pow_mod(17, br);
        gammas[i] = mlk_pow_mod(17, 2 * br + 1);
    }
}

// FIPS 203 Algorithm 9: NTT
fn mlk_ntt(f: i32[:], zetas: const i32[:]) {
    var i: i64 = 1;
    var len: i64 = 128;
    while len >= 2 {
        var start: i64 = 0;
        while start < 256 {
            let zeta = zetas[i];
            i = i + 1;
            for j in start..(start + len) {
                let t = mlk_modq(zeta * f[j + len]);
                f[j + len] = mlk_modq(f[j] - t);
                f[j] = mlk_modq(f[j] + t);
            }
            start = start + 2 * len;
        }
        len = len >> 1;
    }
}

// FIPS 203 Algorithm 10: NTT^-1
fn mlk_inv_ntt(f: i32[:], zetas: const i32[:]) {
    var i: i64 = 127;
    var len: i64 = 2;
    while len <= 128 {
        var start: i64 = 0;
        while start < 256 {
            let zeta = zetas[i];
            i = i - 1;
            for j in start..(start + len) {
                let t = f[j];
                f[j] = mlk_modq(t + f[j + len]);
                f[j + len] = mlk_modq(zeta * (f[j + len] - t));
            }
            start = start + 2 * len;
        }
        len = len << 1;
    }
    // 128^-1 mod 3329 = 3303
    for j in 0..256 {
        f[j] = mlk_modq(f[j] * 3303);
    }
}

// FIPS 203 Algorithm 11 & 12: MultiplyNTTs (accumulates += a * b into acc)
fn mlk_mul_ntt_acc(acc: i32[:], a: const i32[:], b: const i32[:], gammas: const i32[:]) {
    for i in 0..128 {
        let a0 = a[2 * i]; let a1 = a[2 * i + 1];
        let b0 = b[2 * i]; let b1 = b[2 * i + 1];
        let g = gammas[i];
        let c0 = mlk_modq(a0 * b0 + mlk_modq(a1 * b1) * g);
        let c1 = mlk_modq(a0 * b1 + a1 * b0);
        acc[2 * i] = mlk_modq(acc[2 * i] + c0);
        acc[2 * i + 1] = mlk_modq(acc[2 * i + 1] + c1);
    }
}

// ---- 3. FIPS 203 Sampling, Compress/Decompress & ByteEncode/ByteDecode ----

// FIPS 203 Algorithm 7: SampleNTT(rho || j || i)
fn mlk_sample_ntt(rho: const u8[:], b1: u8, b2: u8, a_hat: i32[:]) {
    var seed: u8[34] = [0; 34];
    for i in 0..32 { seed[i] = rho[i]; }
    seed[32] = b1;
    seed[33] = b2;
    // 5 blocks of SHAKE128 = 840 bytes (prob of needing more than 840 bytes < 2^-100)
    var xof: u8[840] = [0; 840];
    honk_shake128(seed, xof, 840);
    var j: i64 = 0;
    var pos: i64 = 0;
    while j < 256 && pos + 3 <= 840 {
        let d1: i32 = (xof[pos] as i32) + 256 * ((xof[pos + 1] as i32) & 15);
        let d2: i32 = ((xof[pos + 1] as i32) >> 4) + 16 * (xof[pos + 2] as i32);
        if d1 < 3329 { a_hat[j] = d1; j = j + 1; }
        if d2 < 3329 && j < 256 { a_hat[j] = d2; j = j + 1; }
        pos = pos + 3;
    }
}

// FIPS 203 Algorithm 8: SamplePolyCBD_2(PRF_2(sigma, N))
fn mlk_sample_cbd2(sigma: const u8[:], nonce: u8, f: i32[:]) {
    var seed: u8[33] = [0; 33];
    for i in 0..32 { seed[i] = sigma[i]; }
    seed[32] = nonce;
    var buf: u8[128] = [0; 128];
    honk_shake256(seed, buf, 128);
    for i in 0..256 {
        let bit_off = i * 4;
        let b = buf[bit_off >> 3] as i32;
        let sh = (bit_off & 7) as i32;
        let x = ((b >> sh) & 1) + ((b >> (sh + 1)) & 1);
        let y = ((b >> (sh + 2)) & 1) + ((b >> (sh + 3)) & 1);
        f[i] = mlk_modq(x - y);
    }
}

// Constant-time Compress_d(x) = round((2^d / 3329) * x) mod 2^d (zero division; KyberSlash-safe)
fn mlk_compress(x: i32, d: i32) -> i32 {
    let x64: i64 = x;
    let d64: i64 = d;
    let num: i64 = (x64 << d64) + 1664;
    let mask: i64 = (1 << d64) - 1;
    return (((num * 10321340) >> 35) & mask) as i32;
}

fn mlk_decompress(y: i32, d: i32) -> i32 {
    let num: i64 = (y as i64) * 3329 + (1 << ((d - 1) as i64));
    return (num >> (d as i64)) as i32;
}

// FIPS 203 Algorithm 5: ByteEncode_12 (256 coeffs -> 384 bytes)
fn mlk_encode_12(f: const i32[:], out: u8[:], off: i64) {
    for i in 0..128 {
        let a = f[2 * i] & 4095;
        let b = f[2 * i + 1] & 4095;
        out[off + 3 * i + 0] = (a & 255) as u8;
        out[off + 3 * i + 1] = (((a >> 8) & 15) | ((b & 15) << 4)) as u8;
        out[off + 3 * i + 2] = ((b >> 4) & 255) as u8;
    }
}

// FIPS 203 Algorithm 6: ByteDecode_12 with §7.2 strict modulus check (< 3329)
fn mlk_decode_12_checked(inp: const u8[:], off: i64, f: i32[:], check_q: bool) -> bool {
    for i in 0..128 {
        let b0 = inp[off + 3 * i + 0] as i32;
        let b1 = inp[off + 3 * i + 1] as i32;
        let b2 = inp[off + 3 * i + 2] as i32;
        let a = b0 | ((b1 & 15) << 8);
        let b = (b1 >> 4) | (b2 << 4);
        if check_q && (!honk_mlkem_coeff_ok(a) || !honk_mlkem_coeff_ok(b)) { return false; }
        f[2 * i] = a;
        f[2 * i + 1] = b;
    }
    return true;
}

// ByteEncode_10 (256 compressed coeffs -> 320 bytes)
fn mlk_encode_10(f: const i32[:], out: u8[:], off: i64) {
    for i in 0..64 {
        let c0 = mlk_compress(f[4 * i + 0], 10);
        let c1 = mlk_compress(f[4 * i + 1], 10);
        let c2 = mlk_compress(f[4 * i + 2], 10);
        let c3 = mlk_compress(f[4 * i + 3], 10);
        out[off + 5 * i + 0] = (c0 & 255) as u8;
        out[off + 5 * i + 1] = (((c0 >> 8) & 3) | ((c1 & 63) << 2)) as u8;
        out[off + 5 * i + 2] = (((c1 >> 6) & 15) | ((c2 & 15) << 4)) as u8;
        out[off + 5 * i + 3] = (((c2 >> 4) & 63) | ((c3 & 3) << 6)) as u8;
        out[off + 5 * i + 4] = ((c3 >> 2) & 255) as u8;
    }
}

// ByteDecode_10 + Decompress_10 (320 bytes -> 256 coeffs)
fn mlk_decode_10(inp: const u8[:], off: i64, f: i32[:]) {
    for i in 0..64 {
        let b0 = inp[off + 5 * i + 0] as i32;
        let b1 = inp[off + 5 * i + 1] as i32;
        let b2 = inp[off + 5 * i + 2] as i32;
        let b3 = inp[off + 5 * i + 3] as i32;
        let b4 = inp[off + 5 * i + 4] as i32;
        f[4 * i + 0] = mlk_decompress(b0 | ((b1 & 3) << 8), 10);
        f[4 * i + 1] = mlk_decompress((b1 >> 2) | ((b2 & 15) << 6), 10);
        f[4 * i + 2] = mlk_decompress((b2 >> 4) | ((b3 & 63) << 4), 10);
        f[4 * i + 3] = mlk_decompress((b3 >> 6) | (b4 << 2), 10);
    }
}

// ByteEncode_4 (256 compressed coeffs -> 128 bytes)
fn mlk_encode_4(f: const i32[:], out: u8[:], off: i64) {
    for i in 0..128 {
        let c0 = mlk_compress(f[2 * i + 0], 4);
        let c1 = mlk_compress(f[2 * i + 1], 4);
        out[off + i] = ((c0 & 15) | ((c1 & 15) << 4)) as u8;
    }
}

// ByteDecode_4 + Decompress_4 (128 bytes -> 256 coeffs)
fn mlk_decode_4(inp: const u8[:], off: i64, f: i32[:]) {
    for i in 0..128 {
        let b = inp[off + i] as i32;
        f[2 * i + 0] = mlk_decompress(b & 15, 4);
        f[2 * i + 1] = mlk_decompress((b >> 4) & 15, 4);
    }
}

// ByteEncode_1 (256 compressed 1-bit coeffs -> 32 bytes)
fn mlk_encode_1(f: const i32[:], out: u8[:]) {
    for i in 0..32 {
        var b: i32 = 0;
        for j in 0..8 {
            b = b | (mlk_compress(f[i * 8 + j], 1) << j);
        }
        out[i] = b as u8;
    }
}

// ByteDecode_1 + Decompress_1 (32 bytes -> 256 coeffs in {0, 1665})
fn mlk_decode_1(inp: const u8[:], f: i32[:]) {
    for i in 0..32 {
        let b = inp[i] as i32;
        for j in 0..8 {
            let bit = (b >> j) & 1;
            f[i * 8 + j] = bit * 1665;
        }
    }
}

// ---- 4. FIPS 203 K-PKE & ML-KEM-768 Algorithms 13–18 ----

// FIPS 203 Algorithm 13: K-PKE.KeyGen (k = 3)
fn mlk_kpke_keygen(d: const u8[:], ek_pke: u8[:], dk_pke: u8[:]) {
    var zetas: i32[128] = [0; 128];
    var gammas: i32[128] = [0; 128];
    mlk_init_zetas(zetas, gammas);

    var g_in: u8[33] = [0; 33];
    for i in 0..32 { g_in[i] = d[i]; }
    g_in[32] = 3; // k = 3 (FIPS 203 final domain separation)
    var g_out: u8[64] = [0; 64];
    honk_sha3_512(g_in, g_out);
    let rho = g_out[0..32];
    let sigma = g_out[32..64];

    var s_hat: i32[768] = [0; 768];
    var e_hat: i32[768] = [0; 768];
    var tmp: i32[256] = [0; 256];
    for i in 0..3 {
        mlk_sample_cbd2(sigma, i as u8, tmp);
        mlk_ntt(tmp, zetas);
        for c in 0..256 { s_hat[i * 256 + c] = tmp[c]; }
        mlk_encode_12(tmp, dk_pke, i * 384);
    }
    for i in 0..3 {
        mlk_sample_cbd2(sigma, (3 + i) as u8, tmp);
        mlk_ntt(tmp, zetas);
        for c in 0..256 { e_hat[i * 256 + c] = tmp[c]; }
    }

    var a_ij: i32[256] = [0; 256];
    var t_i: i32[256] = [0; 256];
    for i in 0..3 {
        for c in 0..256 { t_i[c] = e_hat[i * 256 + c]; }
        for j in 0..3 {
            mlk_sample_ntt(rho, j as u8, i as u8, a_ij);
            mlk_mul_ntt_acc(t_i, a_ij, s_hat[j * 256 .. (j + 1) * 256], gammas);
        }
        mlk_encode_12(t_i, ek_pke, i * 384);
    }
    for i in 0..32 { ek_pke[1152 + i] = rho[i]; }
}

// FIPS 203 Algorithm 14: K-PKE.Encrypt (k = 3)
fn mlk_kpke_encrypt(ek_pke: const u8[:], m: const u8[:], r: const u8[:], ct: u8[:]) -> bool {
    var zetas: i32[128] = [0; 128];
    var gammas: i32[128] = [0; 128];
    mlk_init_zetas(zetas, gammas);

    var t_hat: i32[768] = [0; 768];
    var tmp: i32[256] = [0; 256];
    for i in 0..3 {
        if !mlk_decode_12_checked(ek_pke, i * 384, tmp, true) { return false; }
        for c in 0..256 { t_hat[i * 256 + c] = tmp[c]; }
    }
    let rho = ek_pke[1152..1184];

    var y_hat: i32[768] = [0; 768];
    for i in 0..3 {
        mlk_sample_cbd2(r, i as u8, tmp);
        mlk_ntt(tmp, zetas);
        for c in 0..256 { y_hat[i * 256 + c] = tmp[c]; }
    }

    // u = NTT^-1(A^T * y_hat) + e1
    var a_ji: i32[256] = [0; 256];
    var u_i: i32[256] = [0; 256];
    var e1_i: i32[256] = [0; 256];
    for i in 0..3 {
        for c in 0..256 { u_i[c] = 0; }
        for j in 0..3 {
            // A^T[i, j] = A[j, i] = SampleNTT(rho || i || j)
            mlk_sample_ntt(rho, i as u8, j as u8, a_ji);
            mlk_mul_ntt_acc(u_i, a_ji, y_hat[j * 256 .. (j + 1) * 256], gammas);
        }
        mlk_inv_ntt(u_i, zetas);
        mlk_sample_cbd2(r, (3 + i) as u8, e1_i);
        for c in 0..256 { u_i[c] = mlk_modq(u_i[c] + e1_i[c]); }
        mlk_encode_10(u_i, ct, i * 320);
    }

    // v = NTT^-1(t_hat^T * y_hat) + e2 + Decompress_1(m)
    var v: i32[256] = [0; 256];
    for j in 0..3 {
        mlk_mul_ntt_acc(v, t_hat[j * 256 .. (j + 1) * 256], y_hat[j * 256 .. (j + 1) * 256], gammas);
    }
    mlk_inv_ntt(v, zetas);
    var e2: i32[256] = [0; 256];
    mlk_sample_cbd2(r, 6, e2);
    var mu: i32[256] = [0; 256];
    mlk_decode_1(m, mu);
    for c in 0..256 { v[c] = mlk_modq(v[c] + e2[c] + mu[c]); }
    mlk_encode_4(v, ct, 960);
    return true;
}

// FIPS 203 Algorithm 15: K-PKE.Decrypt (k = 3)
fn mlk_kpke_decrypt(dk_pke: const u8[:], ct: const u8[:], m_out: u8[:]) {
    var zetas: i32[128] = [0; 128];
    var gammas: i32[128] = [0; 128];
    mlk_init_zetas(zetas, gammas);

    var s_hat: i32[256] = [0; 256];
    var u_i: i32[256] = [0; 256];
    var dot: i32[256] = [0; 256];
    for i in 0..3 {
        let _ = mlk_decode_12_checked(dk_pke, i * 384, s_hat, false);
        mlk_decode_10(ct, i * 320, u_i);
        mlk_ntt(u_i, zetas);
        mlk_mul_ntt_acc(dot, s_hat, u_i, gammas);
    }
    mlk_inv_ntt(dot, zetas);

    var v: i32[256] = [0; 256];
    mlk_decode_4(ct, 960, v);
    var w: i32[256] = [0; 256];
    for c in 0..256 { w[c] = mlk_modq(v[c] - dot[c]); }
    mlk_encode_1(w, m_out);
}

// FIPS 203 Algorithm 16: ML-KEM-768 KeyGen_internal (ek[1184], dk[2400])
fn honk_mlkem768_keygen(d: const u8[:], z: const u8[:], ek: u8[:], dk: u8[:]) {
    mlk_kpke_keygen(d, ek, dk[0..1152]);
    for i in 0..1184 { dk[1152 + i] = ek[i]; }
    var h_ek: u8[32] = [0; 32];
    honk_sha3_256(ek[0..1184], h_ek);
    for i in 0..32 { dk[2336 + i] = h_ek[i]; }
    for i in 0..32 { dk[2368 + i] = z[i]; }
}

// FIPS 203 Algorithm 17: ML-KEM-768 Encaps_internal (ek[1184], m[32] -> ct[1088], ss[32])
fn honk_mlkem768_encaps(ek: const u8[:], m: const u8[:], ct: u8[:], ss: u8[:]) -> bool {
    if ek.len < 1184 || m.len < 32 || ct.len < 1088 || ss.len < 32 { return false; }
    var g_in: u8[64] = [0; 64];
    for i in 0..32 { g_in[i] = m[i]; }
    honk_sha3_256(ek[0..1184], g_in[32..64]);
    var kr: u8[64] = [0; 64];
    honk_sha3_512(g_in, kr);
    if !mlk_kpke_encrypt(ek[0..1184], m[0..32], kr[32..64], ct) { return false; }
    for i in 0..32 { ss[i] = kr[i]; }
    return true;
}

// FIPS 203 Algorithm 18: ML-KEM-768 Decaps_internal (dk[2400], ct[1088] -> ss[32])
fn honk_mlkem768_decaps(dk: const u8[:], ct: const u8[:], ss: u8[:]) {
    let dk_pke = dk[0..1152];
    let ek_pke = dk[1152..2336];
    let h_ek   = dk[2336..2368];
    let z      = dk[2368..2400];

    var m_p: u8[32] = [0; 32];
    mlk_kpke_decrypt(dk_pke, ct[0..1088], m_p);

    var g_in: u8[64] = [0; 64];
    for i in 0..32 { g_in[i] = m_p[i]; }
    for i in 0..32 { g_in[32 + i] = h_ek[i]; }
    var kr_p: u8[64] = [0; 64];
    honk_sha3_512(g_in, kr_p);

    var j_in: u8[1120] = [0; 1120];
    for i in 0..32 { j_in[i] = z[i]; }
    for i in 0..1088 { j_in[32 + i] = ct[i]; }
    var k_bar: u8[32] = [0; 32];
    honk_shake256(j_in, k_bar, 32);

    var ct_p: u8[1088] = [0; 1088];
    let _ = mlk_kpke_encrypt(ek_pke, m_p, kr_p[32..64], ct_p);

    // Constant-time equality mask: diff == 0 -> select kr_p[0..32], else k_bar[0..32]
    var diff: u32 = 0;
    for i in 0..1088 { diff = diff | ((ct[i] ^ ct_p[i]) as u32); }
    let nz = ((diff | (0 - diff)) >> 31) & 1; // 0 if equal, 1 if mismatch
    let mask = ((0 - nz) & 255) as u8;        // 0x00 if equal, 0xFF if mismatch
    for i in 0..32 {
        ss[i] = (kr_p[i] & (mask ^ 255)) | (k_bar[i] & mask);
    }
}

// ---- FIPS 203 ML-KEM-1024 (CNSA 2.0 Category 5: k=4, eta1=2, eta2=2, du=11, dv=5) ----
// ek = 1568 B, dk = 3168 B, ct = 1568 B, ss = 32 B.

fn mlk_encode_11(a: const i32[:], out: u8[:], off: i64) {
    for i in 0..32 {
        var c: i32[8] = [0; 8];
        for j in 0..8 { c[j] = mlk_compress(a[8 * i + j], 11); }
        let o = off + 11 * i;
        out[o]      = (c[0] & 255) as u8;
        out[o + 1]  = (((c[0] >> 8) & 7) | ((c[1] & 31) << 3)) as u8;
        out[o + 2]  = (((c[1] >> 5) & 63) | ((c[2] & 3) << 6)) as u8;
        out[o + 3]  = ((c[2] >> 2) & 255) as u8;
        out[o + 4]  = (((c[2] >> 10) & 1) | ((c[3] & 127) << 1)) as u8;
        out[o + 5]  = (((c[3] >> 7) & 15) | ((c[4] & 15) << 4)) as u8;
        out[o + 6]  = (((c[4] >> 4) & 127) | ((c[5] & 1) << 7)) as u8;
        out[o + 7]  = ((c[5] >> 1) & 255) as u8;
        out[o + 8]  = (((c[5] >> 9) & 3) | ((c[6] & 63) << 2)) as u8;
        out[o + 9]  = (((c[6] >> 6) & 31) | ((c[7] & 7) << 5)) as u8;
        out[o + 10] = ((c[7] >> 3) & 255) as u8;
    }
}

fn mlk_decode_11(inp: const u8[:], off: i64, a: i32[:]) {
    for i in 0..32 {
        let o = off + 11 * i;
        let b0: i32 = inp[o]; let b1: i32 = inp[o + 1]; let b2: i32 = inp[o + 2];
        let b3: i32 = inp[o + 3]; let b4: i32 = inp[o + 4]; let b5: i32 = inp[o + 5];
        let b6: i32 = inp[o + 6]; let b7: i32 = inp[o + 7]; let b8: i32 = inp[o + 8];
        let b9: i32 = inp[o + 9]; let b10: i32 = inp[o + 10];
        a[8 * i]     = mlk_decompress(b0 | ((b1 & 7) << 8), 11);
        a[8 * i + 1] = mlk_decompress((b1 >> 3) | ((b2 & 63) << 5), 11);
        a[8 * i + 2] = mlk_decompress((b2 >> 6) | (b3 << 2) | ((b4 & 1) << 10), 11);
        a[8 * i + 3] = mlk_decompress((b4 >> 1) | ((b5 & 15) << 7), 11);
        a[8 * i + 4] = mlk_decompress((b5 >> 4) | ((b6 & 127) << 4), 11);
        a[8 * i + 5] = mlk_decompress((b6 >> 7) | (b7 << 1) | ((b8 & 3) << 9), 11);
        a[8 * i + 6] = mlk_decompress((b8 >> 2) | ((b9 & 31) << 6), 11);
        a[8 * i + 7] = mlk_decompress((b9 >> 5) | (b10 << 3), 11);
    }
}

fn mlk_encode_5(a: const i32[:], out: u8[:], off: i64) {
    for i in 0..32 {
        var c: i32[8] = [0; 8];
        for j in 0..8 { c[j] = mlk_compress(a[8 * i + j], 5); }
        let o = off + 5 * i;
        out[o]     = (c[0] | ((c[1] & 7) << 5)) as u8;
        out[o + 1] = ((c[1] >> 3) | (c[2] << 2) | ((c[3] & 1) << 7)) as u8;
        out[o + 2] = ((c[3] >> 1) | ((c[4] & 15) << 4)) as u8;
        out[o + 3] = ((c[4] >> 4) | (c[5] << 1) | ((c[6] & 3) << 6)) as u8;
        out[o + 4] = ((c[6] >> 2) | (c[7] << 3)) as u8;
    }
}

fn mlk_decode_5(inp: const u8[:], off: i64, a: i32[:]) {
    for i in 0..32 {
        let o = off + 5 * i;
        let b0: i32 = inp[o]; let b1: i32 = inp[o + 1]; let b2: i32 = inp[o + 2];
        let b3: i32 = inp[o + 3]; let b4: i32 = inp[o + 4];
        a[8 * i]     = mlk_decompress(b0 & 31, 5);
        a[8 * i + 1] = mlk_decompress((b0 >> 5) | ((b1 & 3) << 3), 5);
        a[8 * i + 2] = mlk_decompress((b1 >> 2) & 31, 5);
        a[8 * i + 3] = mlk_decompress((b1 >> 7) | ((b2 & 15) << 1), 5);
        a[8 * i + 4] = mlk_decompress((b2 >> 4) | ((b3 & 1) << 4), 5);
        a[8 * i + 5] = mlk_decompress((b3 >> 1) & 31, 5);
        a[8 * i + 6] = mlk_decompress((b3 >> 6) | ((b4 & 7) << 2), 5);
        a[8 * i + 7] = mlk_decompress(b4 >> 3, 5);
    }
}

fn mlk1024_kpke_keygen(d: const u8[:], ek_pke: u8[:], dk_pke: u8[:]) {
    var zetas: i32[128] = [0; 128];
    var gammas: i32[128] = [0; 128];
    mlk_init_zetas(zetas, gammas);

    var g_in: u8[33] = [0; 33];
    for i in 0..32 { g_in[i] = d[i]; }
    g_in[32] = 4; // k = 4 (FIPS 203 final)
    var rho_sigma: u8[64] = [0; 64];
    honk_sha3_512(g_in, rho_sigma);
    let rho = rho_sigma[0..32];
    let sigma = rho_sigma[32..64];

    var s_hat: i32[1024] = [0; 1024];
    var e_hat: i32[1024] = [0; 1024];
    var tmp: i32[256] = [0; 256];
    for i in 0..4 {
        mlk_sample_cbd2(sigma, i as u8, tmp);
        mlk_ntt(tmp, zetas);
        for c in 0..256 { s_hat[i * 256 + c] = tmp[c]; }
        mlk_encode_12(tmp, dk_pke, i * 384);
    }
    for i in 0..4 {
        mlk_sample_cbd2(sigma, (4 + i) as u8, tmp);
        mlk_ntt(tmp, zetas);
        for c in 0..256 { e_hat[i * 256 + c] = tmp[c]; }
    }

    var a_ij: i32[256] = [0; 256];
    var t_i: i32[256] = [0; 256];
    var s_j: i32[256] = [0; 256];
    for i in 0..4 {
        for c in 0..256 { t_i[c] = 0; }
        for j in 0..4 {
            mlk_sample_ntt(rho, j as u8, i as u8, a_ij);
            for c in 0..256 { s_j[c] = s_hat[j * 256 + c]; }
            mlk_mul_ntt_acc(t_i, a_ij, s_j, gammas);
        }
        for c in 0..256 { t_i[c] = mlk_modq(t_i[c] + e_hat[i * 256 + c]); }
        mlk_encode_12(t_i, ek_pke, i * 384);
    }
    for i in 0..32 { ek_pke[1536 + i] = rho[i]; }
}

fn mlk1024_kpke_encrypt(ek_pke: const u8[:], m: const u8[:], r: const u8[:], ct: u8[:]) -> bool {
    var zetas: i32[128] = [0; 128];
    var gammas: i32[128] = [0; 128];
    mlk_init_zetas(zetas, gammas);

    var t_hat: i32[1024] = [0; 1024];
    var tmp: i32[256] = [0; 256];
    for i in 0..4 {
        if !mlk_decode_12_checked(ek_pke, i * 384, tmp, true) { return false; }
        for c in 0..256 { t_hat[i * 256 + c] = tmp[c]; }
    }
    let rho = ek_pke[1536..1568];

    var r_hat: i32[1024] = [0; 1024];
    for i in 0..4 {
        mlk_sample_cbd2(r, i as u8, tmp);
        mlk_ntt(tmp, zetas);
        for c in 0..256 { r_hat[i * 256 + c] = tmp[c]; }
    }

    var a_ji: i32[256] = [0; 256];
    var u_i: i32[256] = [0; 256];
    var e1_i: i32[256] = [0; 256];
    var r_j: i32[256] = [0; 256];
    for i in 0..4 {
        for c in 0..256 { u_i[c] = 0; }
        for j in 0..4 {
            mlk_sample_ntt(rho, i as u8, j as u8, a_ji);
            for c in 0..256 { r_j[c] = r_hat[j * 256 + c]; }
            mlk_mul_ntt_acc(u_i, a_ji, r_j, gammas);
        }
        mlk_inv_ntt(u_i, zetas);
        mlk_sample_cbd2(r, (4 + i) as u8, e1_i);
        for c in 0..256 { u_i[c] = mlk_modq(u_i[c] + e1_i[c]); }
        mlk_encode_11(u_i, ct, i * 352);
    }

    var v: i32[256] = [0; 256];
    var t_j: i32[256] = [0; 256];
    for j in 0..4 {
        for c in 0..256 {
            t_j[c] = t_hat[j * 256 + c];
            r_j[c] = r_hat[j * 256 + c];
        }
        mlk_mul_ntt_acc(v, t_j, r_j, gammas);
    }
    mlk_inv_ntt(v, zetas);
    var e2: i32[256] = [0; 256];
    mlk_sample_cbd2(r, 8, e2);
    var mu: i32[256] = [0; 256];
    mlk_decode_1(m, mu);
    for c in 0..256 { v[c] = mlk_modq(v[c] + e2[c] + mu[c]); }
    mlk_encode_5(v, ct, 1408);
    return true;
}

fn mlk1024_kpke_decrypt(dk_pke: const u8[:], ct: const u8[:], m_out: u8[:]) {
    var zetas: i32[128] = [0; 128];
    var gammas: i32[128] = [0; 128];
    mlk_init_zetas(zetas, gammas);

    var s_hat: i32[256] = [0; 256];
    var u_i: i32[256] = [0; 256];
    var dot: i32[256] = [0; 256];
    for i in 0..4 {
        let _ = mlk_decode_12_checked(dk_pke, i * 384, s_hat, false);
        mlk_decode_11(ct, i * 352, u_i);
        mlk_ntt(u_i, zetas);
        mlk_mul_ntt_acc(dot, s_hat, u_i, gammas);
    }
    mlk_inv_ntt(dot, zetas);

    var v: i32[256] = [0; 256];
    mlk_decode_5(ct, 1408, v);
    var w: i32[256] = [0; 256];
    for c in 0..256 { w[c] = mlk_modq(v[c] - dot[c]); }
    mlk_encode_1(w, m_out);
}

fn honk_mlkem1024_keygen(d: const u8[:], z: const u8[:], ek: u8[:], dk: u8[:]) {
    mlk1024_kpke_keygen(d, ek, dk[0..1536]);
    for i in 0..1568 { dk[1536 + i] = ek[i]; }
    var h_ek: u8[32] = [0; 32];
    honk_sha3_256(ek[0..1568], h_ek);
    for i in 0..32 { dk[3104 + i] = h_ek[i]; }
    for i in 0..32 { dk[3136 + i] = z[i]; }
}

fn honk_mlkem1024_encaps(ek: const u8[:], m: const u8[:], ct: u8[:], ss: u8[:]) -> bool {
    if ek.len < 1568 || m.len < 32 || ct.len < 1568 || ss.len < 32 { return false; }
    var g_in: u8[64] = [0; 64];
    for i in 0..32 { g_in[i] = m[i]; }
    honk_sha3_256(ek[0..1568], g_in[32..64]);
    var kr: u8[64] = [0; 64];
    honk_sha3_512(g_in, kr);
    if !mlk1024_kpke_encrypt(ek[0..1568], m[0..32], kr[32..64], ct) { return false; }
    for i in 0..32 { ss[i] = kr[i]; }
    return true;
}

fn honk_mlkem1024_decaps(dk: const u8[:], ct: const u8[:], ss: u8[:]) {
    let dk_pke = dk[0..1536];
    let ek_pke = dk[1536..3104];
    let h_ek   = dk[3104..3136];
    let z      = dk[3136..3168];

    var m_p: u8[32] = [0; 32];
    mlk1024_kpke_decrypt(dk_pke, ct[0..1568], m_p);

    var g_in: u8[64] = [0; 64];
    for i in 0..32 { g_in[i] = m_p[i]; }
    for i in 0..32 { g_in[32 + i] = h_ek[i]; }
    var kr_p: u8[64] = [0; 64];
    honk_sha3_512(g_in, kr_p);

    var j_in: u8[1600] = [0; 1600];
    for i in 0..32 { j_in[i] = z[i]; }
    for i in 0..1568 { j_in[32 + i] = ct[i]; }
    var k_bar: u8[32] = [0; 32];
    honk_shake256(j_in, k_bar, 32);

    var ct_p: u8[1568] = [0; 1568];
    let _ = mlk1024_kpke_encrypt(ek_pke, m_p, kr_p[32..64], ct_p);

    var diff: u32 = 0;
    for i in 0..1568 { diff = diff | (ct[i] ^ ct_p[i]); }
    let nz = ((diff | (0 - diff)) >> 31) & 1;
    let mask = ((0 - nz) & 255) as u8;
    for i in 0..32 {
        ss[i] = (kr_p[i] & (mask ^ 255)) | (k_bar[i] & mask);
    }
}
