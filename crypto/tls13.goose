// honk: Pure-Goose TLS 1.3 Record Layer, Handshake State Machine, SHA-256, HKDF & ChaCha20-Poly1305 AEAD.
//
// Zero OpenSSL, zero C crypto FFI. Security-critical framing, state transitions, AEAD nonce
// non-wrap, and constant-time MAC tag verification are guarded by zero-axiom AnTT-verified
// contracts in `core/honk_core.goose` (`honk_tls_record_ok`, `honk_tls_state_step`,
// `honk_tls_nonce_ok`, `honk_ct_eq_ok`).

import core.honk_core;
import crypto.aes_gcm;
import crypto.sha384;

const TLS_CS_AES_128_GCM_SHA256: i32       = 0x1301;
const TLS_CS_AES_256_GCM_SHA384: i32       = 0x1302;
const TLS_CS_CHACHA20_POLY1305_SHA256: i32 = 0x1303;

const TLS_GRP_SECP384R1: i32               = 0x0018;
const TLS_GRP_X25519: i32                  = 0x001d;
const TLS_GRP_MLKEM1024: i32               = 0x0202;
const TLS_GRP_X25519MLKEM768: i32          = 0x11ec;
const TLS_GRP_SECP384R1_MLKEM1024: i32     = 0x11ed;

const TLS_SIG_ECDSA_SECP384R1_SHA384: i32  = 0x0503;
const TLS_SIG_ED25519: i32                 = 0x0807;
const TLS_SIG_MLDSA87: i32                 = 0x0906;

const TLS_REC_CCS: i32       = 20;
const TLS_REC_ALERT: i32     = 21;
const TLS_REC_HANDSHAKE: i32 = 22;
const TLS_REC_APPDATA: i32   = 23;

const TLS_ST_START: i32         = 0;
const TLS_ST_RECVD_CH: i32      = 1;
const TLS_ST_WAIT_FINISHED: i32 = 2;
const TLS_ST_CONNECTED: i32     = 3;
const TLS_ST_CLOSED: i32        = 4;

fn tls_rotl32(x: u32, n: u32) -> u32 {
    return (x << n) | (x >> (32 - n));
}

fn tls_rotr32(x: u32, n: u32) -> u32 {
    return (x >> n) | (x << (32 - n));
}

fn tls_ld_u32_le(b: const u8[:], off: i64) -> u32 {
    return (b[off] as u32)
         | ((b[off + 1] as u32) << 8)
         | ((b[off + 2] as u32) << 16)
         | ((b[off + 3] as u32) << 24);
}

fn tls_st_u32_le(b: u8[:], off: i64, v: u32) {
    b[off]     = (v & 255) as u8;
    b[off + 1] = ((v >> 8) & 255) as u8;
    b[off + 2] = ((v >> 16) & 255) as u8;
    b[off + 3] = ((v >> 24) & 255) as u8;
}

fn tls_ld_u32_be(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24)
         | ((b[off + 1] as u32) << 16)
         | ((b[off + 2] as u32) << 8)
         | (b[off + 3] as u32);
}

fn tls_st_u32_be(b: u8[:], off: i64, v: u32) {
    b[off]     = ((v >> 24) & 255) as u8;
    b[off + 1] = ((v >> 16) & 255) as u8;
    b[off + 2] = ((v >> 8) & 255) as u8;
    b[off + 3] = (v & 255) as u8;
}

// ---- 1. SHA-256 (FIPS 180-4) & HMAC-SHA256 / HKDF-SHA256 (RFC 5869) ----

fn sha256_compress(h: u32[:], blk: const u8[:], boff: i64) {
    let K: u32[64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    var w: u32[64] = [0; 64];
    for i in 0..16 { w[i] = tls_ld_u32_be(blk, boff + i * 4); }
    for i in 16..64 {
        let s0 = tls_rotr32(w[i - 15], 7) ^ tls_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = tls_rotr32(w[i - 2], 17) ^ tls_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hv = h[7];
    for i in 0..64 {
        let S1 = tls_rotr32(e, 6) ^ tls_rotr32(e, 11) ^ tls_rotr32(e, 25);
        let ch = (e & f) ^ ((e ^ 0xFFFFFFFF) & g);
        let t1 = hv + S1 + ch + K[i] + w[i];
        let S0 = tls_rotr32(a, 2) ^ tls_rotr32(a, 13) ^ tls_rotr32(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hv = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] = h[0] + a; h[1] = h[1] + b; h[2] = h[2] + c; h[3] = h[3] + d;
    h[4] = h[4] + e; h[5] = h[5] + f; h[6] = h[6] + g; h[7] = h[7] + hv;
}

fn tls_sha256(msg: const u8[:], out: u8[:]) {
    var h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    let n = msg.len;
    var off: i64 = 0;
    while off + 64 <= n {
        sha256_compress(h, msg, off);
        off = off + 64;
    }
    var pbuf: u8[128] = [0; 128];
    let rem = n - off;
    for i in 0..rem { pbuf[i] = msg[off + i]; }
    pbuf[rem] = 0x80;
    let total_pad: i64 = if rem < 56 { 64 } else { 128 };
    let bit_len = (n as u64) * 8;
    for i in 0..8 {
        pbuf[total_pad - 1 - i] = ((bit_len >> ((i * 8) as u64)) & 255) as u8;
    }
    sha256_compress(h, pbuf, 0);
    if total_pad == 128 { sha256_compress(h, pbuf, 64); }
    for i in 0..8 { tls_st_u32_be(out, i * 4, h[i]); }
}

fn tls_hmac_sha256(key: const u8[:], msg: const u8[:], out: u8[:]) {
    var kblk: u8[64] = [0; 64];
    if key.len > 64 {
        tls_sha256(key, kblk);
    } else {
        for i in 0..key.len { kblk[i] = key[i]; }
    }
    var inner: u8[>..] = [];
    inner.resize(64 + msg.len, 0);
    for i in 0..64 { inner[i] = kblk[i] ^ 0x36; }
    for i in 0..msg.len { inner[64 + i] = msg[i]; }
    var ihash: u8[32] = [0; 32];
    tls_sha256(inner, ihash);

    var outer: u8[96] = [0; 96];
    for i in 0..64 { outer[i] = kblk[i] ^ 0x5c; }
    for i in 0..32 { outer[64 + i] = ihash[i]; }
    tls_sha256(outer, out);
}

// RFC 5869 §2.2 HKDF-Extract(salt, ikm) = HMAC-SHA256(salt, ikm).
fn tls_hkdf_extract(salt: const u8[:], ikm: const u8[:], prk: u8[:]) {
    tls_hmac_sha256(salt, ikm, prk);
}

// RFC 8446 §7.1 HKDF-Expand-Label (guarded by AnTT `honk_hkdf_len_ok`).
fn tls_hkdf_expand_label(secret: const u8[:], label: const u8[:], ctx_hash: const u8[:], out: u8[:], out_len: i64) {
    if !honk_hkdf_len_ok(out_len as i32) { return; }
    var info: u8[>..] = [];
    info.push(((out_len >> 8) & 255) as u8);
    info.push((out_len & 255) as u8);
    let flen = 6 + label.len;
    info.push(flen as u8);
    let pref = "tls13 ";
    for i in 0..6 { info.push(pref[i]); }
    for i in 0..label.len { info.push(label[i]); }
    info.push(ctx_hash.len as u8);
    for i in 0..ctx_hash.len { info.push(ctx_hash[i]); }
    info.push(1); // counter = 0x01
    var t1: u8[32] = [0; 32];
    tls_hmac_sha256(secret, info, t1);
    let take = if out_len < 32 { out_len } else { 32 };
    for i in 0..take { out[i] = t1[i]; }
}

// RFC 8446 §7.1 Derive-Secret(Secret, Label, TranscriptHash) -> 32 B.
fn tls_derive_secret(secret: const u8[:], label: const u8[:], transcript_hash: const u8[:], out: u8[:]) {
    tls_hkdf_expand_label(secret, label, transcript_hash, out, 32);
}

// Full RFC 8446 §7.1 TLS 1.3 Key Schedule from X25519 shared secret + transcript hash.
// Produces client_app_secret, server_app_secret, and finished_key (all 32 B).
fn honk_tls13_key_schedule(
    shared_secret: const u8[:], transcript_hash: const u8[:],
    c_app_secret: u8[:], s_app_secret: u8[:], finished_key: u8[:]
) {
    var zeros32: u8[32] = [0; 32];
    var empty: u8[0] = [];
    var empty_hash: u8[32] = [0; 32];
    tls_sha256(empty, empty_hash);

    // 1. Early Secret = HKDF-Extract(0, 0)
    var early: u8[32] = [0; 32];
    tls_hkdf_extract(zeros32, zeros32, early);

    // 2. Handshake Secret = HKDF-Extract(Derive-Secret(early, "derived", ""), shared_secret)
    var derived1: u8[32] = [0; 32];
    tls_derive_secret(early, "derived", empty_hash, derived1);
    var hs_secret: u8[32] = [0; 32];
    tls_hkdf_extract(derived1, shared_secret, hs_secret);

    var s_hs: u8[32] = [0; 32];
    tls_derive_secret(hs_secret, "s hs traffic", transcript_hash, s_hs);
    tls_hkdf_expand_label(s_hs, "finished", empty, finished_key, 32);

    // 3. Master Secret = HKDF-Extract(Derive-Secret(hs_secret, "derived", ""), 0)
    var derived2: u8[32] = [0; 32];
    tls_derive_secret(hs_secret, "derived", empty_hash, derived2);
    var master: u8[32] = [0; 32];
    tls_hkdf_extract(derived2, zeros32, master);

    tls_derive_secret(master, "c ap traffic", transcript_hash, c_app_secret);
    tls_derive_secret(master, "s ap traffic", transcript_hash, s_app_secret);
}

// ---- 2. ChaCha20-Poly1305 AEAD (RFC 8439) ----

fn chacha_qr(s: u32[:], a: i64, b: i64, c: i64, d: i64) {
    s[a] = s[a] + s[b]; s[d] = tls_rotl32(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d]; s[b] = tls_rotl32(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b]; s[d] = tls_rotl32(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d]; s[b] = tls_rotl32(s[b] ^ s[c], 7);
}

fn chacha20_block(key: const u8[:], counter: u32, nonce: const u8[:], out: u8[:]) {
    var st: u32[16] = [0; 16];
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for i in 0..8 { st[4 + i] = tls_ld_u32_le(key, i * 4); }
    st[12] = counter;
    st[13] = tls_ld_u32_le(nonce, 0);
    st[14] = tls_ld_u32_le(nonce, 4);
    st[15] = tls_ld_u32_le(nonce, 8);
    var ws: u32[16] = [0; 16];
    for i in 0..16 { ws[i] = st[i]; }
    for _ in 0..10 {
        chacha_qr(ws, 0, 4,  8, 12); chacha_qr(ws, 1, 5,  9, 13);
        chacha_qr(ws, 2, 6, 10, 14); chacha_qr(ws, 3, 7, 11, 15);
        chacha_qr(ws, 0, 5, 10, 15); chacha_qr(ws, 1, 6, 11, 12);
        chacha_qr(ws, 2, 7,  8, 13); chacha_qr(ws, 3, 4,  9, 14);
    }
    for i in 0..16 { tls_st_u32_le(out, i * 4, ws[i] + st[i]); }
}

fn chacha20_xor(key: const u8[:], counter: u32, nonce: const u8[:], inp: const u8[:], out: u8[:], n: i64) {
    var ks: u8[64] = [0; 64];
    var off: i64 = 0;
    var ctr = counter;
    while off < n {
        chacha20_block(key, ctr, nonce, ks);
        let take = if n - off < 64 { n - off } else { 64 };
        for i in 0..take { out[off + i] = inp[off + i] ^ ks[i]; }
        off = off + take;
        ctr = ctr + 1;
    }
}

// Poly1305 (RFC 8439 §2.5, radix-2^26 limbs in u64, constant-time).
fn poly1305_mac(otk: const u8[:], msg: const u8[:], mlen: i64, tag: u8[:]) {
    let r0 = (tls_ld_u32_le(otk, 0) as u64) & 0x3ffffff;
    let r1 = ((tls_ld_u32_le(otk, 3) >> 2) as u64) & 0x3ffff03;
    let r2 = ((tls_ld_u32_le(otk, 6) >> 4) as u64) & 0x3ffc0ff;
    let r3 = ((tls_ld_u32_le(otk, 9) >> 6) as u64) & 0x3f03fff;
    let r4 = ((tls_ld_u32_le(otk, 12) >> 8) as u64) & 0x00fffff;

    let s1 = r1 * 5; let s2 = r2 * 5; let s3 = r3 * 5; let s4 = r4 * 5;
    var h0: u64 = 0; var h1: u64 = 0; var h2: u64 = 0; var h3: u64 = 0; var h4: u64 = 0;

    var off: i64 = 0;
    while off < mlen {
        var blk: u8[17] = [0; 17];
        let take = if mlen - off < 16 { mlen - off } else { 16 };
        for i in 0..take { blk[i] = msg[off + i]; }
        blk[take] = 1;
        off = off + take;

        let t0 = tls_ld_u32_le(blk, 0) as u64;
        let t1 = tls_ld_u32_le(blk, 4) as u64;
        let t2 = tls_ld_u32_le(blk, 8) as u64;
        let t3 = tls_ld_u32_le(blk, 12) as u64;
        let hibit = (blk[16] as u64) << 24;

        h0 = h0 + (t0 & 0x3ffffff);
        h1 = h1 + (((t0 >> 26) | (t1 << 6)) & 0x3ffffff);
        h2 = h2 + (((t1 >> 20) | (t2 << 12)) & 0x3ffffff);
        h3 = h3 + (((t2 >> 14) | (t3 << 18)) & 0x3ffffff);
        h4 = h4 + ((t3 >> 8) | hibit);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        var c = d0 >> 26; h0 = d0 & 0x3ffffff;
        let d1c = d1 + c; c = d1c >> 26; h1 = d1c & 0x3ffffff;
        let d2c = d2 + c; c = d2c >> 26; h2 = d2c & 0x3ffffff;
        let d3c = d3 + c; c = d3c >> 26; h3 = d3c & 0x3ffffff;
        let d4c = d4 + c; c = d4c >> 26; h4 = d4c & 0x3ffffff;
        h0 = h0 + c * 5;  c = h0 >> 26;  h0 = h0 & 0x3ffffff;
        h1 = h1 + c;
    }

    // Final carry + conditional subtract p = 2^130 - 5
    var c = h1 >> 26; h1 = h1 & 0x3ffffff;
    h2 = h2 + c; c = h2 >> 26; h2 = h2 & 0x3ffffff;
    h3 = h3 + c; c = h3 >> 26; h3 = h3 & 0x3ffffff;
    h4 = h4 + c; c = h4 >> 26; h4 = h4 & 0x3ffffff;
    h0 = h0 + c * 5; c = h0 >> 26; h0 = h0 & 0x3ffffff;
    h1 = h1 + c;

    var g0 = h0 + 5; c = g0 >> 26; g0 = g0 & 0x3ffffff;
    var g1 = h1 + c; c = g1 >> 26; g1 = g1 & 0x3ffffff;
    var g2 = h2 + c; c = g2 >> 26; g2 = g2 & 0x3ffffff;
    var g3 = h3 + c; c = g3 >> 26; g3 = g3 & 0x3ffffff;
    let g4 = h4 + c - (1 << 26);

    let mask = (g4 >> 63) - 1;
    let nmask = mask ^ 0xFFFFFFFFFFFFFFFF;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = ((h0) | (h1 << 26)) & 0xFFFFFFFF;
    let f1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFF;
    let f2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFF;
    let f3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFF;

    let p0 = f0 + (tls_ld_u32_le(otk, 16) as u64);
    let p1 = f1 + (tls_ld_u32_le(otk, 20) as u64) + (p0 >> 32);
    let p2 = f2 + (tls_ld_u32_le(otk, 24) as u64) + (p1 >> 32);
    let p3 = f3 + (tls_ld_u32_le(otk, 28) as u64) + (p2 >> 32);

    tls_st_u32_le(tag, 0,  (p0 & 0xFFFFFFFF) as u32);
    tls_st_u32_le(tag, 4,  (p1 & 0xFFFFFFFF) as u32);
    tls_st_u32_le(tag, 8,  (p2 & 0xFFFFFFFF) as u32);
    tls_st_u32_le(tag, 12, (p3 & 0xFFFFFFFF) as u32);
}

fn tls_aead_build_mac_data(aad: const u8[:], ct: const u8[:], ct_len: i64, out: u8[>..]&) {
    out.resize(0, 0);
    for i in 0..aad.len { out.push(aad[i]); }
    let pad_a = (16 - (aad.len & 15)) & 15;
    for _ in 0..pad_a { out.push(0); }
    for i in 0..ct_len { out.push(ct[i]); }
    let pad_c = (16 - (ct_len & 15)) & 15;
    for _ in 0..pad_c { out.push(0); }
    var lb: u8[8] = [0; 8];
    tls_st_u32_le(lb, 0, (aad.len & 0xFFFFFFFF) as u32);
    tls_st_u32_le(lb, 4, ((aad.len >> 32) & 0xFFFFFFFF) as u32);
    for i in 0..8 { out.push(lb[i]); }
    tls_st_u32_le(lb, 0, (ct_len & 0xFFFFFFFF) as u32);
    tls_st_u32_le(lb, 4, ((ct_len >> 32) & 0xFFFFFFFF) as u32);
    for i in 0..8 { out.push(lb[i]); }
}

fn tls_chacha20_poly1305_seal(
    key: const u8[:], nonce: const u8[:], aad: const u8[:],
    pt: const u8[:], ct: u8[:], tag: u8[:]
) {
    var otk: u8[64] = [0; 64];
    chacha20_block(key, 0, nonce, otk);
    chacha20_xor(key, 1, nonce, pt, ct, pt.len);
    var mac_in: u8[>..] = [];
    tls_aead_build_mac_data(aad, ct, pt.len, mac_in);
    poly1305_mac(otk, mac_in, mac_in.len, tag);
}

// Constant-time AEAD open guarded by AnTT-verified `honk_ct_eq_ok`.
fn tls_chacha20_poly1305_open(
    key: const u8[:], nonce: const u8[:], aad: const u8[:],
    ct: const u8[:], ct_len: i64, tag: const u8[:], pt: u8[:]
) -> bool {
    var otk: u8[64] = [0; 64];
    chacha20_block(key, 0, nonce, otk);
    var mac_in: u8[>..] = [];
    tls_aead_build_mac_data(aad, ct, ct_len, mac_in);
    var expect: u8[16] = [0; 16];
    poly1305_mac(otk, mac_in, mac_in.len, expect);
    var diff: i32 = 0;
    for i in 0..16 {
        diff = diff | ((expect[i] ^ tag[i]) as i32);
    }
    if !honk_ct_eq_ok(diff) { return false; }
    chacha20_xor(key, 1, nonce, ct, pt, ct_len);
    return true;
}

// ---- 3. AnTT-Guarded TLS 1.3 Record Layer & Handshake State Machine (RFC 8446) ----

struct HonkTlsConn {
    state: i32,
    cipher_suite: i32,
    tx_seq: i32,
    rx_seq: i32,
    max_seq: i32,
    tx_key: u8[32],
    tx_iv: u8[12],
    rx_key: u8[32],
    rx_iv: u8[12],
}

fn honk_tls_init_cs(tc: HonkTlsConn&, cipher_suite: i32, tx_secret: const u8[:], rx_secret: const u8[:]) {
    tc.state = TLS_ST_START;
    tc.cipher_suite = cipher_suite;
    tc.tx_seq = 0;
    tc.rx_seq = 0;
    tc.max_seq = 1073741824; // 2^30 records before mandatory KeyUpdate
    let klen: i64 = if cipher_suite == TLS_CS_AES_128_GCM_SHA256 { 16 } else { 32 };
    var empty: u8[0] = [];
    if cipher_suite == TLS_CS_AES_256_GCM_SHA384 {
        tls_hkdf_expand_label_384(tx_secret, "key", empty, tc.tx_key, klen);
        tls_hkdf_expand_label_384(tx_secret, "iv",  empty, tc.tx_iv,  12);
        tls_hkdf_expand_label_384(rx_secret, "key", empty, tc.rx_key, klen);
        tls_hkdf_expand_label_384(rx_secret, "iv",  empty, tc.rx_iv,  12);
    } else {
        tls_hkdf_expand_label(tx_secret, "key", empty, tc.tx_key, klen);
        tls_hkdf_expand_label(tx_secret, "iv",  empty, tc.tx_iv,  12);
        tls_hkdf_expand_label(rx_secret, "key", empty, tc.rx_key, klen);
        tls_hkdf_expand_label(rx_secret, "iv",  empty, tc.rx_iv,  12);
    }
}

fn honk_tls_init(tc: HonkTlsConn&, tx_secret: const u8[:], rx_secret: const u8[:]) {
    honk_tls_init_cs(tc, TLS_CS_CHACHA20_POLY1305_SHA256, tx_secret, rx_secret);
}

// Advance TLS 1.3 state machine via AnTT-verified `honk_tls_state_step`.
fn honk_tls_step(tc: HonkTlsConn&, msg_type: i32) -> bool {
    tc.state = honk_tls_state_step(tc.state, msg_type);
    return tc.state != TLS_ST_CLOSED;
}

fn tls_make_nonce(iv: const u8[:], seq: i32, out: u8[:]) {
    for i in 0..12 { out[i] = iv[i]; }
    out[8]  = out[8]  ^ (((seq >> 24) & 255) as u8);
    out[9]  = out[9]  ^ (((seq >> 16) & 255) as u8);
    out[10] = out[10] ^ (((seq >> 8) & 255) as u8);
    out[11] = out[11] ^ ((seq & 255) as u8);
}

// Seal a TLS 1.3 TLSCiphertext record (RFC 8446 §5.2): 5-byte header + ciphertext + 16-byte tag.
fn honk_tls_seal_record(tc: HonkTlsConn&, inner_type: u8, pt: const u8[:], out_rec: u8[>..]&) -> bool {
    if pt.len > 16384 { return false; }
    if !honk_tls_nonce_ok(tc.tx_seq, tc.max_seq) { return false; }
    let inner_len = pt.len + 1;
    let payload_len = inner_len + 16;
    out_rec.resize(5 + payload_len, 0);
    out_rec[0] = TLS_REC_APPDATA as u8;
    out_rec[1] = 0x03;
    out_rec[2] = 0x03;
    out_rec[3] = ((payload_len >> 8) & 255) as u8;
    out_rec[4] = (payload_len & 255) as u8;

    var inner: u8[>..] = [];
    inner.resize(inner_len, 0);
    for i in 0..pt.len { inner[i] = pt[i]; }
    inner[pt.len] = inner_type;

    var nonce: u8[12] = [0; 12];
    tls_make_nonce(tc.tx_iv, tc.tx_seq, nonce);
    tc.tx_seq = tc.tx_seq + 1;

    var ct: u8[>..] = []; ct.resize(inner_len, 0);
    var tag: u8[16] = [0; 16];
    if tc.cipher_suite == TLS_CS_AES_256_GCM_SHA384 {
        honk_aes256_gcm_seal(tc.tx_key, nonce, out_rec[0..5], inner, ct, tag);
    } else if tc.cipher_suite == TLS_CS_AES_128_GCM_SHA256 {
        honk_aes128_gcm_seal(tc.tx_key[0..16], nonce, out_rec[0..5], inner, ct, tag);
    } else {
        tls_chacha20_poly1305_seal(tc.tx_key, nonce, out_rec[0..5], inner, ct, tag);
    }
    for i in 0..inner_len { out_rec[5 + i] = ct[i]; }
    for i in 0..16 { out_rec[5 + inner_len + i] = tag[i]; }
    return true;
}

// Validate & open a TLS 1.3 TLSCiphertext record guarded by `honk_tls_record_ok`,
// `honk_tls_nonce_ok`, `honk_ct_eq_ok`, and `honk_tls_state_step`.
fn honk_tls_open_record(tc: HonkTlsConn&, rec: const u8[:], out_pt: u8[>..]&, out_inner_type: i32[:]) -> bool {
    if rec.len < 5 { return false; }
    let rtype = rec[0] as i32;
    let ver = ((rec[1] as i32) << 8) | rec[2];
    let plen = ((rec[3] as i32) << 8) | rec[4];
    if !honk_tls_record_ok(rtype, ver, plen, rec.len as i32) { return false; }
    if rtype != TLS_REC_APPDATA || plen < 17 { return false; }
    if !honk_tls_nonce_ok(tc.rx_seq, tc.max_seq) { return false; }

    var nonce: u8[12] = [0; 12];
    tls_make_nonce(tc.rx_iv, tc.rx_seq, nonce);
    tc.rx_seq = tc.rx_seq + 1;

    let inner_len = (plen - 16) as i64;
    var inner: u8[>..] = []; inner.resize(inner_len, 0);
    let open_ok = if tc.cipher_suite == TLS_CS_AES_256_GCM_SHA384 {
        honk_aes256_gcm_open(tc.rx_key, nonce, rec[0..5], rec[5 .. 5 + inner_len], inner_len, rec[5 + inner_len .. 5 + inner_len + 16], inner)
    } else if tc.cipher_suite == TLS_CS_AES_128_GCM_SHA256 {
        honk_aes128_gcm_open(tc.rx_key[0..16], nonce, rec[0..5], rec[5 .. 5 + inner_len], inner_len, rec[5 + inner_len .. 5 + inner_len + 16], inner)
    } else {
        tls_chacha20_poly1305_open(tc.rx_key, nonce, rec[0..5], rec[5 .. 5 + inner_len], inner_len, rec[5 + inner_len .. 5 + inner_len + 16], inner)
    };
    if !open_ok {
        tc.state = TLS_ST_CLOSED;
        return false;
    }
    // Strip RFC 8446 §5.4 trailing zero padding to recover inner content type
    var end = inner_len - 1;
    while end > 0 && inner[end] == 0 { end = end - 1; }
    let itype = inner[end] as i32;
    if !honk_tls_step(tc, itype) { return false; }
    out_inner_type[0] = itype;
    out_pt.resize(end, 0);
    for i in 0..end { out_pt[i] = inner[i]; }
    return true;
}
