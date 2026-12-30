// honk: Pure-Goose SHA-384, HMAC-SHA384 & HKDF-SHA384 (FIPS 180-4 + RFC 5869 + RFC 8446 / CNSA 2.0).
//
// Zero OpenSSL, zero C crypto FFI. Used by TLS_AES_256_GCM_SHA384 (0x1302).

fn sha384_rotr64(x: u64, n: u64) -> u64 {
    return (x >> n) | (x << (64 - n));
}

fn sha384_ld_u64_be(b: const u8[:], off: i64) -> u64 {
    var v: u64 = 0;
    for i in 0..8 { v = (v << 8) | (b[off + i] as u64); }
    return v;
}

fn sha384_st_u64_be(b: u8[:], off: i64, v: u64) {
    for i in 0..8 { b[off + 7 - i] = ((v >> ((i * 8) as u64)) & 255) as u8; }
}

fn sha384_compress(h: u64[:], blk: const u8[:], boff: i64) {
    let k: u64[80] = [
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
    for i in 0..16 { w[i] = sha384_ld_u64_be(blk, boff + i * 8); }
    for i in 16..80 {
        let s0 = sha384_rotr64(w[i - 15], 1) ^ sha384_rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        let s1 = sha384_rotr64(w[i - 2], 19) ^ sha384_rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 0..80 {
        let S1 = sha384_rotr64(e, 14) ^ sha384_rotr64(e, 18) ^ sha384_rotr64(e, 41);
        let ch = (e & f) ^ ((e ^ 0xFFFFFFFFFFFFFFFF) & g);
        let t1 = hh + S1 + ch + k[i] + w[i];
        let S0 = sha384_rotr64(a, 28) ^ sha384_rotr64(a, 34) ^ sha384_rotr64(a, 39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] = h[0] + a; h[1] = h[1] + b; h[2] = h[2] + c; h[3] = h[3] + d;
    h[4] = h[4] + e; h[5] = h[5] + f; h[6] = h[6] + g; h[7] = h[7] + hh;
}

fn tls_sha384(msg: const u8[:], out: u8[:]) {
    var h: u64[8] = [
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4
    ];
    let n = msg.len;
    var off: i64 = 0;
    while off + 128 <= n {
        sha384_compress(h, msg, off);
        off = off + 128;
    }
    var pbuf: u8[256] = [0; 256];
    let rem = n - off;
    for i in 0..rem { pbuf[i] = msg[off + i]; }
    pbuf[rem] = 0x80;
    let total_pad = if rem + 1 + 16 <= 128 { 128 } else { 256 };
    let bit_len = (n as u64) * 8;
    // 128-bit big-endian bit length: upper 64 bits = 0, lower 64 bits at total_pad - 8
    sha384_st_u64_be(pbuf, total_pad - 8, bit_len);
    sha384_compress(h, pbuf, 0);
    if total_pad == 256 { sha384_compress(h, pbuf, 128); }
    for i in 0..6 { sha384_st_u64_be(out, i * 8, h[i]); }
}

fn tls_hmac_sha384(key: const u8[:], msg: const u8[:], out: u8[:]) {
    var kblk: u8[128] = [0; 128];
    if key.len > 128 {
        tls_sha384(key, kblk);
    } else {
        for i in 0..key.len { kblk[i] = key[i]; }
    }
    var inner: u8[>..] = [];
    inner.resize(128 + msg.len, 0);
    for i in 0..128 { inner[i] = kblk[i] ^ 0x36; }
    for i in 0..msg.len { inner[128 + i] = msg[i]; }
    var ihash: u8[48] = [0; 48];
    tls_sha384(inner, ihash);
    var outer: u8[176] = [0; 176];
    for i in 0..128 { outer[i] = kblk[i] ^ 0x5c; }
    for i in 0..48 { outer[128 + i] = ihash[i]; }
    tls_sha384(outer, out);
}

fn tls_hkdf_extract_384(salt: const u8[:], ikm: const u8[:], prk: u8[:]) {
    tls_hmac_sha384(salt, ikm, prk);
}

fn tls_hkdf_expand_label_384(secret: const u8[:], label: const u8[:], context: const u8[:], out: u8[:], out_len: i64) {
    if out_len <= 0 || out_len > 48 || out.len < out_len { return; }
    let full_len = 6 + label.len;
    var info: u8[>..] = [];
    info.push(((out_len >> 8) & 255) as u8);
    info.push((out_len & 255) as u8);
    info.push((full_len & 255) as u8);
    let pfx: const u8[:] = "tls13 ";
    for i in 0..6 { info.push(pfx[i]); }
    for i in 0..label.len { info.push(label[i]); }
    info.push((context.len & 255) as u8);
    for i in 0..context.len { info.push(context[i]); }
    info.push(1); // counter = 0x01 (out_len <= 48)
    var t1: u8[48] = [0; 48];
    tls_hmac_sha384(secret, info, t1);
    for i in 0..out_len { out[i] = t1[i]; }
}
