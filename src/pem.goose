// honk: Pure-Goose Base64 + Let's Encrypt PEM Certificate Chain & PKCS#8 Ed25519 Key Loader.
//
// Loads standard Let's Encrypt / certbot / OpenSSL PEM files directly:
//   - `fullchain.pem` (`-----BEGIN CERTIFICATE-----`, leaf + intermediate chain)
//   - `privkey.pem`   (`-----BEGIN PRIVATE KEY-----`, RFC 8410 PKCS#8 Ed25519 OID 1.3.101.112)

import os;
import ed25519;

root struct HonkTlsCerts {
    certs_der: u8[>..],
    cert_offs: i64[8],
    cert_lens: i64[8],
    n_certs: i64,
    ed_seed: u8[32],
    ed_pk: u8[32],
    loaded: bool,
}

fn pem_b64_val(c: u8) -> i32 {
    if c >= 65 && c <= 90  { return (c - 65) as i32; }       // A-Z
    if c >= 97 && c <= 122 { return (c - 71) as i32; }       // a-z
    if c >= 48 && c <= 57  { return (c + 4) as i32; }        // 0-9
    if c == 43 { return 62; }                                // '+'
    if c == 47 { return 63; }                                // '/'
    return -1;
}

fn pem_b64_decode(inp: const u8[:], a: i64, b: i64, out: u8[>..]&) -> i64 {
    let start_len = out.len;
    var acc: u32 = 0;
    var bits: i32 = 0;
    for i in a..b {
        let c = inp[i];
        if c == 61 { break; } // '=' padding
        let v = pem_b64_val(c);
        if v < 0 { continue; }
        acc = (acc << 6) | (v as u32);
        bits = bits + 6;
        if bits >= 8 {
            bits = bits - 8;
            out.push(((acc >> (bits as u32)) & 255) as u8);
        }
    }
    return out.len - start_len;
}

fn pem_find_marker(buf: const u8[:], start: i64, pat: const u8[:]) -> i64 {
    if buf.len < pat.len || start > buf.len - pat.len { return -1; }
    for i in start..(buf.len - pat.len + 1) {
        var ok = true;
        for j in 0..pat.len {
            if buf[i + j] != pat[j] { ok = false; break; }
        }
        if ok { return i; }
    }
    return -1;
}

// Parse all `-----BEGIN CERTIFICATE-----` blocks from a Let's Encrypt `fullchain.pem`.
fn honk_pem_load_chain(pem: const u8[:], tc: HonkTlsCerts&) -> bool {
    tc.certs_der.resize(0, 0);
    tc.n_certs = 0;
    let beg = "-----BEGIN CERTIFICATE-----";
    let endm = "-----END CERTIFICATE-----";
    var pos: i64 = 0;
    while tc.n_certs < 8 {
        let b0 = pem_find_marker(pem, pos, beg);
        if b0 < 0 { break; }
        let body_start = b0 + beg.len;
        let e0 = pem_find_marker(pem, body_start, endm);
        if e0 < 0 { break; }
        let off = tc.certs_der.len;
        let dlen = pem_b64_decode(pem, body_start, e0, tc.certs_der);
        if dlen > 0 {
            tc.cert_offs[tc.n_certs] = off;
            tc.cert_lens[tc.n_certs] = dlen;
            tc.n_certs = tc.n_certs + 1;
        }
        pos = e0 + endm.len;
    }
    return tc.n_certs > 0;
}

// Parse RFC 8410 PKCS#8 Ed25519 `-----BEGIN PRIVATE KEY-----` (OID 1.3.101.112 = 06 03 2b 65 70).
fn honk_pem_load_ed25519_key(pem: const u8[:], tc: HonkTlsCerts&) -> bool {
    let beg = "-----BEGIN PRIVATE KEY-----";
    let endm = "-----END PRIVATE KEY-----";
    let b0 = pem_find_marker(pem, 0, beg);
    if b0 < 0 { return false; }
    let e0 = pem_find_marker(pem, b0 + beg.len, endm);
    if e0 < 0 { return false; }
    var der: u8[>..] = [];
    let dlen = pem_b64_decode(pem, b0 + beg.len, e0, der);
    if dlen < 48 { return false; }
    // Verify Ed25519 OID bytes `06 03 2b 65 70` followed by `04 22 04 20 <32-byte seed>`
    var found_oid = false;
    var seed_off: i64 = -1;
    for i in 0..(dlen - 36) {
        if der[i] == 0x06 && der[i + 1] == 0x03 && der[i + 2] == 0x2b && der[i + 3] == 0x65 && der[i + 4] == 0x70 {
            found_oid = true;
            // Locate inner OCTET STRING `04 20` after the OID
            for j in (i + 5)..(dlen - 33) {
                if der[j] == 0x04 && der[j + 1] == 0x20 {
                    seed_off = j + 2;
                    break;
                }
            }
            break;
        }
    }
    if !found_oid || seed_off < 0 || seed_off + 32 > dlen { return false; }
    for i in 0..32 { tc.ed_seed[i] = der[seed_off + i]; }
    if !honk_ed25519_keygen(tc.ed_seed, tc.ed_pk) { return false; }
    return true;
}

// Load Let's Encrypt `fullchain.pem` and `privkey.pem` from disk.
fn honk_tls_load_pem_files(fullchain_path: const u8[:], privkey_path: const u8[:], tc: HonkTlsCerts&) -> bool {
    tc.loaded = false;
    var chain_pem: u8[>..] = [];
    var key_pem: u8[>..] = [];
    if !read_file(fullchain_path, chain_pem) { return false; }
    if !read_file(privkey_path, key_pem) { return false; }
    if !honk_pem_load_chain(chain_pem, tc) { return false; }
    if !honk_pem_load_ed25519_key(key_pem, tc) { return false; }
    tc.loaded = true;
    return true;
}
