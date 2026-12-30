// honk: Pure-Goose Base64 + PEM Certificate Chain & Multi-Algorithm Private Key Loader.
//
// Loads standard Let's Encrypt / certbot / OpenSSL 4.x PEM files directly:
//   - `fullchain.pem` (`-----BEGIN CERTIFICATE-----`, leaf + intermediate chain)
//   - `privkey.pem`   (`-----BEGIN PRIVATE KEY-----` or `-----BEGIN EC PRIVATE KEY-----`):
//       * ML-DSA-87    (OID 2.16.840.1.101.3.4.3.19 -> TLS sig_alg 0x0906, CNSA 2.0)
//       * ECDSA P-384  (OID 1.3.132.0.34            -> TLS sig_alg 0x0503, CNSA 1.0)
//       * Ed25519      (OID 1.3.101.112             -> TLS sig_alg 0x0807, legacy)

import os;
import crypto.ed25519;
import crypto.mldsa87;

const PEM_SIG_ECDSA_P384: i32 = 0x0503;
const PEM_SIG_ED25519: i32    = 0x0807;
const PEM_SIG_MLDSA87: i32    = 0x0906;

root struct HonkTlsCerts {
    certs_der: u8[>..],
    cert_offs: i64[8],
    cert_lens: i64[8],
    n_certs: i64,
    sig_alg: i32,
    ed_seed: u8[32],
    ed_pk: u8[32],
    p384_sk: u8[48],
    mldsa_sk: u8[>..],
    loaded: bool,
}

fn pem_b64_val(c: u8) -> i32 {
    if c >= 65 && c <= 90  { return c - 65; }       // A-Z
    if c >= 97 && c <= 122 { return c - 71; }       // a-z
    if c >= 48 && c <= 57  { return c + 4; }        // 0-9
    if c == 43 { return 62; }                       // '+'
    if c == 47 { return 63; }                       // '/'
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

fn pem_find_bytes(buf: const u8[:], start: i64, pat: const u8[:]) -> i64 {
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

// Auto-detect and parse ML-DSA-87, ECDSA P-384, or Ed25519 private keys from PKCS#8 or SEC1 PEM.
fn honk_pem_load_privkey(pem: const u8[:], tc: HonkTlsCerts&) -> bool {
    var beg = "-----BEGIN PRIVATE KEY-----";
    var endm = "-----END PRIVATE KEY-----";
    var b0 = pem_find_marker(pem, 0, beg);
    if b0 < 0 {
        beg = "-----BEGIN EC PRIVATE KEY-----";
        endm = "-----END EC PRIVATE KEY-----";
        b0 = pem_find_marker(pem, 0, beg);
    }
    if b0 < 0 { return false; }
    let e0 = pem_find_marker(pem, b0 + beg.len, endm);
    if e0 < 0 { return false; }
    var der: u8[>..] = [];
    let dlen = pem_b64_decode(pem, b0 + beg.len, e0, der);
    if dlen < 48 { return false; }

    // 1. ML-DSA-87 OID 2.16.840.1.101.3.4.3.19 = 06 09 60 86 48 01 65 03 04 03 13
    let oid_mldsa87: u8[11] = [0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x13];
    let p_dsa = pem_find_bytes(der, 0, oid_mldsa87);
    if p_dsa >= 0 {
        // OpenSSL 4.x PKCS#8 may store expanded 4896 B key (`04 82 13 20 <4896 B>`)
        // or 32-byte seed (`04 20 <32 B>` or `80 20 <32 B>`).
        let exp_hdr: u8[4] = [0x04, 0x82, 0x13, 0x20];
        let p_exp = pem_find_bytes(der, p_dsa + 11, exp_hdr);
        if p_exp >= 0 && p_exp + 4 + 4896 <= dlen {
            tc.mldsa_sk.resize(4896, 0);
            for i in 0..4896 { tc.mldsa_sk[i] = der[p_exp + 4 + i]; }
            tc.sig_alg = PEM_SIG_MLDSA87;
            return true;
        }
        // Fallback: 32-byte seed xi -> expand via honk_mldsa87_keygen
        for j in (p_dsa + 11)..(dlen - 33) {
            if (der[j] == 0x80 || der[j] == 0x04) && der[j + 1] == 0x20 {
                var pk_tmp: u8[2592] = [0; 2592];
                tc.mldsa_sk.resize(4896, 0);
                honk_mldsa87_keygen(der[(j + 2)..(j + 34)], pk_tmp, tc.mldsa_sk);
                tc.sig_alg = PEM_SIG_MLDSA87;
                return true;
            }
        }
        return false;
    }

    // 2. ECDSA P-384 (secp384r1) OID 1.3.132.0.34 = 06 05 2b 81 04 00 22
    let oid_p384: u8[7] = [0x06,0x05,0x2b,0x81,0x04,0x00,0x22];
    let p_p384 = pem_find_bytes(der, 0, oid_p384);
    if p_p384 >= 0 {
        // SEC1 ECPrivateKey contains `02 01 01 04 30 <48-byte private scalar>`
        let hdr_p384: u8[5] = [0x02, 0x01, 0x01, 0x04, 0x30];
        let p_sk = pem_find_bytes(der, 0, hdr_p384);
        if p_sk >= 0 && p_sk + 5 + 48 <= dlen {
            for i in 0..48 { tc.p384_sk[i] = der[p_sk + 5 + i]; }
            tc.sig_alg = PEM_SIG_ECDSA_P384;
            return true;
        }
        return false;
    }

    // 3. Ed25519 OID 1.3.101.112 = 06 03 2b 65 70 (legacy fallback)
    let oid_ed: u8[5] = [0x06,0x03,0x2b,0x65,0x70];
    let p_ed = pem_find_bytes(der, 0, oid_ed);
    if p_ed >= 0 {
        for j in (p_ed + 5)..(dlen - 33) {
            if der[j] == 0x04 && der[j + 1] == 0x20 {
                for i in 0..32 { tc.ed_seed[i] = der[j + 2 + i]; }
                if !honk_ed25519_keygen(tc.ed_seed, tc.ed_pk) { return false; }
                tc.sig_alg = PEM_SIG_ED25519;
                return true;
            }
        }
    }
    return false;
}

// Load `fullchain.pem` and `privkey.pem` from disk.
fn honk_tls_load_pem_files(fullchain_path: const u8[:], privkey_path: const u8[:], tc: HonkTlsCerts&) -> bool {
    tc.loaded = false;
    var chain_pem: u8[>..] = [];
    var key_pem: u8[>..] = [];
    if !read_file(fullchain_path, chain_pem) { return false; }
    if !read_file(privkey_path, key_pem) { return false; }
    if !honk_pem_load_chain(chain_pem, tc) { return false; }
    if !honk_pem_load_privkey(key_pem, tc) { return false; }
    tc.loaded = true;
    return true;
}
