// honk/crypto: Pure-Goose RFC 7519 JWT (HS384 CNSA 2.0 & HS256) with Constant-Time Verification.
//
// Zero OpenSSL, zero C crypto FFI. Uses AnTT-verified `honk_ct_eq_ok` for constant-time MAC check
// and strict algorithm-pinned headers (rejects `alg: none` and algorithm confusion attacks).

import crypto.sha384;
import crypto.tls13;
import core.honk_core;

const JWT_B64U: const u8[:] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn jwt_b64u_encode(inp: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i + 3 <= inp.len {
        let v: u32 = ((inp[i] as u32) << 16) | ((inp[i + 1] as u32) << 8) | inp[i + 2];
        out.push(JWT_B64U[((v >> 18) & 63) as i64]);
        out.push(JWT_B64U[((v >> 12) & 63) as i64]);
        out.push(JWT_B64U[((v >> 6) & 63) as i64]);
        out.push(JWT_B64U[(v & 63) as i64]);
        i = i + 3;
    }
    let rem = inp.len - i;
    if rem == 1 {
        let v: u32 = (inp[i] as u32) << 16;
        out.push(JWT_B64U[((v >> 18) & 63) as i64]);
        out.push(JWT_B64U[((v >> 12) & 63) as i64]);
    } else if rem == 2 {
        let v: u32 = ((inp[i] as u32) << 16) | ((inp[i + 1] as u32) << 8);
        out.push(JWT_B64U[((v >> 18) & 63) as i64]);
        out.push(JWT_B64U[((v >> 12) & 63) as i64]);
        out.push(JWT_B64U[((v >> 6) & 63) as i64]);
    }
}

fn jwt_b64u_val(c: u8) -> i32 {
    if c >= 65 && c <= 90  { return c - 65; }
    if c >= 97 && c <= 122 { return c - 71; }
    if c >= 48 && c <= 57  { return c + 4; }
    if c == 45 { return 62; } // '-'
    if c == 95 { return 63; } // '_'
    return -1;
}

fn jwt_b64u_decode(inp: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    if (inp.len & 3) == 1 { return false; }
    var acc: u32 = 0;
    var bits: i32 = 0;
    for i in 0..inp.len {
        let v = jwt_b64u_val(inp[i]);
        if v < 0 { return false; }
        acc = (acc << 6) | (v as u32);
        bits = bits + 6;
        if bits >= 8 {
            bits = bits - 8;
            out.push(((acc >> (bits as u32)) & 255) as u8);
        }
    }
    return true;
}

fn jwt_eq_bytes(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len { if a[i] != b[i] { return false; } }
    return true;
}

// Sign a JWT payload with HMAC-SHA384 (CNSA 2.0: `{"alg":"HS384","typ":"JWT"}`).
fn honk_jwt_sign_hs384(payload_json: const u8[:], secret: const u8[:], out_token: u8[>..]&) {
    out_token.resize(0, 0);
    jwt_b64u_encode("{\"alg\":\"HS384\",\"typ\":\"JWT\"}", out_token);
    out_token.push(46); // '.'
    jwt_b64u_encode(payload_json, out_token);
    var mac: u8[48] = [0; 48];
    tls_hmac_sha384(secret, out_token, mac);
    out_token.push(46); // '.'
    jwt_b64u_encode(mac, out_token);
}

// Verify an HS384 JWT (constant-time MAC check, strict header pinning).
fn honk_jwt_verify_hs384(token: const u8[:], secret: const u8[:], out_payload: u8[>..]&) -> bool {
    out_payload.resize(0, 0);
    var d1: i64 = -1;
    var d2: i64 = -1;
    for i in 0..token.len {
        if token[i] == 46 {
            if d1 < 0 { d1 = i; }
            else if d2 < 0 { d2 = i; }
            else { return false; } // reject >2 dots
        }
    }
    if d1 <= 0 || d2 <= d1 + 1 || d2 + 1 >= token.len { return false; }

    // Strict header pinning: rejects `alg: none` and algorithm confusion
    var exp_hdr: u8[>..] = [];
    jwt_b64u_encode("{\"alg\":\"HS384\",\"typ\":\"JWT\"}", exp_hdr);
    if !jwt_eq_bytes(token[0..d1], exp_hdr) { return false; }

    var sig_dec: u8[>..] = [];
    if !jwt_b64u_decode(token[(d2 + 1)..token.len], sig_dec) || sig_dec.len != 48 { return false; }
    var mac: u8[48] = [0; 48];
    tls_hmac_sha384(secret, token[0..d2], mac);
    var diff: i32 = 0;
    for i in 0..48 { diff = diff | (mac[i] ^ sig_dec[i]); }
    if !honk_ct_eq_ok(diff) { return false; }
    return jwt_b64u_decode(token[(d1 + 1)..d2], out_payload);
}

// Sign a JWT payload with HMAC-SHA256 (`{"alg":"HS256","typ":"JWT"}`).
fn honk_jwt_sign_hs256(payload_json: const u8[:], secret: const u8[:], out_token: u8[>..]&) {
    out_token.resize(0, 0);
    jwt_b64u_encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", out_token);
    out_token.push(46);
    jwt_b64u_encode(payload_json, out_token);
    var mac: u8[32] = [0; 32];
    tls_hmac_sha256(secret, out_token, mac);
    out_token.push(46);
    jwt_b64u_encode(mac, out_token);
}

// Verify an HS256 JWT (constant-time MAC check, strict header pinning).
fn honk_jwt_verify_hs256(token: const u8[:], secret: const u8[:], out_payload: u8[>..]&) -> bool {
    out_payload.resize(0, 0);
    var d1: i64 = -1;
    var d2: i64 = -1;
    for i in 0..token.len {
        if token[i] == 46 {
            if d1 < 0 { d1 = i; }
            else if d2 < 0 { d2 = i; }
            else { return false; }
        }
    }
    if d1 <= 0 || d2 <= d1 + 1 || d2 + 1 >= token.len { return false; }

    var exp_hdr: u8[>..] = [];
    jwt_b64u_encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", exp_hdr);
    if !jwt_eq_bytes(token[0..d1], exp_hdr) { return false; }

    var sig_dec: u8[>..] = [];
    if !jwt_b64u_decode(token[(d2 + 1)..token.len], sig_dec) || sig_dec.len != 32 { return false; }
    var mac: u8[32] = [0; 32];
    tls_hmac_sha256(secret, token[0..d2], mac);
    var diff: i32 = 0;
    for i in 0..32 { diff = diff | (mac[i] ^ sig_dec[i]); }
    if !honk_ct_eq_ok(diff) { return false; }
    return jwt_b64u_decode(token[(d1 + 1)..d2], out_payload);
}
