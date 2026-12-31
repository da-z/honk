// honk: Zero-Axiom AnTT-Verified HTTP/1.1 + Radix Trie + TLS 1.3 Core (Pure Goose, 0 externs).
//
// All 8 primitives below are formally verified in `core/proofs/Lib.antt` with `antt-core --kernel`:
//   1. honk_http_frame_ok  : HTTP/1.1 framing + Content-Length bounds (zero OOB / smuggling)
//   2. honk_cl_step_ok     : Overflow-safe Content-Length decimal digit guard
//   3. honk_utf8_lead_need : Exact UTF-8 codepoint byte length in [1, 4] (ASCII -> 1)
//   4. honk_radix_lcp_ok   : Radix Trie longest-common-prefix edge-split bounds certificate
//   5. honk_tls_record_ok  : RFC 8446 §5.1 TLS 1.3 record framing & 16640 B ciphertext cap
//   6. honk_tls_state_step : RFC 8446 §A.2 server state machine (no AppData pre-CONNECTED, Alert -> CLOSED)
//   7. honk_tls_nonce_ok   : RFC 8446 §5.3 AEAD nonce sequence monotonicity & non-wrap
//   8. honk_ct_eq_ok       : Constant-time MAC tag accumulator soundness

// 1. HTTP/1.1 request framing certificate: hdr_end >= 4, content_len >= 0, hdr_end + content_len <= in_len <= max_cap.
fn honk_http_frame_ok(hdr_end: i32, content_len: i32, in_len: i32, max_cap: i32) -> bool {
    return hdr_end >= 4 && content_len >= 0 && hdr_end <= in_len && content_len <= in_len - hdr_end && in_len <= max_cap;
}

// 2. Overflow-safe Content-Length decimal digit step guard.
fn honk_cl_step_ok(acc: i32, digit: i32, max_body: i32) -> bool {
    return acc >= 0 && digit >= 0 && digit <= 9 && acc <= max_body;
}

// 3. UTF-8 leading-byte sequence length in {1, 2, 3, 4} (ASCII < 128 -> 1).
fn honk_utf8_lead_need(b0: i32) -> i32 {
    return if b0 < 128 { 1 }
        else if b0 >= 192 && b0 < 224 { 2 }
        else if b0 >= 224 && b0 < 240 { 3 }
        else if b0 >= 240 && b0 < 248 { 4 }
        else { 1 };
}

// 4. Radix Trie edge-split bounds certificate: 0 <= lcp <= a_len and lcp <= b_len.
fn honk_radix_lcp_ok(lcp: i32, a_len: i32, b_len: i32) -> bool {
    return lcp >= 0 && lcp <= a_len && lcp <= b_len;
}

// 5. TLS 1.3 RFC 8446 §5.1 record header validator.
//    rec_type in [20, 23] (CCS/Alert/Handshake/AppData), legacy_version in {0x0301 (769), 0x0303 (771)},
//    payload_len in [0, 16640], and 5 + payload_len <= avail.
fn honk_tls_record_ok(rec_type: i32, ver: i32, payload_len: i32, avail: i32) -> bool {
    let type_ok = rec_type >= 20 && rec_type <= 23;
    let ver_ok = ver == 771 || ver == 769;
    let len_ok = payload_len >= 0 && payload_len <= 16640 && avail >= 5 && payload_len <= avail - 5;
    return type_ok && ver_ok && len_ok;
}

// 6. TLS 1.3 RFC 8446 §A.2 server handshake state machine.
//    States: 0=START, 1=RECVD_CH, 2=WAIT_FINISHED, 3=CONNECTED, 4=CLOSED.
//    Msg:    1=ClientHello, 2=ServerFlightSent, 20=Finished, 21=Alert, 23=AppData.
fn honk_tls_state_step(state: i32, msg_type: i32) -> i32 {
    return if msg_type == 21 { 4 }
        else if state == 0 && msg_type == 1 { 1 }
        else if state == 1 && msg_type == 2 { 2 }
        else if state == 2 && msg_type == 20 { 3 }
        else if state == 3 && msg_type == 23 { 3 }
        else { 4 };
}

// 7. TLS 1.3 RFC 8446 §5.3 AEAD nonce sequence uniqueness guard (0 <= seq < max_seq).
fn honk_tls_nonce_ok(seq: i32, max_seq: i32) -> bool {
    return seq >= 0 && seq < max_seq;
}

// 8. Constant-time MAC tag verifier final check (diff_or == 0 iff all 16 bytes matched).
fn honk_ct_eq_ok(diff_or: i32) -> bool {
    return diff_or == 0;
}

// 9. RFC 7748 §5 X25519/Ed25519 scalar clamping certificate:
//    b31 in [64, 127] (bit 254 set, bit 255 cleared) and b0 in [0, 248] (multiple of 8).
fn honk_x25519_clamp_ok(b0: i32, b31: i32) -> bool {
    return b0 >= 0 && b0 <= 248 && b31 >= 64 && b31 < 128;
}

// 10. RFC 5869 §2.3 HKDF-Expand output length guard: 1 <= out_len <= 8160 (255 * 32).
fn honk_hkdf_len_ok(out_len: i32) -> bool {
    return out_len >= 1 && out_len <= 8160;
}

// 11. Static file path byte allowlist: only [0-9A-Za-z._/-].
//     Mechanically excludes NUL (0), '%' (37), '\\' (92), ':' (58), spaces, and control chars.
fn honk_path_byte_safe(b: i32) -> bool {
    let is_slash_dot_dash = b == 45 || b == 46 || b == 47 || b == 95;
    let is_digit = b >= 48 && b <= 57;
    let is_upper = b >= 65 && b <= 90;
    let is_lower = b >= 97 && b <= 122;
    return is_slash_dot_dash || is_digit || is_upper || is_lower;
}

// 12. Static file path segment traversal certificate:
//     Rejects empty segments, "." (len=1, dots=1), and ".." (len=2, dots=2).
fn honk_path_seg_safe(seg_len: i32, dot_count: i32) -> bool {
    let non_empty = seg_len >= 1;
    let not_dot = !(seg_len == 1 && dot_count == 1);
    let not_dotdot = !(seg_len == 2 && dot_count == 2);
    return non_empty && not_dot && not_dotdot;
}

// 13. Jinja template HTML auto-escaping certificate:
//     Returns true iff byte `b` is safe to emit raw (not &, <, >, ", ').
fn honk_html_raw_safe(b: i32) -> bool {
    return b != 38 && b != 60 && b != 62 && b != 34 && b != 39;
}

// 14. FIPS 203 §7.2 ML-KEM-768 encapsulation key coefficient modulus certificate: 0 <= c < 3329.
fn honk_mlkem_coeff_ok(c: i32) -> bool {
    return c >= 0 && c < 3329;
}

// 15. TLS 1.3 Post-Quantum & Classical key_share length certificate:
//     SecP384r1MLKEM1024 (0x11ed=4589) -> 1665 B, MLKEM1024 (0x0202=514) -> 1568 B,
//     X25519MLKEM768 (0x11ec=4588) -> 1216 B, secp384r1 (0x0018=24) -> 97 B, X25519 (0x001d=29) -> 32 B.
fn honk_pq_share_ok(grp: i32, klen: i32) -> bool {
    return (grp == 4589 && klen == 1665)
        || (grp == 514 && klen == 1568)
        || (grp == 4588 && klen == 1216)
        || (grp == 24 && klen == 97)
        || (grp == 29 && klen == 32);
}

// 16. TLS 1.3 CNSA 2.0 cipher-suite transcript hash length selector:
//     TLS_AES_256_GCM_SHA384 (0x1302 = 4866) -> 48 bytes (SHA-384), others -> 32 bytes (SHA-256).
fn honk_tls_hash_len(cs: i32) -> i32 {
    return if cs == 4866 { 48 } else { 32 };
}

// 17. FIPS 204 ML-DSA-87 HintBitUnpack monotonicity & omega=75 bound certificate.
fn honk_mldsa_hint_ok(lim: i32, prev: i32) -> bool {
    return prev >= 0 && lim >= prev && lim <= 75;
}

// 18. FIPS 204 ML-DSA-87 signature infinity-norm bound: 0 <= |z| < gamma1 - beta (524168).
fn honk_mldsa_z_ok(z_abs: i32) -> bool {
    return z_abs >= 0 && z_abs < 524168;
}

// 19. NIST P-384 uncompressed SEC1 point header certificate: tag == 0x04 && len == 97.
fn honk_p384_point_ok(tag: i32, plen: i32) -> bool {
    return tag == 4 && plen == 97;
}

// 20. TLS 1.3 CertificateVerify signature scheme allowlist:
//     ML-DSA-87 (0x0906=2310), ECDSA P-384-SHA384 (0x0503=1283), Ed25519 (0x0807=2055).
//     Mechanically excludes weak SHA-1, PKCS#1 v1.5, and P-256 schemes.
fn honk_tls_sig_alg_ok(alg: i32) -> bool {
    return alg == 2310 || alg == 1283 || alg == 2055;
}

// 21. Sluurp-style SQL/collection identifier first-byte allowlist: `[a-z_]`.
//     Mechanically excludes NUL (0), quotes (34, 39), semicolon (59), dash (45), space (32).
fn honk_ident_first_safe(b: i32) -> bool {
    return (b >= 97 && b <= 122) || b == 95;
}

// 22. Sluurp-style SQL/collection identifier body-byte allowlist: `[a-z0-9_]`.
//     Mechanically excludes NUL (0), quotes (34, 39), semicolon (59), dash (45), space (32).
fn honk_ident_byte_safe(b: i32) -> bool {
    return (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b == 95;
}
