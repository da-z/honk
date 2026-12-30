// honk: Official RFC 8439 (ChaCha20-Poly1305), FIPS 180-4 (SHA-256), and RFC 8446 (TLS 1.3) self-test.

import std;
import tls13 from "../src";
import honk_core from "../core";

fn bytes_eq(a: const u8[:], b: const u8[:], n: i64) -> bool {
    for i in 0..n {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn main() {
    // 1. FIPS 180-4 SHA-256("abc")
    var sha_out: u8[32] = [0; 32];
    tls_sha256("abc", sha_out);
    let sha_exp: u8[32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    ];
    let sha_ok = bytes_eq(sha_out, sha_exp, 32);

    // 2. Official RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD test vector
    let key: u8[32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    ];
    let nonce: u8[12] = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
    let aad: u8[12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    var ct: u8[>..] = []; ct.resize(pt.len, 0);
    var tag: u8[16] = [0; 16];
    tls_chacha20_poly1305_seal(key, nonce, aad, pt, ct, tag);
    let tag_exp: u8[16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    ];
    let rfc_tag_ok = bytes_eq(tag, tag_exp, 16);
    var pt2: u8[>..] = []; pt2.resize(pt.len, 0);
    let rfc_open_ok = tls_chacha20_poly1305_open(key, nonce, aad, ct, pt.len, tag, pt2) && bytes_eq(pt, pt2, pt.len);

    // 3. TLS 1.3 RFC 8446 Record Layer + State Machine (AnTT-guarded)
    var srv = HonkTlsConn {
        state: 0, tx_seq: 0, rx_seq: 0, max_seq: 0,
        tx_key: [0; 32], tx_iv: [0; 12], rx_key: [0; 32], rx_iv: [0; 12]
    };
    var cli = HonkTlsConn {
        state: 0, tx_seq: 0, rx_seq: 0, max_seq: 0,
        tx_key: [0; 32], tx_iv: [0; 12], rx_key: [0; 32], rx_iv: [0; 12]
    };
    honk_tls_init(srv, key, key);
    honk_tls_init(cli, key, key);

    // Handshake: START(0) --CH(1)--> RECVD_CH(1) --SF(2)--> WAIT_FIN(2) --FIN(20)--> CONNECTED(3)
    let hs_ok = honk_tls_step(srv, 1) && honk_tls_step(srv, 2) && honk_tls_step(srv, 20) && srv.state == TLS_ST_CONNECTED;

    // Seal & open an encrypted HTTP/1.1 AppData record
    var rec: u8[>..] = [];
    let msg = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let seal_ok = honk_tls_seal_record(cli, TLS_REC_APPDATA as u8, msg, rec);
    var dec: u8[>..] = [];
    var itype: i32[1] = [0];
    let open_ok = honk_tls_open_record(srv, rec, dec, itype) && itype[0] == TLS_REC_APPDATA && bytes_eq(msg, dec, msg.len);

    // Tamper check: flip 1 bit in ciphertext -> MUST fail & close connection!
    rec[10] = rec[10] ^ 1;
    let tamper_rejected = !honk_tls_open_record(srv, rec, dec, itype) && srv.state == TLS_ST_CLOSED;

    // Pre-CONNECTED AppData check -> MUST transition to CLOSED!
    var early = HonkTlsConn {
        state: 0, tx_seq: 0, rx_seq: 0, max_seq: 0,
        tx_key: [0; 32], tx_iv: [0; 12], rx_key: [0; 32], rx_iv: [0; 12]
    };
    honk_tls_init(early, key, key);
    let pre_hs_rejected = !honk_tls_step(early, TLS_REC_APPDATA) && early.state == TLS_ST_CLOSED;

    if sha_ok && rfc_tag_ok && rfc_open_ok && hs_ok && seal_ok && open_ok && tamper_rejected && pre_hs_rejected {
        print("honk TLS 1.3 self-test: ALL 8 CHECKS PASSED (FIPS 180-4 SHA-256 + RFC 8439 ChaCha20-Poly1305 + RFC 8446 State/Record/Tamper)");
    } else {
        print("honk TLS 1.3 self-test: FAILED");
    }
}
