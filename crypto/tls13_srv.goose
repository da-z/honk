// honk: Live RFC 8446 TLS 1.3 Server Handshake & Encrypted Record Transport over TCP.
//
// Zero OpenSSL, zero C crypto. Speaks standard TLS 1.3 with real browsers, curl, and OpenSSL 3.5+/4.x:
//   - Key exchange: SecP384r1MLKEM1024 (0x11ed, CNSA 2.0 hybrid), MLKEM1024 (0x0202, CNSA 2.0),
//                   X25519MLKEM768 (0x11ec), secp384r1 (0x0018), X25519 (0x001d)
//   - Signatures:   ML-DSA-87 (0x0906, FIPS 204 / CNSA 2.0), ECDSA P-384-SHA384 (0x0503, CNSA 1.0),
//                   Ed25519 (0x0807, legacy)
//   - Ciphers:      TLS_AES_256_GCM_SHA384 (0x1302, CNSA 2.0, preferred),
//                   TLS_CHACHA20_POLY1305_SHA256 (0x1303), TLS_AES_128_GCM_SHA256 (0x1301)
//   - Verification: Guarded by AnTT `honk_tls_record_ok`, `honk_tls_state_step`,
//                   `honk_tls_nonce_ok`, `honk_ct_eq_ok`, `honk_x25519_clamp_ok`, `honk_hkdf_len_ok`.

import std;
import honk_net;
import crypto.x25519;
import crypto.ed25519;
import crypto.p384;
import crypto.mlkem768;
import crypto.mldsa87;
import crypto.sha384;
import crypto.aes_gcm;
import crypto.tls13;
import crypto.pem;
import core.honk_core;

fn tls_srv_hash(is_384: bool, msg: const u8[:], out: u8[:]) {
    if is_384 { tls_sha384(msg, out); } else { tls_sha256(msg, out); }
}

fn tls_srv_hmac(is_384: bool, key: const u8[:], msg: const u8[:], out: u8[:]) {
    if is_384 { tls_hmac_sha384(key, msg, out); } else { tls_hmac_sha256(key, msg, out); }
}

fn tls_srv_hkdf_ext(is_384: bool, salt: const u8[:], ikm: const u8[:], prk: u8[:]) {
    if is_384 { tls_hkdf_extract_384(salt, ikm, prk); } else { tls_hkdf_extract(salt, ikm, prk); }
}

fn tls_srv_hkdf_lbl(is_384: bool, secret: const u8[:], label: const u8[:], ctx: const u8[:], out: u8[:], out_len: i64) {
    if is_384 { tls_hkdf_expand_label_384(secret, label, ctx, out, out_len); }
    else { tls_hkdf_expand_label(secret, label, ctx, out, out_len); }
}

fn tls_srv_derive(is_384: bool, secret: const u8[:], label: const u8[:], th: const u8[:], out: u8[:]) {
    let hlen: i64 = if is_384 { 48 } else { 32 };
    tls_srv_hkdf_lbl(is_384, secret, label, th, out, hlen);
}

fn tls_push_u16(out: u8[>..]&, v: i64) {
    out.push(((v >> 8) & 255) as u8);
    out.push((v & 255) as u8);
}

fn tls_push_u24(out: u8[>..]&, v: i64) {
    out.push(((v >> 16) & 255) as u8);
    out.push(((v >> 8) & 255) as u8);
    out.push((v & 255) as u8);
}

fn tls_append_bytes(dst: u8[>..]&, src: const u8[:], off: i64, len: i64) {
    for i in 0..len { dst.push(src[off + i]); }
}

// Read one raw TLS record (5-byte header + payload) from TCP socket into `rec`.
fn tls_recv_raw_record(fd: i64, rec: u8[>..]&) -> bool {
    var hdr: u8[5] = [0; 5];
    if honk_net_recv_all(fd, hdr) != 0 { return false; }
    let rtype = hdr[0] as i32;
    let ver = ((hdr[1] as i32) << 8) | hdr[2];
    let plen = ((hdr[3] as i32) << 8) | hdr[4];
    if !honk_tls_record_ok(rtype, ver, plen, 5 + plen) { return false; }
    rec.resize(5 + plen, 0);
    for i in 0..5 { rec[i] = hdr[i]; }
    if plen > 0 {
        if honk_net_recv_all(fd, rec[5 .. 5 + plen]) != 0 { return false; }
    }
    return true;
}

// Send a plaintext TLS handshake record (type=22, ver=0x0303).
fn tls_send_plain_hs(fd: i64, hs_msg: const u8[:]) -> bool {
    var rec: u8[>..] = [];
    rec.push(TLS_REC_HANDSHAKE as u8);
    rec.push(0x03);
    rec.push(0x03);
    tls_push_u16(rec, hs_msg.len);
    tls_append_bytes(rec, hs_msg, 0, hs_msg.len);
    return honk_net_send_all(fd, rec) == 0;
}

// Send an encrypted TLS 1.3 Handshake message (inner_type=22) using `tc`'s current tx keys.
fn tls_send_enc_hs(fd: i64, tc: HonkTlsConn&, hs_msg: const u8[:]) -> bool {
    var rec: u8[>..] = [];
    if !honk_tls_seal_record(tc, TLS_REC_HANDSHAKE as u8, hs_msg, rec) { return false; }
    return honk_net_send_all(fd, rec) == 0;
}

// Perform a full RFC 8446 TLS 1.3 Server Handshake on `fd`.
// On success, `tc` is in `TLS_ST_CONNECTED` with Application Traffic Keys installed.
fn honk_tls_server_handshake(fd: i64, certs: const HonkTlsCerts&, tc: HonkTlsConn&) -> bool {
    if !certs.loaded { return false; }

    // 1. Receive ClientHello
    var rec: u8[>..] = [];
    if !tls_recv_raw_record(fd, rec) { return false; }
    if (rec[0] as i32) != TLS_REC_HANDSHAKE || rec.len < 5 + 42 { return false; }
    let ch = rec[5..rec.len];
    if ch[0] != 1 { return false; } // handshake_type == ClientHello
    let ch_len = ((ch[1] as i64) << 16) | ((ch[2] as i64) << 8) | (ch[3] as i64);
    if 4 + ch_len > ch.len { return false; }

    var off: i64 = 4 + 2 + 32; // skip hs_hdr, legacy_ver, random
    if off >= 4 + ch_len { return false; }
    let sid_len = ch[off] as i64;
    off = off + 1;
    if sid_len > 32 || off + sid_len > 4 + ch_len { return false; }
    var sid: u8[32] = [0; 32];
    for i in 0..sid_len { sid[i] = ch[off + i]; }
    off = off + sid_len;

    // Cipher suites
    if off + 2 > 4 + ch_len { return false; }
    let cs_len = ((ch[off] as i64) << 8) | (ch[off + 1] as i64);
    off = off + 2;
    if off + cs_len > 4 + ch_len { return false; }
    var has_gcm256 = false;
    var has_gcm = false;
    var has_cc = false;
    var ci: i64 = 0;
    while ci + 1 < cs_len {
        let cs = ((ch[off + ci] as i32) << 8) | ch[off + ci + 1];
        if cs == TLS_CS_AES_256_GCM_SHA384 { has_gcm256 = true; }
        if cs == TLS_CS_AES_128_GCM_SHA256 { has_gcm = true; }
        if cs == TLS_CS_CHACHA20_POLY1305_SHA256 { has_cc = true; }
        ci = ci + 2;
    }
    if !has_gcm256 && !has_cc && !has_gcm { return false; }
    let chosen_cs = if has_gcm256 { TLS_CS_AES_256_GCM_SHA384 }
        else if has_cc { TLS_CS_CHACHA20_POLY1305_SHA256 }
        else { TLS_CS_AES_128_GCM_SHA256 };
    let is_384 = chosen_cs == TLS_CS_AES_256_GCM_SHA384;
    let hlen: i64 = honk_tls_hash_len(chosen_cs) as i64;
    off = off + cs_len;

    // Compression methods
    if off >= 4 + ch_len { return false; }
    let comp_len = ch[off] as i64;
    off = off + 1 + comp_len;
    if off + 2 > 4 + ch_len { return false; }
    let ext_len = ((ch[off] as i64) << 8) | (ch[off + 1] as i64);
    off = off + 2;
    let ext_end = off + ext_len;
    if ext_end > 4 + ch_len { return false; }

    // Extensions: extract key shares in preference order:
    //   SecP384r1MLKEM1024 (0x11ed, 1665 B) > MLKEM1024 (0x0202, 1568 B) >
    //   X25519MLKEM768 (0x11ec, 1216 B) > secp384r1 (0x0018, 97 B) > X25519 (0x001d, 32 B)
    var cli_pk: u8[32] = [0; 32];
    var cli_p384: u8[97] = [0; 97];
    var cli_pq768: u8[1216] = [0; 1216];
    var cli_mlk1024: u8[1568] = [0; 1568];
    var cli_p384_mlk1024: u8[1665] = [0; 1665];
    var got_x25519 = false;
    var got_p384 = false;
    var got_pq768 = false;
    var got_mlk1024 = false;
    var got_p384_mlk1024 = false;
    while off + 4 <= ext_end {
        let etype = ((ch[off] as i32) << 8) | ch[off + 1];
        let elen = ((ch[off + 2] as i64) << 8) | ch[off + 3];
        off = off + 4;
        if off + elen > ext_end { return false; }
        if etype == 0x0033 && elen >= 2 {
            let ks_len = ((ch[off] as i64) << 8) | ch[off + 1];
            var kp = off + 2;
            let kend = off + 2 + ks_len;
            while kp + 4 <= kend && kend <= off + elen {
                let grp = ((ch[kp] as i32) << 8) | ch[kp + 1];
                let klen = ((ch[kp + 2] as i64) << 8) | ch[kp + 3];
                kp = kp + 4;
                if kp + klen > kend { break; }
                if honk_pq_share_ok(grp, klen as i32) {
                    if grp == TLS_GRP_SECP384R1_MLKEM1024 {
                        for i in 0..1665 { cli_p384_mlk1024[i] = ch[kp + i]; }
                        got_p384_mlk1024 = true;
                    } else if grp == TLS_GRP_MLKEM1024 {
                        for i in 0..1568 { cli_mlk1024[i] = ch[kp + i]; }
                        got_mlk1024 = true;
                    } else if grp == TLS_GRP_X25519MLKEM768 {
                        for i in 0..1216 { cli_pq768[i] = ch[kp + i]; }
                        got_pq768 = true;
                    } else if grp == TLS_GRP_SECP384R1 {
                        for i in 0..97 { cli_p384[i] = ch[kp + i]; }
                        got_p384 = true;
                    } else if grp == TLS_GRP_X25519 {
                        for i in 0..32 { cli_pk[i] = ch[kp + i]; }
                        got_x25519 = true;
                    }
                }
                kp = kp + klen;
            }
        }
        off = off + elen;
    }
    if !got_p384_mlk1024 && !got_mlk1024 && !got_pq768 && !got_p384 && !got_x25519 { return false; }

    // Start transcript with ClientHello
    var transcript: u8[>..] = [];
    tls_append_bytes(transcript, ch, 0, 4 + ch_len);

    // 2. Key Exchange: SecP384r1MLKEM1024 > MLKEM1024 > X25519MLKEM768 > secp384r1 > X25519
    var srv_rand: u8[32] = [0; 32];
    if honk_net_rand(srv_rand) != 0 { return false; }
    var shared_buf: u8[80] = [0; 80];
    var shared_len: i64 = 32;
    var srv_share: u8[>..] = [];
    var chosen_grp: i32 = TLS_GRP_X25519;

    if got_p384_mlk1024 {
        // draft-ietf-tls-ecdhe-mlkem: SecP384r1MLKEM1024 = P-384 (97 B) || ML-KEM-1024 (1568 B)
        var p384_sk: u8[48] = [0; 48];
        var p384_pk: u8[97] = [0; 97];
        var mlk_m: u8[32] = [0; 32];
        if honk_net_rand(p384_sk) != 0 || honk_net_rand(mlk_m) != 0 { return false; }
        p384_sk[0] = p384_sk[0] & 0x7f; // ensure 0 < sk < n
        if !honk_p384_public(p384_pk, p384_sk) { return false; }
        var ss_p384: u8[48] = [0; 48];
        if !honk_p384_ecdh(ss_p384, p384_sk, cli_p384_mlk1024[0..97]) { return false; }
        var ct_mlk: u8[1568] = [0; 1568];
        var ss_mlk: u8[32] = [0; 32];
        if !honk_mlkem1024_encaps(cli_p384_mlk1024[97..1665], mlk_m, ct_mlk, ss_mlk) { return false; }
        for i in 0..48 { shared_buf[i] = ss_p384[i]; }
        for i in 0..32 { shared_buf[48 + i] = ss_mlk[i]; }
        shared_len = 80;
        tls_append_bytes(srv_share, p384_pk, 0, 97);
        tls_append_bytes(srv_share, ct_mlk, 0, 1568);
        chosen_grp = TLS_GRP_SECP384R1_MLKEM1024;
    } else if got_mlk1024 {
        var mlk_m: u8[32] = [0; 32];
        if honk_net_rand(mlk_m) != 0 { return false; }
        var ct_mlk: u8[1568] = [0; 1568];
        if !honk_mlkem1024_encaps(cli_mlk1024[0..1568], mlk_m, ct_mlk, shared_buf[0..32]) { return false; }
        shared_len = 32;
        tls_append_bytes(srv_share, ct_mlk, 0, 1568);
        chosen_grp = TLS_GRP_MLKEM1024;
    } else if got_pq768 {
        var srv_sk: u8[32] = [0; 32];
        var srv_pk: u8[32] = [0; 32];
        var mlk_m: u8[32] = [0; 32];
        if honk_net_rand(srv_sk) != 0 || honk_net_rand(mlk_m) != 0 { return false; }
        if !honk_x25519_public(srv_pk, srv_sk) { return false; }
        var ct_mlk: u8[1088] = [0; 1088];
        var ss_mlk: u8[32] = [0; 32];
        if !honk_mlkem768_encaps(cli_pq768[0..1184], mlk_m, ct_mlk, ss_mlk) { return false; }
        var ss_x: u8[32] = [0; 32];
        if !honk_x25519(ss_x, srv_sk, cli_pq768[1184..1216]) { return false; }
        for i in 0..32 { shared_buf[i] = ss_mlk[i]; }
        for i in 0..32 { shared_buf[32 + i] = ss_x[i]; }
        shared_len = 64;
        tls_append_bytes(srv_share, ct_mlk, 0, 1088);
        tls_append_bytes(srv_share, srv_pk, 0, 32);
        chosen_grp = TLS_GRP_X25519MLKEM768;
    } else if got_p384 {
        var p384_sk: u8[48] = [0; 48];
        var p384_pk: u8[97] = [0; 97];
        if honk_net_rand(p384_sk) != 0 { return false; }
        p384_sk[0] = p384_sk[0] & 0x7f;
        if !honk_p384_public(p384_pk, p384_sk) { return false; }
        if !honk_p384_ecdh(shared_buf[0..48], p384_sk, cli_p384[0..97]) { return false; }
        shared_len = 48;
        tls_append_bytes(srv_share, p384_pk, 0, 97);
        chosen_grp = TLS_GRP_SECP384R1;
    } else {
        var srv_sk: u8[32] = [0; 32];
        var srv_pk: u8[32] = [0; 32];
        if honk_net_rand(srv_sk) != 0 { return false; }
        if !honk_x25519_public(srv_pk, srv_sk) { return false; }
        if !honk_x25519(shared_buf[0..32], srv_sk, cli_pk) { return false; }
        tls_append_bytes(srv_share, srv_pk, 0, 32);
    }

    // 3. Build & send ServerHello
    var sh_body: u8[>..] = [];
    sh_body.push(0x03); sh_body.push(0x03); // legacy_version
    tls_append_bytes(sh_body, srv_rand, 0, 32);
    sh_body.push(sid_len as u8);
    tls_append_bytes(sh_body, sid, 0, sid_len);
    tls_push_u16(sh_body, chosen_cs);
    sh_body.push(0x00); // compression
    // Extensions: supported_versions (6 B) + key_share (4 + 4 + srv_share.len B)
    tls_push_u16(sh_body, 6 + 4 + 4 + srv_share.len);
    tls_push_u16(sh_body, 0x002b); tls_push_u16(sh_body, 2); sh_body.push(0x03); sh_body.push(0x04);
    tls_push_u16(sh_body, 0x0033); tls_push_u16(sh_body, 4 + srv_share.len);
    tls_push_u16(sh_body, chosen_grp); tls_push_u16(sh_body, srv_share.len);
    tls_append_bytes(sh_body, srv_share, 0, srv_share.len);

    var sh_msg: u8[>..] = [];
    sh_msg.push(0x02); // ServerHello
    tls_push_u24(sh_msg, sh_body.len);
    tls_append_bytes(sh_msg, sh_body, 0, sh_body.len);
    tls_append_bytes(transcript, sh_msg, 0, sh_msg.len);

    if !tls_send_plain_hs(fd, sh_msg) { return false; }
    // Middlebox compatibility ChangeCipherSpec (RFC 8446 §D.4)
    let ccs: u8[6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
    if honk_net_send_all(fd, ccs) != 0 { return false; }

    // 4. Derive Handshake Traffic Secrets from H(CH || SH) (SHA-384 or SHA-256)
    var zeros48: u8[48] = [0; 48];
    var empty: u8[0] = [];
    var empty_hash: u8[48] = [0; 48];
    tls_srv_hash(is_384, empty, empty_hash[0..hlen]);

    var early: u8[48] = [0; 48];
    tls_srv_hkdf_ext(is_384, zeros48[0..hlen], zeros48[0..hlen], early[0..hlen]);
    var derived1: u8[48] = [0; 48];
    tls_srv_derive(is_384, early[0..hlen], "derived", empty_hash[0..hlen], derived1[0..hlen]);
    var hs_secret: u8[48] = [0; 48];
    tls_srv_hkdf_ext(is_384, derived1[0..hlen], shared_buf[0..shared_len], hs_secret[0..hlen]);

    var th_sh: u8[48] = [0; 48];
    tls_srv_hash(is_384, transcript, th_sh[0..hlen]);
    var c_hs: u8[48] = [0; 48];
    var s_hs: u8[48] = [0; 48];
    tls_srv_derive(is_384, hs_secret[0..hlen], "c hs traffic", th_sh[0..hlen], c_hs[0..hlen]);
    tls_srv_derive(is_384, hs_secret[0..hlen], "s hs traffic", th_sh[0..hlen], s_hs[0..hlen]);

    honk_tls_init_cs(tc, chosen_cs, s_hs[0..hlen], c_hs[0..hlen]);
    if !honk_tls_step(tc, 1) || !honk_tls_step(tc, 2) { return false; } // START -> RECVD_CH -> WAIT_FINISHED

    // 5. EncryptedExtensions
    let ee_msg: u8[6] = [0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
    tls_append_bytes(transcript, ee_msg, 0, 6);
    if !tls_send_enc_hs(fd, tc, ee_msg) { return false; }

    // 6. Certificate (full chain from Let's Encrypt fullchain.pem)
    var cert_list: u8[>..] = [];
    for i in 0..certs.n_certs {
        let clen = certs.cert_lens[i];
        let coff = certs.cert_offs[i];
        tls_push_u24(cert_list, clen);
        tls_append_bytes(cert_list, certs.certs_der, coff, clen);
        tls_push_u16(cert_list, 0); // cert extensions = empty
    }
    var cert_msg: u8[>..] = [];
    cert_msg.push(0x0b); // Certificate
    tls_push_u24(cert_msg, 1 + 3 + cert_list.len);
    cert_msg.push(0x00); // certificate_request_context = empty
    tls_push_u24(cert_msg, cert_list.len);
    tls_append_bytes(cert_msg, cert_list, 0, cert_list.len);
    tls_append_bytes(transcript, cert_msg, 0, cert_msg.len);
    if !tls_send_enc_hs(fd, tc, cert_msg) { return false; }

    // 7. CertificateVerify (ML-DSA-87 = 0x0906, ECDSA P-384-SHA384 = 0x0503, or Ed25519 = 0x0807)
    var th_cert: u8[48] = [0; 48];
    tls_srv_hash(is_384, transcript, th_cert[0..hlen]);
    var sign_ctx: u8[>..] = [];
    sign_ctx.resize(98 + hlen, 0);
    for i in 0..64 { sign_ctx[i] = 0x20; }
    let lbl = "TLS 1.3, server CertificateVerify";
    for i in 0..33 { sign_ctx[64 + i] = lbl[i]; }
    sign_ctx[97] = 0x00;
    for i in 0..hlen { sign_ctx[98 + i] = th_cert[i]; }

    var sig_bytes: u8[>..] = [];
    let sig_alg = certs.sig_alg;
    if !honk_tls_sig_alg_ok(sig_alg) { return false; }
    if sig_alg == TLS_SIG_MLDSA87 {
        var dsa_rnd: u8[32] = [0; 32];
        if honk_net_rand(dsa_rnd) != 0 { return false; }
        sig_bytes.resize(4627, 0);
        if !honk_mldsa87_sign(certs.mldsa_sk, sign_ctx, empty, dsa_rnd, sig_bytes) { return false; }
    } else if sig_alg == TLS_SIG_ECDSA_SECP384R1_SHA384 {
        var k_rand: u8[48] = [0; 48];
        if honk_net_rand(k_rand) != 0 { return false; }
        if !honk_ecdsa_p384_sign_der(certs.p384_sk, sign_ctx, k_rand, sig_bytes) { return false; }
    } else if sig_alg == TLS_SIG_ED25519 {
        var sig64: u8[64] = [0; 64];
        if !honk_ed25519_sign(certs.ed_seed, certs.ed_pk, sign_ctx, sig64) { return false; }
        tls_append_bytes(sig_bytes, sig64, 0, 64);
    } else {
        return false;
    }

    var cv_msg: u8[>..] = [];
    cv_msg.push(0x0f);
    tls_push_u24(cv_msg, 4 + sig_bytes.len);
    tls_push_u16(cv_msg, sig_alg);
    tls_push_u16(cv_msg, sig_bytes.len);
    tls_append_bytes(cv_msg, sig_bytes, 0, sig_bytes.len);
    tls_append_bytes(transcript, cv_msg, 0, cv_msg.len);
    if !tls_send_enc_hs(fd, tc, cv_msg) { return false; }

    // 8. Server Finished (4 + hlen bytes)
    var th_cv: u8[48] = [0; 48];
    tls_srv_hash(is_384, transcript, th_cv[0..hlen]);
    var s_fin_key: u8[48] = [0; 48];
    tls_srv_hkdf_lbl(is_384, s_hs[0..hlen], "finished", empty, s_fin_key[0..hlen], hlen);
    var s_vdata: u8[48] = [0; 48];
    tls_srv_hmac(is_384, s_fin_key[0..hlen], th_cv[0..hlen], s_vdata[0..hlen]);

    var sfin_msg: u8[>..] = [];
    sfin_msg.resize(4 + hlen, 0);
    sfin_msg[0] = 0x14; sfin_msg[1] = 0x00; sfin_msg[2] = 0x00; sfin_msg[3] = hlen as u8;
    for i in 0..hlen { sfin_msg[4 + i] = s_vdata[i]; }
    tls_append_bytes(transcript, sfin_msg, 0, 4 + hlen);
    if !tls_send_enc_hs(fd, tc, sfin_msg) { return false; }

    // 9. Derive Application Traffic Secrets & Expected Client Finished from H(CH..S_Fin)
    var th_sf: u8[48] = [0; 48];
    tls_srv_hash(is_384, transcript, th_sf[0..hlen]);
    var derived2: u8[48] = [0; 48];
    tls_srv_derive(is_384, hs_secret[0..hlen], "derived", empty_hash[0..hlen], derived2[0..hlen]);
    var master: u8[48] = [0; 48];
    tls_srv_hkdf_ext(is_384, derived2[0..hlen], zeros48[0..hlen], master[0..hlen]);

    var c_ap: u8[48] = [0; 48];
    var s_ap: u8[48] = [0; 48];
    tls_srv_derive(is_384, master[0..hlen], "c ap traffic", th_sf[0..hlen], c_ap[0..hlen]);
    tls_srv_derive(is_384, master[0..hlen], "s ap traffic", th_sf[0..hlen], s_ap[0..hlen]);

    var c_fin_key: u8[48] = [0; 48];
    tls_srv_hkdf_lbl(is_384, c_hs[0..hlen], "finished", empty, c_fin_key[0..hlen], hlen);
    var c_expect: u8[48] = [0; 48];
    tls_srv_hmac(is_384, c_fin_key[0..hlen], th_sf[0..hlen], c_expect[0..hlen]);

    // 10. Receive Client [CCS] + Encrypted Client Finished
    var cfin_pt: u8[>..] = [];
    var itype: i32[1] = [0];
    loop {
        if !tls_recv_raw_record(fd, rec) { return false; }
        if (rec[0] as i32) == TLS_REC_CCS { continue; }
        if (rec[0] as i32) != TLS_REC_APPDATA { return false; }
        let plen = ((rec[3] as i32) << 8) | rec[4];
        if !honk_tls_record_ok(rec[0] as i32, ((rec[1] as i32) << 8) | rec[2], plen, rec.len as i32) { return false; }
        if plen < 17 || !honk_tls_nonce_ok(tc.rx_seq, tc.max_seq) { return false; }
        var nonce: u8[12] = [0; 12];
        tls_make_nonce(tc.rx_iv, tc.rx_seq, nonce);
        tc.rx_seq = tc.rx_seq + 1;
        let ilen = (plen - 16) as i64;
        cfin_pt.resize(ilen, 0);
        let ok_open = if tc.cipher_suite == TLS_CS_AES_256_GCM_SHA384 {
            honk_aes256_gcm_open(tc.rx_key, nonce, rec[0..5], rec[5 .. 5 + ilen], ilen, rec[5 + ilen .. 5 + ilen + 16], cfin_pt)
        } else if tc.cipher_suite == TLS_CS_AES_128_GCM_SHA256 {
            honk_aes128_gcm_open(tc.rx_key[0..16], nonce, rec[0..5], rec[5 .. 5 + ilen], ilen, rec[5 + ilen .. 5 + ilen + 16], cfin_pt)
        } else {
            tls_chacha20_poly1305_open(tc.rx_key, nonce, rec[0..5], rec[5 .. 5 + ilen], ilen, rec[5 + ilen .. 5 + ilen + 16], cfin_pt)
        };
        if !ok_open { tc.state = TLS_ST_CLOSED; return false; }
        var end = ilen - 1;
        while end > 0 && cfin_pt[end] == 0 { end = end - 1; }
        itype[0] = cfin_pt[end] as i32;
        let fin_len = ((cfin_pt[1] as i64) << 16) | ((cfin_pt[2] as i64) << 8) | cfin_pt[3];
        if itype[0] != TLS_REC_HANDSHAKE || end != 4 + hlen || cfin_pt[0] != 0x14 || fin_len != hlen {
            tc.state = TLS_ST_CLOSED;
            return false;
        }
        var diff: i32 = 0;
        for i in 0..hlen { diff = diff | (cfin_pt[4 + i] ^ c_expect[i]); }
        if !honk_ct_eq_ok(diff) { tc.state = TLS_ST_CLOSED; return false; }
        break;
    }

    // 11. Install Application Traffic Keys & advance AnTT state machine to TLS_ST_CONNECTED!
    honk_tls_init_cs(tc, chosen_cs, s_ap[0..hlen], c_ap[0..hlen]);
    tc.state = TLS_ST_WAIT_FINISHED;
    return honk_tls_step(tc, 20) && tc.state == TLS_ST_CONNECTED;
}

// Read one decrypted TLS 1.3 Application Data record into `out_pt`.
fn honk_tls_read_app(fd: i64, tc: HonkTlsConn&, out_pt: u8[>..]&) -> bool {
    var rec: u8[>..] = [];
    var itype: i32[1] = [0];
    loop {
        if !tls_recv_raw_record(fd, rec) { return false; }
        if (rec[0] as i32) == TLS_REC_CCS { continue; }
        if !honk_tls_open_record(tc, rec, out_pt, itype) { return false; }
        if itype[0] == TLS_REC_APPDATA { return true; }
        return false;
    }
    return false;
}

// Encrypt & send `data` in <= 16384 B TLS 1.3 Application Data records.
fn honk_tls_write_app(fd: i64, tc: HonkTlsConn&, data: const u8[:]) -> bool {
    var rec: u8[>..] = [];
    var off: i64 = 0;
    while off < data.len {
        let take = if data.len - off > 16384 { 16384 } else { data.len - off };
        if !honk_tls_seal_record(tc, TLS_REC_APPDATA as u8, data[off .. off + take], rec) { return false; }
        if honk_net_send_all(fd, rec) != 0 { return false; }
        off = off + take;
    }
    return true;
}
