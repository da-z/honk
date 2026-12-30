// honk: Live RFC 8446 TLS 1.3 Server Handshake & Encrypted Record Transport over TCP.
//
// Zero OpenSSL, zero C crypto. Speaks standard TLS 1.3 with real browsers, curl, and OpenSSL 3.x:
//   - Key exchange: X25519 (RFC 7748)
//   - Signatures:   Ed25519 (RFC 8032) over Let's Encrypt `fullchain.pem` + `privkey.pem`
//   - Ciphers:      TLS_AES_128_GCM_SHA256 (0x1301) & TLS_CHACHA20_POLY1305_SHA256 (0x1303)
//   - Verification: Guarded by AnTT `honk_tls_record_ok`, `honk_tls_state_step`,
//                   `honk_tls_nonce_ok`, `honk_ct_eq_ok`, `honk_x25519_clamp_ok`, `honk_hkdf_len_ok`.

import std;
import honk_net;
import x25519;
import ed25519;
import tls13;
import pem;
import honk_core from "../core";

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
    var has_gcm = false;
    var has_cc = false;
    var ci: i64 = 0;
    while ci + 1 < cs_len {
        let cs = ((ch[off + ci] as i32) << 8) | ch[off + ci + 1];
        if cs == TLS_CS_AES_128_GCM_SHA256 { has_gcm = true; }
        if cs == TLS_CS_CHACHA20_POLY1305_SHA256 { has_cc = true; }
        ci = ci + 2;
    }
    if !has_cc && !has_gcm { return false; }
    let chosen_cs = if has_cc { TLS_CS_CHACHA20_POLY1305_SHA256 } else { TLS_CS_AES_128_GCM_SHA256 };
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

    // Extensions: extract X25519 key_share (ext 0x0033, group 0x001d, len 32)
    var cli_pk: u8[32] = [0; 32];
    var got_x25519 = false;
    while off + 4 <= ext_end {
        let etype = ((ch[off] as i32) << 8) | ch[off + 1];
        let elen = ((ch[off + 2] as i64) << 8) | (ch[off + 3] as i64);
        off = off + 4;
        if off + elen > ext_end { return false; }
        if etype == 0x0033 && elen >= 2 {
            let ks_len = ((ch[off] as i64) << 8) | (ch[off + 1] as i64);
            var kp = off + 2;
            let kend = off + 2 + ks_len;
            while kp + 4 <= kend && kend <= off + elen {
                let grp = ((ch[kp] as i32) << 8) | ch[kp + 1];
                let klen = ((ch[kp + 2] as i64) << 8) | (ch[kp + 3] as i64);
                kp = kp + 4;
                if kp + klen > kend { break; }
                if grp == 0x001d && klen == 32 {
                    for i in 0..32 { cli_pk[i] = ch[kp + i]; }
                    got_x25519 = true;
                    break;
                }
                kp = kp + klen;
            }
        }
        off = off + elen;
    }
    if !got_x25519 { return false; }

    // Start transcript with ClientHello
    var transcript: u8[>..] = [];
    tls_append_bytes(transcript, ch, 0, 4 + ch_len);

    // 2. Generate ephemeral X25519 keypair + shared secret
    var srv_sk: u8[32] = [0; 32];
    var srv_pk: u8[32] = [0; 32];
    var shared: u8[32] = [0; 32];
    var srv_rand: u8[32] = [0; 32];
    if honk_net_rand(srv_sk) != 0 || honk_net_rand(srv_rand) != 0 { return false; }
    if !honk_x25519_public(srv_pk, srv_sk) { return false; }
    if !honk_x25519(shared, srv_sk, cli_pk) { return false; }

    // 3. Build & send ServerHello
    var sh_body: u8[>..] = [];
    sh_body.push(0x03); sh_body.push(0x03); // legacy_version
    tls_append_bytes(sh_body, srv_rand, 0, 32);
    sh_body.push(sid_len as u8);
    tls_append_bytes(sh_body, sid, 0, sid_len);
    tls_push_u16(sh_body, chosen_cs);
    sh_body.push(0x00); // compression
    // Extensions: supported_versions (6 B) + key_share (40 B) = 46 B
    tls_push_u16(sh_body, 46);
    tls_push_u16(sh_body, 0x002b); tls_push_u16(sh_body, 2); sh_body.push(0x03); sh_body.push(0x04);
    tls_push_u16(sh_body, 0x0033); tls_push_u16(sh_body, 36);
    tls_push_u16(sh_body, 0x001d); tls_push_u16(sh_body, 32);
    tls_append_bytes(sh_body, srv_pk, 0, 32);

    var sh_msg: u8[>..] = [];
    sh_msg.push(0x02); // ServerHello
    tls_push_u24(sh_msg, sh_body.len);
    tls_append_bytes(sh_msg, sh_body, 0, sh_body.len);
    tls_append_bytes(transcript, sh_msg, 0, sh_msg.len);

    if !tls_send_plain_hs(fd, sh_msg) { return false; }
    // Middlebox compatibility ChangeCipherSpec (RFC 8446 §D.4)
    let ccs: u8[6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
    if honk_net_send_all(fd, ccs) != 0 { return false; }

    // 4. Derive Handshake Traffic Secrets from SHA-256(CH || SH)
    var zeros32: u8[32] = [0; 32];
    var empty: u8[0] = [];
    var empty_hash: u8[32] = [0; 32];
    tls_sha256(empty, empty_hash);

    var early: u8[32] = [0; 32];
    tls_hkdf_extract(zeros32, zeros32, early);
    var derived1: u8[32] = [0; 32];
    tls_derive_secret(early, "derived", empty_hash, derived1);
    var hs_secret: u8[32] = [0; 32];
    tls_hkdf_extract(derived1, shared, hs_secret);

    var th_sh: u8[32] = [0; 32];
    tls_sha256(transcript, th_sh);
    var c_hs: u8[32] = [0; 32];
    var s_hs: u8[32] = [0; 32];
    tls_derive_secret(hs_secret, "c hs traffic", th_sh, c_hs);
    tls_derive_secret(hs_secret, "s hs traffic", th_sh, s_hs);

    honk_tls_init_cs(tc, chosen_cs, s_hs, c_hs);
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

    // 7. CertificateVerify (Ed25519 = 0x0807 over RFC 8446 §4.4.3 130-byte signing context)
    var th_cert: u8[32] = [0; 32];
    tls_sha256(transcript, th_cert);
    var sign_ctx: u8[130] = [0; 130];
    for i in 0..64 { sign_ctx[i] = 0x20; }
    let lbl = "TLS 1.3, server CertificateVerify";
    for i in 0..33 { sign_ctx[64 + i] = lbl[i]; }
    sign_ctx[97] = 0x00;
    for i in 0..32 { sign_ctx[98 + i] = th_cert[i]; }
    var sig64: u8[64] = [0; 64];
    if !honk_ed25519_sign(certs.ed_seed, certs.ed_pk, sign_ctx, sig64) { return false; }

    var cv_msg: u8[72] = [0; 72];
    cv_msg[0] = 0x0f; cv_msg[1] = 0x00; cv_msg[2] = 0x00; cv_msg[3] = 0x44;
    cv_msg[4] = 0x08; cv_msg[5] = 0x07; // ed25519
    cv_msg[6] = 0x00; cv_msg[7] = 0x40; // 64 bytes
    for i in 0..64 { cv_msg[8 + i] = sig64[i]; }
    tls_append_bytes(transcript, cv_msg, 0, 72);
    if !tls_send_enc_hs(fd, tc, cv_msg) { return false; }

    // 8. Server Finished
    var th_cv: u8[32] = [0; 32];
    tls_sha256(transcript, th_cv);
    var s_fin_key: u8[32] = [0; 32];
    tls_hkdf_expand_label(s_hs, "finished", empty, s_fin_key, 32);
    var s_vdata: u8[32] = [0; 32];
    tls_hmac_sha256(s_fin_key, th_cv, s_vdata);

    var sfin_msg: u8[36] = [0; 36];
    sfin_msg[0] = 0x14; sfin_msg[1] = 0x00; sfin_msg[2] = 0x00; sfin_msg[3] = 0x20;
    for i in 0..32 { sfin_msg[4 + i] = s_vdata[i]; }
    tls_append_bytes(transcript, sfin_msg, 0, 36);
    if !tls_send_enc_hs(fd, tc, sfin_msg) { return false; }

    // 9. Derive Application Traffic Secrets & Expected Client Finished from SHA-256(CH..S_Fin)
    var th_sf: u8[32] = [0; 32];
    tls_sha256(transcript, th_sf);
    var derived2: u8[32] = [0; 32];
    tls_derive_secret(hs_secret, "derived", empty_hash, derived2);
    var master: u8[32] = [0; 32];
    tls_hkdf_extract(derived2, zeros32, master);

    var c_ap: u8[32] = [0; 32];
    var s_ap: u8[32] = [0; 32];
    tls_derive_secret(master, "c ap traffic", th_sf, c_ap);
    tls_derive_secret(master, "s ap traffic", th_sf, s_ap);

    var c_fin_key: u8[32] = [0; 32];
    tls_hkdf_expand_label(c_hs, "finished", empty, c_fin_key, 32);
    var c_expect: u8[32] = [0; 32];
    tls_hmac_sha256(c_fin_key, th_sf, c_expect);

    // 10. Receive Client [CCS] + Encrypted Client Finished
    var cfin_pt: u8[>..] = [];
    var itype: i32[1] = [0];
    loop {
        if !tls_recv_raw_record(fd, rec) { return false; }
        if (rec[0] as i32) == TLS_REC_CCS { continue; }
        if (rec[0] as i32) != TLS_REC_APPDATA { return false; }
        // Temporarily open with handshake keys (honk_tls_open_record expects inner_type=22 -> step)
        // We open directly and verify inner_type == 22, hs_type == 20 (Finished), and MAC via honk_ct_eq_ok!
        let plen = ((rec[3] as i32) << 8) | rec[4];
        if !honk_tls_record_ok(rec[0] as i32, ((rec[1] as i32) << 8) | rec[2], plen, rec.len as i32) { return false; }
        if plen < 17 || !honk_tls_nonce_ok(tc.rx_seq, tc.max_seq) { return false; }
        var nonce: u8[12] = [0; 12];
        tls_make_nonce(tc.rx_iv, tc.rx_seq, nonce);
        tc.rx_seq = tc.rx_seq + 1;
        let ilen = (plen - 16) as i64;
        cfin_pt.resize(ilen, 0);
        let ok_open = if tc.cipher_suite == TLS_CS_AES_128_GCM_SHA256 {
            honk_aes128_gcm_open(tc.rx_key[0..16], nonce, rec[0..5], rec[5 .. 5 + ilen], ilen, rec[5 + ilen .. 5 + ilen + 16], cfin_pt)
        } else {
            tls_chacha20_poly1305_open(tc.rx_key, nonce, rec[0..5], rec[5 .. 5 + ilen], ilen, rec[5 + ilen .. 5 + ilen + 16], cfin_pt)
        };
        if !ok_open { tc.state = TLS_ST_CLOSED; return false; }
        var end = ilen - 1;
        while end > 0 && cfin_pt[end] == 0 { end = end - 1; }
        itype[0] = cfin_pt[end] as i32;
        if itype[0] != TLS_REC_HANDSHAKE || end < 36 || cfin_pt[0] != 0x14 { return false; }
        var diff: i32 = 0;
        for i in 0..32 { diff = diff | (cfin_pt[4 + i] ^ c_expect[i]); }
        if !honk_ct_eq_ok(diff) { tc.state = TLS_ST_CLOSED; return false; }
        break;
    }

    // 11. Install Application Traffic Keys & advance AnTT state machine to TLS_ST_CONNECTED!
    honk_tls_init_cs(tc, chosen_cs, s_ap, c_ap);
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
