import honk_core;

fn main() {
    let ok = honk_http_frame_ok(64, 128, 192, 262144);
    let cl = honk_cl_step_ok(120, 4, 262144);
    let u = honk_utf8_lead_need(240);
    let r = honk_radix_lcp_ok(4, 10, 8);
    let tr = honk_tls_record_ok(23, 771, 64, 69);
    let st = honk_tls_state_step(0, 1);
    let nn = honk_tls_nonce_ok(0, 1048576);
    let ct = honk_ct_eq_ok(0);
    let xc = honk_x25519_clamp_ok(0, 64);
    let hk = honk_hkdf_len_ok(32);
    let pb = honk_path_byte_safe(97);
    let ps = honk_path_seg_safe(5, 0);
    let hs = honk_html_raw_safe(97);
    let mc = honk_mlkem_coeff_ok(100);
    let pq = honk_pq_share_ok(4588, 1216);
    let hl = honk_tls_hash_len(4866);
    let mh = honk_mldsa_hint_ok(10, 4);
    let mz = honk_mldsa_z_ok(1000);
    let pp = honk_p384_point_ok(4, 97);
    let sa = honk_tls_sig_alg_ok(2310);
    let if1 = honk_ident_first_safe(97);
    let ib1 = honk_ident_byte_safe(48);
    if ok && cl && u == 4 && r && tr && st == 1 && nn && ct && xc && hk && pb && ps && hs && mc && pq && hl == 48 && mh && mz && pp && sa && if1 && ib1 {
        print("honk_core ok");
    }
}
