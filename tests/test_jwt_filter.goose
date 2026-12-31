// honk unit tests: Pure-Goose JWT (HS384/HS256), Bearer Auth Middleware,
// AnTT-Verified Identifiers & Sluurp-Style Parameterized Filter Compiler.

import std;
import honk from "..";

fn str_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len { if a[i] != b[i] { return false; } }
    return true;
}

fn contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        var ok = true;
        for j in 0..needle.len { if hay[i + j] != needle[j] { ok = false; break; } }
        if ok { return true; }
    }
    return false;
}

fn check(cond: bool, name: const u8[:], fails: i64&) {
    if !cond {
        var msg: u8[>..] = [];
        format(msg, "FAIL: ", name);
        print(msg);
        fails = fails + 1;
    }
}

fn main() {
    var fails: i64 = 0;

    // 1. JWT HS384 (CNSA 2.0) & HS256 sign/verify + tamper + alg-confusion rejection
    let secret = "super-secret-project-key-384";
    let wrong  = "other-project-secret-key-384";
    let payload = "{\"sub\":\"user_42\",\"role\":\"admin\"}";
    var tok384: u8[>..] = [];
    var tok256: u8[>..] = [];
    var dec: u8[>..] = [];

    honk_jwt_sign_hs384(payload, secret, tok384);
    check(honk_jwt_verify_hs384(tok384, secret, dec) && str_eq(dec, payload), "JWT HS384 round-trip", fails);
    check(!honk_jwt_verify_hs384(tok384, wrong, dec), "JWT HS384 wrong secret rejected", fails);
    check(!honk_jwt_verify_hs256(tok384, secret, dec), "JWT alg confusion (HS384->HS256) rejected", fails);
    tok384[tok384.len - 2] = tok384[tok384.len - 2] ^ 1;
    check(!honk_jwt_verify_hs384(tok384, secret, dec), "JWT HS384 tampered sig rejected", fails);

    honk_jwt_sign_hs256(payload, secret, tok256);
    check(honk_jwt_verify_hs256(tok256, secret, dec) && str_eq(dec, payload), "JWT HS256 round-trip", fails);
    check(!honk_jwt_verify_hs384(tok256, secret, dec), "JWT alg confusion (HS256->HS384) rejected", fails);
    // `{"alg":"none","typ":"JWT"}` attack
    check(!honk_jwt_verify_hs384("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.", secret, dec), "JWT alg:none rejected", fails);

    // 2. Ring-style `cx.wrap_bearer_hs384` middleware
    honk_jwt_sign_hs384(payload, secret, tok384);
    var raw_ctx = HonkContext { conn_idx: -1, task_slot: -1, fd: -1, method: [], path: [], query: [], body: [], params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8], n_params: 0, handler_id: -1 };
    var cx = Cx {
        ctx: raw_ctx, fast_out: [], req_hdrs: [], auth_payload: [], resp_hdrs: [], inertia_ver: [], fast_mode: true, keep_alive: true,
        sec_headers: false, streamed: false, method_id: HONK_M_GET,
        fast_path: [], fast_query: [], taken: false, matched_other: false,
        prefix: [], params: []
    };
    format(cx.req_hdrs, "GET /secret HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ", tok384, "\r\n\r\n");
    for i in 0..7 { cx.fast_path.push("/secret"[i]); }
    cx.wrap_bearer_hs384(secret) { cx =>
        cx.json(200, cx.auth_payload);
    };
    check(contains(cx.fast_out, "HTTP/1.1 200 OK") && contains(cx.fast_out, "\"user_42\""), "wrap_bearer_hs384 valid -> 200", fails);

    cx.fast_out.resize(0, 0);
    cx.req_hdrs.resize(0, 0);
    format(cx.req_hdrs, "GET /secret HTTP/1.1\r\nHost: x\r\n\r\n");
    cx.wrap_bearer_hs384(secret) { cx =>
        cx.json(200, cx.auth_payload);
    };
    check(contains(cx.fast_out, "HTTP/1.1 401 Unauthorized"), "wrap_bearer_hs384 missing -> 401", fails);

    // 3. AnTT-verified identifier validator (`honk_ident_valid`)
    check(honk_ident_valid("status"), "valid ident status", fails);
    check(honk_ident_valid("_users_2"), "valid ident _users_2", fails);
    check(!honk_ident_valid(""), "empty ident rejected", fails);
    check(!honk_ident_valid("2bad"), "leading digit rejected", fails);
    check(!honk_ident_valid("a;DROP"), "semicolon SQLi rejected", fails);
    check(!honk_ident_valid("a'OR'1"), "quote SQLi rejected", fails);
    check(!honk_ident_valid("a--b"), "dash comment SQLi rejected", fails);
    check(!honk_ident_valid("BadCase"), "uppercase ident rejected", fails);

    // 4. Sluurp-style parameterized filter compiler (`honk_filter_compile`)
    let cols: const u8[:][4] = ["status", "priority", "owner", "active"];
    var sql: u8[>..] = [];
    var params: HonkFilterParam[>..] = [];

    let ok_f1 = honk_filter_compile("status = \"open\" && priority >= 2 || active = true", cols, sql, params);
    check(ok_f1 && str_eq(sql, "status = ? AND priority >= ? OR active = ?"), "filter SQL parameterized", fails);
    check(params.len == 3 && params[0].kind == FLT_VAL_STR && str_eq(params[0].val, "open"), "filter param 0", fails);
    check(params[1].kind == FLT_VAL_INT && str_eq(params[1].val, "2"), "filter param 1", fails);
    check(params[2].kind == FLT_VAL_BOOL && str_eq(params[2].val, "1"), "filter param 2", fails);

    // Reject unknown column & SQL injection attempts
    check(!honk_filter_compile("password_hash = \"x\"", cols, sql, params), "unknown column rejected", fails);
    check(!honk_filter_compile("status = \"open\"; DROP TABLE users", cols, sql, params), "trailing SQLi rejected", fails);
    check(!honk_filter_compile("status = \"unterminated", cols, sql, params), "unterminated string rejected", fails);
    check(!honk_filter_compile("1 = 1", cols, sql, params), "non-ident LHS rejected", fails);

    assert(fails == 0);
    print("test_jwt_filter: ALL 25 CHECKS PASSED!");
}
