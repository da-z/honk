// honk unit tests: Ring & Compojure Ergonomics (headers, cookies, CORS, redirect, typed extractors, ANY, not_found).

import std;
import honk from "..";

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

fn str_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len { if a[i] != b[i] { return false; } }
    return true;
}

fn check(cond: bool, name: const u8[:], fails: i64&) {
    if !cond {
        var msg: u8[>..] = [];
        format(msg, "FAIL: ", name);
        print(msg);
        fails = fails + 1;
    }
}

// Compojure `defroutes`-style composable route function
fn user_routes(cx: Cx&) {
    cx.get("/users/:id") {
        let uid = cx.param_i64("id", -1);
        let page = cx.query_i64("page", 1);
        var b: u8[>..] = [];
        format(b, "{\"id\":", uid, ",\"page\":", page, "}");
        cx.json(200, b);
    };
}

fn reset_cx(cx: Cx&, mid: i64, path: const u8[:], q: const u8[:], raw_hdrs: const u8[:]) {
    cx.fast_out.resize(0, 0);
    cx.resp_hdrs.resize(0, 0);
    cx.req_hdrs.resize(raw_hdrs.len, 0);
    for i in 0..raw_hdrs.len { cx.req_hdrs[i] = raw_hdrs[i]; }
    cx.method_id = mid;
    cx.keep_alive = true;
    cx.sec_headers = false;
    cx.fast_path.resize(0, 0);
    for i in 0..path.len { cx.fast_path.push(path[i]); }
    cx.fast_query.resize(0, 0);
    for i in 0..q.len { cx.fast_query.push(q[i]); }
    cx.taken = false;
    cx.matched_other = false;
    cx.prefix.resize(0, 0);
    cx.params.resize(0, CxParam { key: [], val: [] });
}

fn main() {
    var fails: i64 = 0;
    var raw_ctx = HonkContext { conn_idx: -1, task_slot: -1, fd: -1, method: [], path: [], query: [], body: [], params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8], n_params: 0, handler_id: -1 };
    var cx = Cx {
        ctx: raw_ctx, fast_out: [], req_hdrs: [], auth_payload: [], resp_hdrs: [], inertia_ver: [], fast_mode: true, keep_alive: true,
        sec_headers: false, streamed: false, method_id: HONK_M_GET,
        fast_path: [], fast_query: [], taken: false, matched_other: false,
        prefix: [], params: []
    };

    // 1. Request headers (case-insensitive) & Cookies
    let hdrs = "GET /me HTTP/1.1\r\nHost: localhost\r\nAuthorization:  Bearer tok123 \r\nCookie: theme=dark; sid=xyz99; flag=1\r\n\r\n";
    reset_cx(cx, HONK_M_GET, "/me", "", hdrs);
    var out: u8[>..] = [];
    check(cx.header("authorization", out) && str_eq(out, "Bearer tok123"), "case-insensitive header", fails);
    check(!cx.header("X-Missing", out), "missing header returns false", fails);
    check(cx.cookie("sid", out) && str_eq(out, "xyz99"), "cookie mid lookup", fails);
    check(cx.cookie("theme", out) && str_eq(out, "dark"), "cookie first lookup", fails);
    check(cx.cookie("flag", out) && str_eq(out, "1"), "cookie last lookup", fails);
    check(!cx.cookie("nope", out), "missing cookie returns false", fails);

    // 2. Response headers, Set-Cookie, and CRLF injection rejection
    cx.set_header("X-Req-Id", "abc-1");
    cx.set_header("X-Evil", "bad\r\nInjected: yes"); // MUST be rejected
    cx.set_cookie("sid", "xyz99", "HttpOnly; Path=/");
    cx.created("{\"ok\":true}");
    check(contains(cx.fast_out, "HTTP/1.1 201 Created"), "201 Created status", fails);
    check(contains(cx.fast_out, "X-Req-Id: abc-1\r\n"), "custom response header", fails);
    check(!contains(cx.fast_out, "Injected:"), "CRLF injection blocked", fails);
    check(contains(cx.fast_out, "Set-Cookie: sid=xyz99; HttpOnly; Path=/\r\n"), "Set-Cookie header", fails);

    // 3. Redirect (302) + CRLF redirect rejection
    reset_cx(cx, HONK_M_GET, "/old", "", hdrs);
    cx.redirect(302, "/login");
    check(contains(cx.fast_out, "HTTP/1.1 302 Found\r\nLocation: /login\r\n"), "302 redirect", fails);
    reset_cx(cx, HONK_M_GET, "/old", "", hdrs);
    cx.redirect(302, "/bad\r\nEvil: 1");
    check(contains(cx.fast_out, "HTTP/1.1 400 Bad Request"), "CRLF redirect blocked", fails);

    // 4. Ring `wrap_cors` on GET and OPTIONS preflight
    reset_cx(cx, HONK_M_OPTIONS, "/api/users/7", "", hdrs);
    cx.wrap_cors("https://app.example") { cx =>
        cx.routes() { cx => user_routes(cx); };
    };
    check(contains(cx.fast_out, "HTTP/1.1 204 No Content"), "CORS OPTIONS -> 204", fails);
    check(contains(cx.fast_out, "Access-Control-Allow-Origin: https://app.example\r\n"), "CORS origin on OPTIONS", fails);

    // 5. Compojure `defroutes`, `scope`, typed `param_i64` & `query_i64`
    reset_cx(cx, HONK_M_GET, "/api/users/42", "page=3&sort=asc", hdrs);
    cx.wrap_cors("*") { cx =>
        cx.routes() { cx =>
            cx.scope("/api") { user_routes(cx); };
        };
    };
    check(contains(cx.fast_out, "{\"id\":42,\"page\":3}"), "typed param_i64 + query_i64", fails);
    check(contains(cx.fast_out, "Access-Control-Allow-Origin: *\r\n"), "CORS header on GET", fails);

    // Non-numeric param/query falls back to default
    reset_cx(cx, HONK_M_GET, "/api/users/abc", "page=nope", hdrs);
    cx.routes() { cx => cx.scope("/api") { user_routes(cx); }; };
    check(contains(cx.fast_out, "{\"id\":-1,\"page\":1}"), "typed extractor defaults", fails);

    // 6. Compojure `any` + custom `not_found`
    reset_cx(cx, HONK_M_POST, "/ping", "", hdrs);
    cx.routes() { cx =>
        cx.any("/ping") { cx.text(200, "pong"); };
        cx.not_found()  { cx.text(404, "custom-404"); };
    };
    check(contains(cx.fast_out, "pong"), "cx.any matches POST", fails);

    reset_cx(cx, HONK_M_GET, "/missing", "", hdrs);
    cx.routes() { cx =>
        cx.any("/ping") { cx.text(200, "pong"); };
        cx.not_found()  { cx.text(404, "custom-404"); };
    };
    check(contains(cx.fast_out, "HTTP/1.1 404 Not Found") && contains(cx.fast_out, "custom-404"), "custom cx.not_found", fails);

    assert(fails == 0);
    print("test_ring_compojure: ALL 19 CHECKS PASSED!");
}
