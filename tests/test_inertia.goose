// honk unit tests: Optional Inertia.js Middleware & Protocol (HTML first visit, X-Inertia JSON, 409 version reload, 303 redirects, partial reloads).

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

fn check(cond: bool, name: const u8[:], fails: i64&) {
    if !cond {
        var msg: u8[>..] = [];
        format(msg, "FAIL: ", name);
        print(msg);
        fails = fails + 1;
    }
}

fn setup_cx(cx: Cx&, mid: i64, path: const u8[:], q: const u8[:], raw_hdrs: const u8[:]) {
    cx.fast_out.resize(0, 0);
    cx.resp_hdrs.resize(0, 0);
    cx.inertia_ver.resize(0, 0);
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
    var env = MjEnv { templates: [] };
    env.add_template("app.html", "<!doctype html><html><body><div id=\"app\" data-page=\"{{ page }}\"></div></body></html>");

    var raw_ctx = HonkContext { conn_idx: -1, task_slot: -1, fd: -1, method: [], path: [], query: [], body: [], params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8], n_params: 0, handler_id: -1 };
    var cx = Cx {
        ctx: raw_ctx, fast_out: [], req_hdrs: [], auth_payload: [], resp_hdrs: [], inertia_ver: [],
        fast_mode: true, keep_alive: true, sec_headers: false, streamed: false, method_id: HONK_M_GET,
        fast_path: [], fast_query: [], taken: false, matched_other: false, prefix: [], params: []
    };

    // 1. Initial HTML visit (no X-Inertia header) -> MiniJinja root template with escaped data-page
    setup_cx(cx, HONK_M_GET, "/users/42", "tab=bio", "GET /users/42?tab=bio HTTP/1.1\r\nHost: localhost\r\n\r\n");
    cx.wrap_inertia("v1") { cx =>
        cx.routes() { cx =>
            cx.get("/users/:id") {
                cx.inertia_render(env, "app.html", "Users/Show", "{\"id\":42}");
            };
        };
    };
    check(contains(cx.fast_out, "HTTP/1.1 200 OK"), "HTML visit 200", fails);
    check(contains(cx.fast_out, "Content-Type: text/html"), "HTML visit content-type", fails);
    check(contains(cx.fast_out, "Vary: X-Inertia\r\n"), "HTML visit Vary header", fails);
    check(contains(cx.fast_out, "data-page=\"{&quot;component&quot;:&quot;Users/Show&quot;"), "HTML visit AnTT-escaped data-page", fails);
    check(contains(cx.fast_out, "/users/42?tab=bio"), "HTML visit preserves query in url", fails);

    // 2. X-Inertia SPA navigation (matching version) -> JSON page object + X-Inertia: true
    setup_cx(cx, HONK_M_GET, "/users/42", "", "GET /users/42 HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\nX-Inertia-Version: v1\r\n\r\n");
    cx.wrap_inertia("v1") { cx =>
        cx.routes() { cx =>
            cx.get("/users/:id") {
                cx.inertia_render(env, "app.html", "Users/Show", "{\"id\":42}");
            };
        };
    };
    check(contains(cx.fast_out, "Content-Type: application/json"), "Inertia visit JSON", fails);
    check(contains(cx.fast_out, "X-Inertia: true\r\n"), "Inertia response header", fails);
    check(contains(cx.fast_out, "{\"component\":\"Users/Show\",\"props\":{\"id\":42},\"url\":\"/users/42\",\"version\":\"v1\"}"), "Inertia JSON body", fails);

    // 3. Asset version mismatch on GET -> 409 Conflict + X-Inertia-Location
    setup_cx(cx, HONK_M_GET, "/users/42", "p=2", "GET /users/42?p=2 HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\nX-Inertia-Version: old-ver\r\n\r\n");
    cx.wrap_inertia("v2") { cx =>
        cx.routes() { cx =>
            cx.get("/users/:id") {
                cx.inertia_render(env, "app.html", "Users/Show", "{\"id\":42}");
            };
        };
    };
    check(contains(cx.fast_out, "HTTP/1.1 409 Conflict\r\n"), "version mismatch -> 409", fails);
    check(contains(cx.fast_out, "X-Inertia-Location: /users/42?p=2\r\n"), "409 X-Inertia-Location", fails);

    // 4. Inertia redirects: 303 See Other on PUT/PATCH/DELETE, 302 on POST
    setup_cx(cx, HONK_M_PUT, "/users/42", "", "PUT /users/42 HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\n\r\n");
    cx.inertia_redirect("/users");
    check(contains(cx.fast_out, "HTTP/1.1 303 See Other\r\nLocation: /users\r\n"), "PUT redirect -> 303", fails);

    setup_cx(cx, HONK_M_POST, "/users", "", "POST /users HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\n\r\n");
    cx.inertia_redirect("/users");
    check(contains(cx.fast_out, "HTTP/1.1 302 Found\r\nLocation: /users\r\n"), "POST redirect -> 302", fails);

    // 5. Partial reloads (`X-Inertia-Partial-Component` + `X-Inertia-Partial-Data`)
    setup_cx(cx, HONK_M_GET, "/users", "", "GET /users HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\nX-Inertia-Partial-Component: Users/Index\r\nX-Inertia-Partial-Data: users, stats\r\n\r\n");
    check(cx.inertia_wants_prop("Users/Index", "users"), "partial wants users", fails);
    check(cx.inertia_wants_prop("Users/Index", "stats"), "partial wants stats", fails);
    check(!cx.inertia_wants_prop("Users/Index", "heavy_sidebar"), "partial skips unrequested prop", fails);
    check(cx.inertia_wants_prop("Other/Page", "heavy_sidebar"), "different component includes all props", fails);

    // 6. Inertia v3 `<script data-page="app" type="application/json">` + XSS breakout escaping
    env.add_template("app_v3.html", "<!doctype html><html><head><title data-inertia>App</title></head><body>{{ page_script | safe }}<div id=\"app\"></div></body></html>");
    setup_cx(cx, HONK_M_GET, "/chat", "", "GET /chat HTTP/1.1\r\nHost: localhost\r\n\r\n");
    cx.wrap_inertia("v3") { cx =>
        cx.routes() { cx =>
            cx.get("/chat") {
                var opts = InertiaV3Opts {
                    flash_json: [], clear_history: false, encrypt_history: false, preserve_fragment: false,
                    deferred_props_json: [], merge_props_json: [], prepend_props_json: [],
                    deep_merge_props_json: [], match_props_on_json: [], once_props_json: [], scroll_props_json: []
                };
                inertia_push_raw(opts.flash_json, "{\"notice\":\"Saved </script><img src=x>\"}");
                opts.clear_history = true;
                opts.encrypt_history = true;
                opts.preserve_fragment = true;
                inertia_push_raw(opts.deferred_props_json, "{\"default\":[\"metrics\"]}");
                inertia_push_raw(opts.merge_props_json, "[\"items\"]");
                inertia_push_raw(opts.prepend_props_json, "[\"messages\"]");
                inertia_push_raw(opts.deep_merge_props_json, "[\"filters\"]");
                inertia_push_raw(opts.match_props_on_json, "[\"items.id\"]");
                inertia_push_raw(opts.once_props_json, "{\"models\":{\"prop\":\"models\",\"expiresAt\":null}}");
                inertia_push_raw(opts.scroll_props_json, "{\"logs\":{\"pageName\":\"page\",\"previousPage\":null,\"nextPage\":2,\"currentPage\":1,\"reset\":false}}");
                cx.inertia_render_v3(env, "app_v3.html", "Chat/Index", "{\"msg\":\"</script>hi\"}", opts);
            };
        };
    };
    check(contains(cx.fast_out, "<script data-page=\"app\" type=\"application/json\">"), "v3 script data-page tag", fails);
    check(!contains(cx.fast_out, "</script><img"), "v3 escapes </script> inside script tag", fails);
    check(contains(cx.fast_out, "\\u003c/script\\u003e"), "v3 uses \\u003c escaping", fails);
    check(contains(cx.fast_out, "\"flash\":{\"notice\":"), "v3 top-level flash key", fails);
    check(contains(cx.fast_out, "\"clearHistory\":true"), "v3 clearHistory", fails);
    check(contains(cx.fast_out, "\"encryptHistory\":true"), "v3 encryptHistory", fails);
    check(contains(cx.fast_out, "\"preserveFragment\":true"), "v3 preserveFragment", fails);
    check(contains(cx.fast_out, "\"deferredProps\":{\"default\":[\"metrics\"]}"), "v3 deferredProps", fails);
    check(contains(cx.fast_out, "\"mergeProps\":[\"items\"]"), "v3 mergeProps", fails);
    check(contains(cx.fast_out, "\"prependProps\":[\"messages\"]"), "v3 prependProps", fails);
    check(contains(cx.fast_out, "\"deepMergeProps\":[\"filters\"]"), "v3 deepMergeProps", fails);
    check(contains(cx.fast_out, "\"matchPropsOn\":[\"items.id\"]"), "v3 matchPropsOn", fails);
    check(contains(cx.fast_out, "\"onceProps\":{\"models\":"), "v3 onceProps", fails);
    check(contains(cx.fast_out, "\"scrollProps\":{\"logs\":"), "v3 scrollProps", fails);

    // 7. Inertia v3 XHR headers: Partial-Except, Reset, Except-Once-Props, Scroll-Merge-Intent, Error-Bag, Prefetch
    setup_cx(cx, HONK_M_GET, "/logs", "", "GET /logs HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\nX-Inertia-Partial-Component: Logs/Index\r\nX-Inertia-Partial-Except: sidebar, footer\r\nX-Inertia-Reset: logs\r\nX-Inertia-Except-Once-Props: models, hardware\r\nX-Inertia-Infinite-Scroll-Merge-Intent: prepend\r\nX-Inertia-Error-Bag: createModel\r\nPurpose: prefetch\r\n\r\n");
    check(cx.inertia_is_partial("Logs/Index"), "v3 is_partial match", fails);
    check(cx.inertia_wants_prop("Logs/Index", "logs"), "v3 Partial-Except keeps non-excluded prop", fails);
    check(!cx.inertia_wants_prop("Logs/Index", "sidebar"), "v3 Partial-Except excludes sidebar", fails);
    check(cx.inertia_wants_reset("logs"), "v3 X-Inertia-Reset detects logs", fails);
    check(!cx.inertia_wants_reset("other"), "v3 X-Inertia-Reset ignores other", fails);
    check(cx.inertia_skip_once_prop("models"), "v3 X-Inertia-Except-Once-Props detects models", fails);
    check(!cx.inertia_skip_once_prop("stats"), "v3 X-Inertia-Except-Once-Props ignores stats", fails);
    check(cx.inertia_scroll_prepend(), "v3 infinite scroll prepend intent", fails);
    var ebag: u8[>..] = [];
    check(cx.inertia_error_bag(ebag) && contains(ebag, "createModel"), "v3 X-Inertia-Error-Bag", fails);
    check(cx.inertia_is_prefetch(), "v3 Purpose: prefetch", fails);

    // 8. External / fragment redirect via inertia_location + protocol-relative // collapse
    setup_cx(cx, HONK_M_GET, "//evil.com/path", "", "GET //evil.com/path HTTP/1.1\r\nHost: localhost\r\nX-Inertia: true\r\n\r\n");
    cx.inertia_location("//evil.com/path#sec");
    check(contains(cx.fast_out, "HTTP/1.1 409 Conflict\r\nVary: X-Inertia\r\nX-Inertia-Location: /evil.com/path#sec\r\n"), "v3 inertia_location 409 + // collapse", fails);

    // 9. Large (>4 KB) Inertia v3 page_script does not truncate inside MjCtx
    setup_cx(cx, HONK_M_GET, "/big", "", "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var big_props: u8[>..] = [];
    format(big_props, "{\"items\":[");
    for bi in 0..120 {
        if bi > 0 { big_props.push(44); }
        format(big_props, "{\"id\":", bi, ",\"name\":\"model-entry-payload-check\"}");
    }
    format(big_props, "]}");
    cx.wrap_inertia("v3-big") { cx =>
        cx.routes() { cx =>
            cx.get("/big") {
                var bopts = InertiaV3Opts {
                    flash_json: [], clear_history: false, encrypt_history: false, preserve_fragment: false,
                    deferred_props_json: [], merge_props_json: [], prepend_props_json: [],
                    deep_merge_props_json: [], match_props_on_json: [], once_props_json: [], scroll_props_json: []
                };
                cx.inertia_render_v3(env, "app_v3.html", "BigPage", big_props, bopts);
            };
        };
    };
    check(contains(cx.fast_out, "\"id\":119"), "v3 large payload preserves tail items", fails);
    check(contains(cx.fast_out, "</script><div id=\"app\"></div>"), "v3 large payload preserves closing script tag", fails);

    assert(fails == 0);
    print("test_inertia: ALL 43 CHECKS PASSED!");
}
