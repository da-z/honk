// honk unit tests: Compressed Radix Trie Router & Fluent Pattern Matcher.

import std;
import honk from "..";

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

fn main() {
    var fails: i64 = 0;

    // 1. Radix Trie: static, :param, multi-param, *wildcard, edge splits, method isolation
    var rt = HonkRouter {
        roots: [0; 7], root_lut: [-1; 896], nodes: [], edges: [], child_bytes: [], child_nodes: [], frozen: false
    };
    honk_router_init(rt);
    honk_router_add(rt, HONK_M_GET, "/", 1);
    honk_router_add(rt, HONK_M_GET, "/health", 2);
    honk_router_add(rt, HONK_M_GET, "/users/:id", 3);
    honk_router_add(rt, HONK_M_POST, "/users/:id", 4);
    honk_router_add(rt, HONK_M_GET, "/repos/:owner/:repo/pulls/:num/files", 5);
    honk_router_add(rt, HONK_M_GET, "/files/*filepath", 6);
    honk_router_add(rt, HONK_M_GET, "/search/repositories", 7);
    honk_router_add(rt, HONK_M_GET, "/search/issues", 8);
    honk_router_freeze(rt);

    var params: HonkParamSpan[8] = [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8];
    var np: i32[1] = [0];

    check(honk_router_lookup(rt, HONK_M_GET, "/", params, np) == 1, "root route", fails);
    check(honk_router_lookup(rt, HONK_M_GET, "/health", params, np) == 2, "static /health", fails);
    check(honk_router_lookup(rt, HONK_M_GET, "/search/repositories", params, np) == 7, "prefix split 1", fails);
    check(honk_router_lookup(rt, HONK_M_GET, "/search/issues", params, np) == 8, "prefix split 2", fails);
    check(honk_router_lookup(rt, HONK_M_GET, "/missing", params, np) == -1, "404 missing", fails);
    check(honk_router_lookup(rt, HONK_M_DELETE, "/users/42", params, np) == -1, "method isolation", fails);
    check(honk_router_lookup(rt, HONK_M_POST, "/users/42", params, np) == 4, "POST /users/:id", fails);

    let p1 = "/users/42";
    check(honk_router_lookup(rt, HONK_M_GET, p1, params, np) == 3 && np[0] == 1, "GET /users/:id", fails);
    let v0 = p1[params[0].val_off .. params[0].val_off + params[0].val_len];
    check(str_eq(v0, "42"), "param id == 42", fails);

    let p3 = "/repos/da-z/honk/pulls/99/files";
    check(honk_router_lookup(rt, HONK_M_GET, p3, params, np) == 5 && np[0] == 3, "3-param route", fails);
    check(str_eq(p3[params[0].val_off .. params[0].val_off + params[0].val_len], "da-z"), "param owner", fails);
    check(str_eq(p3[params[1].val_off .. params[1].val_off + params[1].val_len], "honk"), "param repo", fails);
    check(str_eq(p3[params[2].val_off .. params[2].val_off + params[2].val_len], "99"), "param num", fails);

    let pw = "/files/css/app/main.css";
    check(honk_router_lookup(rt, HONK_M_GET, pw, params, np) == 6 && np[0] == 1, "wildcard route", fails);
    check(str_eq(pw[params[0].val_off .. params[0].val_off + params[0].val_len], "css/app/main.css"), "wildcard capture", fails);

    // 2. Fluent pattern matcher (`honk_match_pattern`)
    var cxp: CxParam[..8] = [];
    check(honk_match_pattern("", "/plaintext", "/plaintext", cxp), "literal match", fails);
    check(!honk_match_pattern("", "/plaintext", "/plain", cxp), "literal mismatch", fails);
    check(honk_match_pattern("/api", "/users/:id", "/api/users/alice", cxp) && cxp.len == 1, "scoped :param", fails);
    check(str_eq(cxp[0].key, "id") && str_eq(cxp[0].val, "alice"), "scoped param value", fails);
    check(!honk_match_pattern("/api", "/users/:id", "/api/users/", cxp), "empty :param rejected", fails);
    check(honk_match_pattern("", "/static/*fp", "/static/a/b/c.js", cxp) && cxp.len == 1, "fluent *wildcard", fails);
    check(str_eq(cxp[0].val, "a/b/c.js"), "fluent wildcard value", fails);

    assert(fails == 0);
    print("test_router: ALL 18 CHECKS PASSED!");
}
