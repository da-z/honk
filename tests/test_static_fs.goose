// honk unit tests: Static Path Traversal Defense, MIME Types & RFC 9112 §6.3 HTTP/1.1 Parser.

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

    // 1. Static file path traversal defense (AnTT `honk_path_byte_safe` + `honk_path_seg_safe`)
    let bad: const u8[:][12] = [
        "", "/", "../etc/passwd", "a/../../b", "a/../b", "./a",
        "a/./b", "a//b", "a%2e%2e/b", "a\\b", "foo/bar/", ".."
    ];
    for i in 0..12 {
        check(!honk_validate_static_rel(bad[i]), "reject traversal path", fails);
    }
    var nul_path: u8[5] = [97, 46, 116, 0, 120]; // "a.t\0x"
    check(!honk_validate_static_rel(nul_path), "reject NUL byte path", fails);

    let good: const u8[:][5] = [
        "index.html", "css/app.css", "js/v2/bundle.min.js", "img/logo_2x.png", "a-b/c_d.json"
    ];
    for i in 0..5 {
        check(honk_validate_static_rel(good[i]), "accept safe path", fails);
    }

    // 2. MIME type detection
    check(str_eq(honk_mime_type("index.html"), "text/html; charset=utf-8"), "mime html", fails);
    check(str_eq(honk_mime_type("app.css"), "text/css; charset=utf-8"), "mime css", fails);
    check(str_eq(honk_mime_type("app.js"), "application/javascript; charset=utf-8"), "mime js", fails);
    check(str_eq(honk_mime_type("data.json"), "application/json; charset=utf-8"), "mime json", fails);
    check(str_eq(honk_mime_type("img.png"), "image/png"), "mime png", fails);
    check(str_eq(honk_mime_type("blob.bin"), "application/octet-stream"), "mime fallback", fails);

    // 3. Exact HTTP method parsing (no prefix spoofing)
    check(honk_fast_parse_method("GET", 0, 3) == HONK_M_GET, "parse GET", fails);
    check(honk_fast_parse_method("POST", 0, 4) == HONK_M_POST, "parse POST", fails);
    check(honk_fast_parse_method("DELETE", 0, 6) == HONK_M_DELETE, "parse DELETE", fails);
    check(honk_fast_parse_method("PATCH", 0, 5) == HONK_M_PATCH, "parse PATCH", fails);
    check(honk_fast_parse_method("OPTIONS", 0, 7) == HONK_M_OPTIONS, "parse OPTIONS", fails);
    check(honk_fast_parse_method("DELXXX", 0, 6) == -1, "reject DELXXX", fails);
    check(honk_fast_parse_method("PATXX", 0, 5) == -1, "reject PATXX", fails);
    check(honk_fast_parse_method("OPTXXXX", 0, 7) == -1, "reject OPTXXXX", fails);

    // 4. RFC 9112 §6.3 header scanner (smuggling, duplicate CL, multi-token Connection)
    var cl: i64 = 0;
    var wc: bool = false;

    let h_ok = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 42\r\n\r\n";
    check(honk_fast_scan_headers(h_ok, h_ok.len, false, cl, wc) && cl == 42 && !wc, "valid CL + keep-alive", fails);

    let h_te = "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    check(!honk_fast_scan_headers(h_te, h_te.len, false, cl, wc), "reject Transfer-Encoding", fails);

    let h_dup = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n";
    check(!honk_fast_scan_headers(h_dup, h_dup.len, false, cl, wc), "reject duplicate CL", fails);

    let h_badcl = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 10abc\r\n\r\n";
    check(!honk_fast_scan_headers(h_badcl, h_badcl.len, false, cl, wc), "reject garbage CL", fails);

    let h_negcl = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n";
    check(!honk_fast_scan_headers(h_negcl, h_negcl.len, false, cl, wc), "reject negative CL", fails);

    let h_multi = "GET /x HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, close\r\n\r\n";
    check(honk_fast_scan_headers(h_multi, h_multi.len, false, cl, wc) && wc, "multi-token Connection: Upgrade, close", fails);

    let h_custom = "GET /x HTTP/1.1\r\nHost: a\r\nConnection: custom\r\n\r\n";
    check(honk_fast_scan_headers(h_custom, h_custom.len, false, cl, wc) && !wc, "Connection: custom stays keep-alive", fails);

    assert(fails == 0);
    print("test_static_fs: ALL 39 CHECKS PASSED!");
}
