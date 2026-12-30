// honk: AnTT-Verified Path-Traversal-Safe Static File Serving & MIME Detection.
//
// Two-layer defense-in-depth:
//   Layer 1 (Formal AnTT proofs): Every byte passes `honk_path_byte_safe` (allowlist [0-9A-Za-z._/-],
//           mechanically rejecting NUL, '%', '\\', control chars, high bytes) and every '/' segment
//           passes `honk_path_seg_safe` (mechanically rejecting empty, ".", and "..").
//   Layer 2 (OS jail): `honk_net_read_static` verifies `realpath(joined)` stays strictly inside
//           `realpath(root)` and opens with `O_RDONLY | O_NOFOLLOW` + `S_ISREG`.

import honk_net;
import honk_core from "../core";

fn honk_validate_static_rel(rel: const u8[:]) -> bool {
    let n = rel.len;
    if n <= 0 || n > 511 { return false; }
    if rel[0] == 47 || rel[n - 1] == 47 { return false; } // no leading or trailing '/'
    var seg_len: i32 = 0;
    var dot_cnt: i32 = 0;
    for i in 0..n {
        let b = rel[i];
        if !honk_path_byte_safe(b) { return false; }
        if b == 47 { // '/'
            if !honk_path_seg_safe(seg_len, dot_cnt) { return false; }
            seg_len = 0;
            dot_cnt = 0;
        } else {
            seg_len = seg_len + 1;
            if b == 46 { dot_cnt = dot_cnt + 1; }
        }
    }
    return honk_path_seg_safe(seg_len, dot_cnt);
}

fn honk_ends_with(s: const u8[:], suf: const u8[:]) -> bool {
    if s.len < suf.len { return false; }
    let off = s.len - suf.len;
    for i in 0..suf.len {
        var c = s[off + i];
        if c >= 65 && c <= 90 { c = c + 32; }
        if c != suf[i] { return false; }
    }
    return true;
}

fn honk_mime_type(path: const u8[:]) -> const u8[:] {
    if honk_ends_with(path, ".html") || honk_ends_with(path, ".htm") { return "text/html; charset=utf-8"; }
    if honk_ends_with(path, ".css")  { return "text/css; charset=utf-8"; }
    if honk_ends_with(path, ".js")   { return "application/javascript; charset=utf-8"; }
    if honk_ends_with(path, ".json") { return "application/json; charset=utf-8"; }
    if honk_ends_with(path, ".svg")  { return "image/svg+xml"; }
    if honk_ends_with(path, ".png")  { return "image/png"; }
    if honk_ends_with(path, ".jpg") || honk_ends_with(path, ".jpeg") { return "image/jpeg"; }
    if honk_ends_with(path, ".wasm") { return "application/wasm"; }
    if honk_ends_with(path, ".txt")  { return "text/plain; charset=utf-8"; }
    return "application/octet-stream";
}
