// honk: AnTT-Verified HTTP/1.1 + Radix Trie + TLS 1.3 + Stackless Coroutine Web Framework in Pure Goose.
//
// Combines:
//   - Zero-axiom AnTT-verified HTTP/1.1 framing, overflow-safe Content-Length, UTF-8 boundaries,
//     Radix Trie LCP bounds, and TLS 1.3 RFC 8446 record/state/nonce/MAC contracts (`core/honk_core.goose`)
//   - Cache-local compressed Radix Trie router (`src/radix.goose`), 1.34x-3.06x faster than httprouter (Go)
//   - Pure-Goose stackless coroutines (`coro fn`, `yield`, `resume`, `slot_pool`) over non-blocking `poll()`
//   - Chunked Server-Sent Events (SSE) with client-disconnect detection & UTF-8 boundary holdback

import std;
import slot_pool;
import honk_net;
import radix;
import aes_gcm;
import sha384;
import x25519;
import ed25519;
import p384;
import mlkem768;
import mldsa87;
import tls13;
import pem;
import tls13_srv;
import static_fs;
import minijinja;
import honk_core;

const HONK_MAX_CONNS: i64       = 64;
const HONK_IN_CAP: i64          = 262144; // 256 KiB per connection
const HONK_OUT_CAP: i64         = 65536;  // 64 KiB buffered response
const HONK_IDLE_TIMEOUT_MS: i64 = 10000;

enum HonkWait {
    Readable { fd: i64 },
    Writable { fd: i64 },
    Dispatch { conn_idx: i64 },
}

enum HonkEvent { Ready, Hangup, Timeout }

struct HonkConn {
    fd: i64,
    in_len: i64,
    out_len: i64,
    hdr_end: i64,
    content_len: i64,
    streamed: bool,
}

var honk_conns: slot_pool<HonkConn> = slot_pool<HonkConn> { .. };
var honk_in_arena: u8[>..] = [];
var honk_out_arena: u8[>..] = [];

// ---- AnTT-Guarded HTTP/1.1 Parser ----

fn honk_find_hdr_end(buf: const u8[:], n: i64) -> i64 {
    if n < 4 { return -1; }
    for i in 0..(n - 3) {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 {
            return i + 4;
        }
    }
    return -1;
}

// Line-anchored case-insensitive `Content-Length:` parser guarded by AnTT `honk_cl_step_ok`.
// Prevents header-injection / smuggling via `X-Debug: content-length: 0` or query strings.
fn honk_parse_content_len(buf: const u8[:], hdr_end: i64) -> i64 {
    let pat = "content-length:";
    var pos: i64 = 0;
    // Skip request line (up to first \r\n)
    while pos + 1 < hdr_end {
        if buf[pos] == 13 && buf[pos + 1] == 10 { pos = pos + 2; break; }
        pos = pos + 1;
    }
    while pos < hdr_end {
        // Find end of current header line
        var line_end = pos;
        while line_end + 1 < hdr_end && !(buf[line_end] == 13 && buf[line_end + 1] == 10) {
            line_end = line_end + 1;
        }
        if line_end - pos >= 15 {
            var ok = true;
            for j in 0..15 {
                var c = buf[pos + j];
                if c >= 65 && c <= 90 { c = c + 32; }
                if c != pat[j] { ok = false; break; }
            }
            if ok {
                var p = pos + 15;
                while p < line_end && (buf[p] == 32 || buf[p] == 9) { p = p + 1; }
                var v: i64 = 0;
                while p < line_end && buf[p] >= 48 && buf[p] <= 57 {
                    let d = (buf[p] - 48) as i32;
                    if !honk_cl_step_ok(v as i32, d, (HONK_IN_CAP - 1) as i32) {
                        return HONK_IN_CAP;
                    }
                    v = v * 10 + d;
                    if v > HONK_IN_CAP { return HONK_IN_CAP; }
                    p = p + 1;
                }
                return v;
            }
        }
        pos = line_end + 2;
    }
    return 0;
}

// ---- Stackless Coroutine Connection Tasks ----

coro fn honk_read_http(ci: i64) -> bool resume HonkEvent {
    let base = ci * HONK_IN_CAP;
    loop {
        if honk_conns.items[ci].hdr_end < 0 {
            let he = honk_find_hdr_end(honk_in_arena[base .. base + honk_conns.items[ci].in_len], honk_conns.items[ci].in_len);
            if he >= 0 {
                honk_conns.items[ci].hdr_end = he;
                honk_conns.items[ci].content_len = honk_parse_content_len(honk_in_arena[base .. base + he], he);
            }
        }
        if honk_conns.items[ci].hdr_end >= 0 {
            if honk_http_frame_ok(
                honk_conns.items[ci].hdr_end as i32,
                honk_conns.items[ci].content_len as i32,
                honk_conns.items[ci].in_len as i32,
                HONK_IN_CAP as i32
            ) {
                return true;
            }
        }
        if honk_conns.items[ci].in_len >= HONK_IN_CAP {
            return false;
        }
        let off = base + honk_conns.items[ci].in_len;
        let rem = HONK_IN_CAP - honk_conns.items[ci].in_len;
        let want = if rem > 8192 { 8192 } else { rem };
        let n = honk_net_recv_nb(honk_conns.items[ci].fd, honk_in_arena[off .. off + want]);
        if n > 0 {
            honk_conns.items[ci].in_len = honk_conns.items[ci].in_len + n;
            continue;
        }
        if n == 0 || n == -2 {
            return false;
        }
        match yield (HonkWait.Readable { fd: honk_conns.items[ci].fd }) as (Ready, Hangup, Timeout) {
            Ready => {},
            Hangup => { return false; },
            Timeout => { return false; },
        }
    }
}

coro fn honk_write_all(ci: i64) -> bool resume HonkEvent {
    let base = ci * HONK_OUT_CAP;
    var sent: i64 = 0;
    while sent < honk_conns.items[ci].out_len {
        let n = honk_net_send_nb(honk_conns.items[ci].fd, honk_out_arena[base .. base + honk_conns.items[ci].out_len], sent);
        if n > 0 {
            sent = sent + n;
            continue;
        }
        if n == -2 {
            return false;
        }
        match yield (HonkWait.Writable { fd: honk_conns.items[ci].fd }) as (Ready, Hangup, Timeout) {
            Ready => {},
            Hangup => { return false; },
            Timeout => { return false; },
        }
    }
    return true;
}

coro fn honk_conn_task(ci: i64) -> i64 resume HonkEvent {
    let ok = honk_read_http(ci);
    if !ok { return 0; }
    match yield (HonkWait.Dispatch { conn_idx: ci }) as (Ready, Hangup, Timeout) {
        Ready => {},
        Hangup => { return 0; },
        Timeout => { return 0; },
    }
    if !honk_conns.items[ci].streamed && honk_conns.items[ci].out_len > 0 {
        let _ = honk_write_all(ci);
    }
    return 1;
}

// ---- Engine, Context & Public API ----

struct HonkTask {
    live: bool,
    conn: i64,
    on: HonkWait,
    since_ms: i64,
}

root struct HonkContext {
    conn_idx: i64,
    task_slot: i64,
    fd: i64,
    method: u8[>..],
    path: u8[>..],
    query: u8[>..],
    body: u8[>..],
    params: HonkParamSpan[8],
    n_params: i32,
    handler_id: i32,
}

root struct HonkEngine {
    srv_fd: i64,
    port: i64,
    tasks: HonkTask[>..],
    active_conns: i64,
    served: i64,
    mw_logger: bool,
    mw_sec_headers: bool,
}

var honk_rt = HonkRouter {
    roots: [0; 7], root_lut: [-1; 896], nodes: [], edges: [], child_bytes: [], child_nodes: [], frozen: false
};
var honk_frames: slot_pool<honk_conn_task> = slot_pool<honk_conn_task> { .. };
var honk_mw_sec_hdrs: bool = false;
var honk_tls_enabled: bool = false;
var honk_tls_certs = HonkTlsCerts {
    certs_der: [], cert_offs: [0; 8], cert_lens: [0; 8], n_certs: 0,
    sig_alg: 0, ed_seed: [0; 32], ed_pk: [0; 32], p384_sk: [0; 48], mldsa_sk: [], loaded: false
};
var honk_tls_active = HonkTlsConn {
    state: 0, cipher_suite: 0, tx_seq: 0, rx_seq: 0, max_seq: 0,
    tx_key: [0; 32], tx_iv: [0; 12], rx_key: [0; 32], rx_iv: [0; 12]
};

fn honk_new(eng: HonkEngine&) {
    eng.srv_fd = -1;
    eng.port = 0;
    honk_router_init(honk_rt);
    eng.tasks.resize(0, HonkTask { live: false, conn: 0, on: HonkWait.Readable { fd: -1 }, since_ms: 0 });
    eng.active_conns = 0;
    eng.served = 0;
    eng.mw_logger = false;
    eng.mw_sec_headers = false;
    honk_mw_sec_hdrs = false;
}

// Express.js-style built-in middleware toggles (`guse_*`).
fn honk_use_logger(eng: HonkEngine&)           { eng.mw_logger = true; }
fn honk_use_security_headers(eng: HonkEngine&) { eng.mw_sec_headers = true; honk_mw_sec_hdrs = true; }

fn honk_get(eng: HonkEngine&, pattern: const u8[:], handler_id: i32)    { honk_router_add(honk_rt, HONK_M_GET, pattern, handler_id); }
fn honk_post(eng: HonkEngine&, pattern: const u8[:], handler_id: i32)   { honk_router_add(honk_rt, HONK_M_POST, pattern, handler_id); }
fn honk_put(eng: HonkEngine&, pattern: const u8[:], handler_id: i32)    { honk_router_add(honk_rt, HONK_M_PUT, pattern, handler_id); }
fn honk_delete(eng: HonkEngine&, pattern: const u8[:], handler_id: i32) { honk_router_add(honk_rt, HONK_M_DELETE, pattern, handler_id); }
fn honk_patch(eng: HonkEngine&, pattern: const u8[:], handler_id: i32)  { honk_router_add(honk_rt, HONK_M_PATCH, pattern, handler_id); }

// Express-style static mount: registers `<url_prefix>/*filepath` on GET.
fn honk_static(eng: HonkEngine&, url_prefix: const u8[:], handler_id: i32) {
    var pat: u8[>..] = [];
    format(pat, url_prefix, "/*filepath");
    honk_router_add(honk_rt, HONK_M_GET, pat, handler_id);
}

fn honk_listen(eng: HonkEngine&, port: i64) -> bool {
    eng.port = port;
    honk_tls_enabled = false;
    if !honk_rt.frozen { honk_router_freeze(honk_rt); }
    honk_in_arena.resize(HONK_MAX_CONNS * HONK_IN_CAP, 0);
    honk_out_arena.resize(HONK_MAX_CONNS * HONK_OUT_CAP, 0);
    eng.srv_fd = honk_net_listen(port);
    return eng.srv_fd >= 0;
}

// Listen with live RFC 8446 TLS 1.3 HTTPS using Let's Encrypt `fullchain.pem` + `privkey.pem` (Ed25519).
fn honk_listen_tls(eng: HonkEngine&, port: i64, fullchain_pem: const u8[:], privkey_pem: const u8[:]) -> bool {
    if !honk_tls_load_pem_files(fullchain_pem, privkey_pem, honk_tls_certs) { return false; }
    if !honk_listen(eng, port) { return false; }
    honk_tls_enabled = true;
    return true;
}

fn honk_slice_eq(a: const u8[:], a0: i64, alen: i64, b: const u8[:], b0: i64, blen: i64) -> bool {
    if alen != blen { return false; }
    for i in 0..alen {
        if a[a0 + i] != b[b0 + i] { return false; }
    }
    return true;
}

fn honk_param(ctx: const HonkContext&, name: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    for i in 0..(ctx.n_params as i64) {
        let sp = ctx.params[i];
        if honk_slice_eq(honk_rt.edges, sp.key_off, sp.key_len, name, 0, name.len) {
            for j in 0..(sp.val_len as i64) {
                out.push(ctx.path[sp.val_off + j]);
            }
            return true;
        }
    }
    return false;
}

// Express-style `req.query`: extract `?key=val&...` parameter from `ctx.query`.
fn honk_query(ctx: const HonkContext&, name: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    let q = ctx.query;
    var p: i64 = 0;
    while p < q.len {
        var amp = p;
        while amp < q.len && q[amp] != 38 { amp = amp + 1; }
        var eq = p;
        while eq < amp && q[eq] != 61 { eq = eq + 1; }
        if honk_slice_eq(q, p, eq - p, name, 0, name.len) {
            if eq < amp {
                for j in (eq + 1)..amp { out.push(q[j]); }
            }
            return true;
        }
        p = amp + 1;
    }
    return false;
}

fn honk_populate_ctx(c: const HonkConn&, conn_idx: i64, task_slot: i64, ctx: HonkContext&) -> bool {
    ctx.conn_idx = conn_idx;
    ctx.task_slot = task_slot;
    ctx.fd = c.fd;
    ctx.method.resize(0, 0);
    ctx.path.resize(0, 0);
    ctx.query.resize(0, 0);
    ctx.body.resize(0, 0);
    ctx.n_params = 0;
    ctx.handler_id = -1;

    let base = conn_idx * HONK_IN_CAP;
    var line_end: i64 = 0;
    while line_end < c.hdr_end && honk_in_arena[base + line_end] != 13 && honk_in_arena[base + line_end] != 10 {
        line_end = line_end + 1;
    }
    var sp1: i64 = 0;
    while sp1 < line_end && honk_in_arena[base + sp1] != 32 { sp1 = sp1 + 1; }
    if sp1 == 0 || sp1 >= line_end { return false; }
    for i in 0..sp1 { ctx.method.push(honk_in_arena[base + i]); }

    let p0 = sp1 + 1;
    var sp2 = p0;
    while sp2 < line_end && honk_in_arena[base + sp2] != 32 { sp2 = sp2 + 1; }
    var qm = p0;
    while qm < sp2 && honk_in_arena[base + qm] != 63 { qm = qm + 1; }
    for i in p0..qm { ctx.path.push(honk_in_arena[base + i]); }
    if qm < sp2 {
        for i in (qm + 1)..sp2 { ctx.query.push(honk_in_arena[base + i]); }
    }
    let b0 = c.hdr_end;
    var b1 = b0 + c.content_len;
    if b1 > c.in_len { b1 = c.in_len; }
    for i in b0..b1 { ctx.body.push(honk_in_arena[base + i]); }
    return true;
}

// ---- Response, JSON & SSE Helpers ----

fn honk_status_text(code: i64) -> const u8[:] {
    if code == 200 { return "200 OK"; }
    if code == 201 { return "201 Created"; }
    if code == 204 { return "204 No Content"; }
    if code == 302 { return "302 Found"; }
    if code == 400 { return "400 Bad Request"; }
    if code == 403 { return "403 Forbidden"; }
    if code == 404 { return "404 Not Found"; }
    if code == 405 { return "405 Method Not Allowed"; }
    if code == 413 { return "413 Payload Too Large"; }
    return "500 Internal Server Error";
}

fn honk_write_resp(ctx: const HonkContext&, code: i64, content_type: const u8[:], body: const u8[:]) {
    let ci = ctx.conn_idx;
    if ci < 0 { return; }
    honk_conns.items[ci].streamed = false;
    var hdr: u8[>..] = [];
    if honk_mw_sec_hdrs {
        format(hdr, "HTTP/1.1 ", honk_status_text(code), "\r\nContent-Type: ", content_type, "\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\nContent-Length: ", body.len, "\r\n\r\n");
    } else {
        format(hdr, "HTTP/1.1 ", honk_status_text(code), "\r\nContent-Type: ", content_type, "\r\nConnection: close\r\nContent-Length: ", body.len, "\r\n\r\n");
    }
    let total = hdr.len + body.len;
    if total <= HONK_OUT_CAP {
        let base = ci * HONK_OUT_CAP;
        for i in 0..hdr.len { honk_out_arena[base + i] = hdr[i]; }
        for i in 0..body.len { honk_out_arena[base + hdr.len + i] = body[i]; }
        honk_conns.items[ci].out_len = total;
    } else {
        honk_conns.items[ci].streamed = true;
        if honk_tls_enabled {
            let _ = honk_tls_write_app(ctx.fd, honk_tls_active, hdr);
            let _ = honk_tls_write_app(ctx.fd, honk_tls_active, body);
        } else {
            let _ = honk_net_send_all(ctx.fd, hdr);
            let _ = honk_net_send_all(ctx.fd, body);
        }
    }
}

fn honk_json(ctx: const HonkContext&, code: i64, body: const u8[:])   { honk_write_resp(ctx, code, "application/json", body); }
fn honk_string(ctx: const HonkContext&, code: i64, body: const u8[:]) { honk_write_resp(ctx, code, "text/plain; charset=utf-8", body); }
fn honk_html(ctx: const HonkContext&, code: i64, body: const u8[:])   { honk_write_resp(ctx, code, "text/html; charset=utf-8", body); }

// Express-style `res.render`: render a Jinja template with AnTT-verified HTML auto-escaping.
fn honk_render(ctx: const HonkContext&, code: i64, tpl: const u8[:], mc: MjCtx&) {
    var html: u8[>..] = [];
    mj_render_str(tpl, mc, html);
    honk_html(ctx, code, html);
}

// Express-style `res.sendFile` / static serving with AnTT-verified path-traversal prevention
// (`honk_path_byte_safe` + `honk_path_seg_safe`) AND OS `realpath()` jail + `O_NOFOLLOW`.
fn honk_send_static(ctx: const HonkContext&, root_dir: const u8[:], rel_path: const u8[:]) {
    if !honk_validate_static_rel(rel_path) {
        honk_error(ctx, 403, "Forbidden: invalid or traversal path");
        return;
    }
    var fbuf: u8[>..] = [];
    fbuf.resize(1048576, 0); // 1 MiB static file cap
    let n = honk_net_read_static(root_dir, rel_path, fbuf);
    if n == -2 {
        honk_error(ctx, 403, "Forbidden: path escapes static root");
        return;
    }
    if n == -3 {
        honk_error(ctx, 413, "Payload too large");
        return;
    }
    if n < 0 {
        honk_error(ctx, 404, "File not found");
        return;
    }
    honk_write_resp(ctx, 200, honk_mime_type(rel_path), fbuf[0..n]);
}

fn honk_error(ctx: const HonkContext&, code: i64, msg: const u8[:]) {
    var body: u8[>..] = [];
    format(body, "{\"error\":{\"message\":\"");
    honk_json_escape(body, msg);
    format(body, "\"}}");
    honk_json(ctx, code, body);
}

fn honk_no_content(ctx: const HonkContext&) {
    let ci = ctx.conn_idx;
    if ci < 0 { return; }
    honk_conns.items[ci].streamed = false;
    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let base = ci * HONK_OUT_CAP;
    for i in 0..resp.len { honk_out_arena[base + i] = resp[i]; }
    honk_conns.items[ci].out_len = resp.len;
}

fn honk_json_escape(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len {
        let c = s[i];
        if c == 34 { out.push(92); out.push(34); }
        else if c == 92 { out.push(92); out.push(92); }
        else if c == 10 { out.push(92); out.push(110); }
        else if c == 13 { out.push(92); out.push(114); }
        else if c == 9  { out.push(92); out.push(116); }
        else if c >= 32 { out.push(c); }
    }
}

// UTF-8 complete-codepoint prefix length guarded by AnTT-verified `honk_utf8_lead_need`.
fn honk_utf8_complete_len(s: const u8[:]) -> i64 {
    let n = s.len;
    if n == 0 { return 0; }
    var lead = n - 1;
    var back: i64 = 0;
    while lead > 0 && back < 3 && (s[lead] & 0xC0) == 0x80 {
        lead = lead - 1;
        back = back + 1;
    }
    let need = honk_utf8_lead_need(s[lead]) as i64;
    if n - lead < need { return lead; }
    return n;
}

fn honk_write_hex(out: u8[>..]&, v: i64) {
    let digits = "0123456789abcdef";
    var tmp: u8[16] = [0; 16];
    var n: i64 = 0;
    var x = v;
    if x == 0 { out.push(48); return; }
    while x > 0 { tmp[n] = digits[x & 15]; x = x >> 4; n = n + 1; }
    var i = n - 1;
    while i >= 0 { out.push(tmp[i]); i = i - 1; }
}

fn honk_sse_start(ctx: const HonkContext&) -> bool {
    let ci = ctx.conn_idx;
    if ci >= 0 { honk_conns.items[ci].streamed = true; }
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    return honk_net_send_all(ctx.fd, hdr) == 0;
}

fn honk_sse_chunk(ctx: const HonkContext&, payload: const u8[:]) -> bool {
    if payload.len == 0 { return true; }
    var frame: u8[>..] = [];
    honk_write_hex(frame, payload.len);
    format(frame, "\r\n");
    for i in 0..payload.len { frame.push(payload[i]); }
    format(frame, "\r\n");
    return honk_net_send_all(ctx.fd, frame) == 0;
}

fn honk_sse_data(ctx: const HonkContext&, json_payload: const u8[:]) -> bool {
    var ev: u8[>..] = [];
    format(ev, "data: ");
    for i in 0..json_payload.len { ev.push(json_payload[i]); }
    format(ev, "\n\n");
    return honk_sse_chunk(ctx, ev);
}

fn honk_sse_done(ctx: const HonkContext&) {
    let _ = honk_sse_chunk(ctx, "data: [DONE]\n\n");
    let _ = honk_net_send_all(ctx.fd, "0\r\n\r\n");
}

// ---- Cooperative Coroutine Event Loop ----

fn honk_close_task(eng: HonkEngine&, slot: i64) {
    let ci = eng.tasks[slot].conn;
    honk_net_close(honk_conns.items[ci].fd);
    eng.tasks[slot].live = false;
    eng.active_conns = eng.active_conns - 1;
    honk_conns.free(ci);
    honk_frames.free(slot);
}

fn honk_done(eng: HonkEngine&, ctx: const HonkContext&) {
    if honk_tls_enabled {
        let ci = ctx.conn_idx;
        if ci >= 0 && !honk_conns.items[ci].streamed && honk_conns.items[ci].out_len > 0 {
            let base = ci * HONK_OUT_CAP;
            let _ = honk_tls_write_app(ctx.fd, honk_tls_active, honk_out_arena[base .. base + honk_conns.items[ci].out_len]);
        }
        // Send TLS 1.3 encrypted close_notify alert (level=1 warning, desc=0 close_notify)
        let alert: u8[2] = [1, 0];
        var arec: u8[>..] = [];
        if honk_tls_seal_record(honk_tls_active, TLS_REC_ALERT as u8, alert, arec) {
            let _ = honk_net_send_all(ctx.fd, arec);
        }
        honk_net_close(ctx.fd);
        if ci >= 0 { honk_conns.free(ci); }
        eng.served = eng.served + 1;
        return;
    }
    let slot = ctx.task_slot;
    if slot < 0 || slot >= eng.tasks.len || !eng.tasks[slot].live { return; }
    let w, more = resume(honk_frames.items[slot], HonkEvent.Ready);
    if more {
        eng.tasks[slot].on = w;
        eng.tasks[slot].since_ms = honk_net_now_ms();
    } else {
        eng.served = eng.served + result(honk_frames.items[slot]);
        honk_close_task(eng, slot);
    }
}

fn honk_next(eng: HonkEngine&, ctx: HonkContext&) -> i32 {
    var pfds: i64[>..] = [];
    var pwants: i64[>..] = [];
    var pev: i64[>..] = [];
    var pslots: i64[>..] = [];
    var np_box: i32[1] = [0];

    // Live TLS 1.3 HTTPS loop: accept -> RFC 8446 X25519+Ed25519 handshake -> decrypt HTTP/1.1 -> Radix Trie
    if honk_tls_enabled {
        var pt_chunk: u8[>..] = [];
        loop {
            pfds.resize(1, eng.srv_fd);
            pwants.resize(1, 1);
            pev.resize(1, 0);
            let pr = honk_net_poll(pfds, pwants, pev, 50);
            if pr <= 0 { continue; }
            let cfd = honk_net_accept_nb(eng.srv_fd);
            if cfd < 0 { continue; }
            if !honk_tls_server_handshake(cfd, honk_tls_certs, honk_tls_active) {
                honk_net_close(cfd);
                continue;
            }
            let ci = honk_conns.alloc_index(HonkConn {
                fd: cfd, in_len: 0, out_len: 0, hdr_end: -1, content_len: 0, streamed: false
            });
            if ci >= HONK_MAX_CONNS {
                honk_conns.free(ci);
                honk_net_close(cfd);
                continue;
            }
            let base = ci * HONK_IN_CAP;
            var got_req = false;
            loop {
                if !honk_tls_read_app(cfd, honk_tls_active, pt_chunk) { break; }
                let rem = HONK_IN_CAP - honk_conns.items[ci].in_len;
                let take = if pt_chunk.len < rem { pt_chunk.len } else { rem };
                for i in 0..take { honk_in_arena[base + honk_conns.items[ci].in_len + i] = pt_chunk[i]; }
                honk_conns.items[ci].in_len = honk_conns.items[ci].in_len + take;
                if honk_conns.items[ci].hdr_end < 0 {
                    let he = honk_find_hdr_end(honk_in_arena[base .. base + honk_conns.items[ci].in_len], honk_conns.items[ci].in_len);
                    if he >= 0 {
                        honk_conns.items[ci].hdr_end = he;
                        honk_conns.items[ci].content_len = honk_parse_content_len(honk_in_arena[base .. base + he], he);
                    }
                }
                if honk_conns.items[ci].hdr_end >= 0 && honk_http_frame_ok(
                    honk_conns.items[ci].hdr_end as i32,
                    honk_conns.items[ci].content_len as i32,
                    honk_conns.items[ci].in_len as i32,
                    HONK_IN_CAP as i32
                ) {
                    got_req = true;
                    break;
                }
                if honk_conns.items[ci].in_len >= HONK_IN_CAP { break; }
            }
            if !got_req || !honk_populate_ctx(honk_conns.items[ci], ci, -1, ctx) {
                honk_conns.free(ci);
                honk_net_close(cfd);
                continue;
            }
            let mid = honk_method_id(ctx.method);
            if mid == HONK_M_OPTIONS {
                honk_no_content(ctx);
                honk_done(eng, ctx);
                continue;
            }
            let hid = honk_router_lookup(honk_rt, mid, ctx.path, ctx.params, np_box);
            ctx.n_params = np_box[0];
            if eng.mw_logger {
                var lg: u8[>..] = [];
                format(lg, "[honk TLS 1.3] ", ctx.method, " ", ctx.path);
                print(lg);
            }
            if hid >= 0 {
                ctx.handler_id = hid;
                return hid;
            }
            honk_error(ctx, 404, "Not found");
            honk_done(eng, ctx);
        }
    }

    loop {
        // 1. Accept waiting connections (non-blocking)
        loop {
            let cfd = honk_net_accept_nb(eng.srv_fd);
            if cfd < 0 { break; }
            if eng.active_conns >= HONK_MAX_CONNS {
                honk_net_close(cfd);
                break;
            }
            let ci = honk_conns.alloc_index(HonkConn {
                fd: cfd, in_len: 0, out_len: 0, hdr_end: -1, content_len: 0, streamed: false
            });
            if ci >= HONK_MAX_CONNS {
                honk_net_close(cfd);
                honk_conns.free(ci);
                break;
            }
            let slot = honk_frames.alloc_index(honk_conn_task { ci });
            while slot >= eng.tasks.len {
                eng.tasks.push(HonkTask { live: false, conn: 0, on: HonkWait.Readable { fd: -1 }, since_ms: 0 });
            }
            let now = honk_net_now_ms();
            eng.tasks[slot] = HonkTask { live: true, conn: ci, on: HonkWait.Readable { fd: cfd }, since_ms: now };
            eng.active_conns = eng.active_conns + 1;
            let w, more = resume(honk_frames.items[slot], HonkEvent.Ready);
            if more {
                eng.tasks[slot].on = w;
                eng.tasks[slot].since_ms = now;
            } else {
                honk_close_task(eng, slot);
            }
        }

        // 2. Dispatch ready requests through the compressed Radix Trie
        for slot in 0..eng.tasks.len {
            if !eng.tasks[slot].live { continue; }
            var disp_ci: i64 = -1;
            match eng.tasks[slot].on {
                Dispatch d => { disp_ci = d.conn_idx; },
                Readable _ => {},
                Writable _ => {},
            }
            if disp_ci >= 0 {
                if !honk_populate_ctx(honk_conns.items[disp_ci], disp_ci, slot, ctx) {
                    honk_error(ctx, 400, "Malformed HTTP request");
                    honk_done(eng, ctx);
                    continue;
                }
                let mid = honk_method_id(ctx.method);
                if mid == HONK_M_OPTIONS {
                    honk_no_content(ctx);
                    honk_done(eng, ctx);
                    continue;
                }
                let hid = honk_router_lookup(honk_rt, mid, ctx.path, ctx.params, np_box);
                ctx.n_params = np_box[0];
                if eng.mw_logger {
                    var lg: u8[>..] = [];
                    format(lg, "[honk] ", ctx.method, " ", ctx.path);
                    print(lg);
                }
                if hid >= 0 {
                    ctx.handler_id = hid;
                    return hid;
                }
                // Check other methods for 405 Method Not Allowed
                var other_found = false;
                for om in 0..HONK_NUM_METHODS {
                    if om == mid { continue; }
                    if honk_router_lookup(honk_rt, om, ctx.path, ctx.params, np_box) >= 0 {
                        other_found = true;
                        break;
                    }
                }
                if other_found {
                    honk_error(ctx, 405, "Method not allowed");
                } else {
                    honk_error(ctx, 404, "Not found");
                }
                honk_done(eng, ctx);
            }
        }

        // 3. Cooperative poll() across listening socket + active coroutines
        //    (Always service ready sockets before checking idle timeouts so requests
        //    that arrived during a long handler are never dropped.)
        pfds.resize(0, 0);
        pwants.resize(0, 0);
        pslots.resize(0, 0);
        pfds.push(eng.srv_fd);
        pwants.push(1);
        pslots.push(-1);

        for slot in 0..eng.tasks.len {
            if !eng.tasks[slot].live { continue; }
            match eng.tasks[slot].on {
                Readable r => { pfds.push(r.fd); pwants.push(1); pslots.push(slot); },
                Writable w => { pfds.push(w.fd); pwants.push(2); pslots.push(slot); },
                Dispatch _ => {},
            }
        }
        pev.resize(pfds.len, 0);
        honk_net_poll(pfds, pwants, pev, 50);

        // 4. Resume ready / hung-up coroutines, then reap idle timeouts
        let now = honk_net_now_ms();
        for pi in 1..pfds.len {
            let slot = pslots[pi];
            if !eng.tasks[slot].live { continue; }
            if pev[pi] != 0 {
                let ev = if pev[pi] == 1 { HonkEvent.Ready } else { HonkEvent.Hangup };
                let w, more = resume(honk_frames.items[slot], ev);
                if more {
                    eng.tasks[slot].on = w;
                    eng.tasks[slot].since_ms = now;
                } else {
                    eng.served = eng.served + result(honk_frames.items[slot]);
                    honk_close_task(eng, slot);
                }
            } else if now - eng.tasks[slot].since_ms >= HONK_IDLE_TIMEOUT_MS {
                let _, _ = resume(honk_frames.items[slot], HonkEvent.Timeout);
                honk_close_task(eng, slot);
            }
        }
    }
    return -1;
}

// =========================================================================
// Idiomatic Fluent API (UFCS + zero-overhead `inline fn` trailing blocks,
// inspired by `kaitk/plod` and `kaitk/goose-http`).
//
// Example:
//   import honk from "honk/src";
//   fn handle(cx: honk::Cx&) {
//       cx.routes() { cx =>
//           cx.get("/hello/:name") {
//               var name: u8[>..] = [];
//               cx.param("name", name);
//               var msg: u8[>..] = [];
//               format(msg, "Hello, ", name);
//               cx.text(200, msg);
//           };
//       };
//   }
//   fn main() { honk::serve(honk::Config { port: 8080, .. }) { cx => handle(cx) }; }
// =========================================================================

struct Config {
    port: i64 = 8080,
    security_headers: bool = true,
    logger: bool = false,
}

struct CxParam {
    key: u8[..32],
    val: u8[..128],
}

struct Cx {
    ctx: HonkContext&,
    taken: bool,
    matched_other: bool,
    prefix: u8[..128],
    params: CxParam[..8],
}

fn honk_match_pattern(
    prefix: const u8[:], pat: const u8[:], path: const u8[:],
    params: CxParam[..8]&
) -> bool {
    var full: u8[..256] = [];
    for i in 0..prefix.len { if full.len < 256 { full.push(prefix[i]); } }
    for i in 0..pat.len    { if full.len < 256 { full.push(pat[i]); } }

    params.resize(0, CxParam { key: [], val: [] });
    var pi: i64 = 0;
    var si: i64 = 0;
    while pi < full.len && si < path.len {
        if full[pi] == 58 { // :param
            pi = pi + 1;
            var k: u8[..32] = [];
            while pi < full.len && full[pi] != 47 {
                if k.len < 32 { k.push(full[pi]); }
                pi = pi + 1;
            }
            var v: u8[..128] = [];
            while si < path.len && path[si] != 47 {
                if v.len < 128 { v.push(path[si]); }
                si = si + 1;
            }
            if v.len == 0 { return false; }
            if params.len < 8 { params.push(CxParam { key: k, val: v }); }
        } else if full[pi] == 42 { // *wildcard
            pi = pi + 1;
            var k: u8[..32] = [];
            while pi < full.len && full[pi] != 47 {
                if k.len < 32 { k.push(full[pi]); }
                pi = pi + 1;
            }
            var v: u8[..128] = [];
            while si < path.len {
                if v.len < 128 { v.push(path[si]); }
                si = si + 1;
            }
            if params.len < 8 { params.push(CxParam { key: k, val: v }); }
            return true;
        } else {
            if full[pi] != path[si] { return false; }
            pi = pi + 1;
            si = si + 1;
        }
    }
    return pi == full.len && si == path.len;
}

fn text(cx: const Cx&, code: i64, body: const u8[:]) { honk_string(cx.ctx, code, body); }
fn json(cx: const Cx&, code: i64, body: const u8[:]) { honk_json(cx.ctx, code, body); }
fn html(cx: const Cx&, code: i64, body: const u8[:]) { honk_html(cx.ctx, code, body); }
fn fail(cx: const Cx&, code: i64, msg: const u8[:])  { honk_error(cx.ctx, code, msg); }
fn no_content(cx: const Cx&)                         { honk_no_content(cx.ctx); }
fn sse_start(cx: const Cx&) -> bool                  { return honk_sse_start(cx.ctx); }
fn sse_data(cx: const Cx&, data: const u8[:]) -> bool { return honk_sse_data(cx.ctx, data); }
fn sse_done(cx: const Cx&)                           { honk_sse_done(cx.ctx); }
fn query(cx: const Cx&, key: const u8[:], out: u8[>..]&) -> bool { return honk_query(cx.ctx, key, out); }

fn render(cx: const Cx&, code: i64, env: const MjEnv&, name: const u8[:], mctx: MjCtx&) {
    var out: u8[>..] = [];
    if env.render(name, mctx, out) {
        honk_html(cx.ctx, code, out);
    } else {
        honk_error(cx.ctx, 500, "Template not found");
    }
}

fn send_static(cx: const Cx&, root_dir: const u8[:], rel_path: const u8[:]) {
    honk_send_static(cx.ctx, root_dir, rel_path);
}

fn param(cx: const Cx&, key: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    for i in 0..cx.params.len {
        if cx.params[i].key.len == key.len {
            var ok = true;
            for j in 0..key.len {
                if cx.params[i].key[j] != key[j] { ok = false; break; }
            }
            if ok {
                for j in 0..cx.params[i].val.len { out.push(cx.params[i].val[j]); }
                return true;
            }
        }
    }
    return false;
}

inline fn routes<F>(cx: Cx&) {
    cx.taken = false;
    cx.matched_other = false;
    F(cx);
    if !cx.taken {
        if cx.matched_other { honk_error(cx.ctx, 405, "Method not allowed"); }
        else { honk_error(cx.ctx, 404, "Not found"); }
    }
}

inline fn scope<F>(cx: Cx&, pref: const u8[:]) {
    if !cx.taken {
        let old_len = cx.prefix.len;
        for i in 0..pref.len { if cx.prefix.len < 128 { cx.prefix.push(pref[i]); } }
        F();
        cx.prefix.resize(old_len, 0);
    }
}

inline fn route<F>(cx: Cx&, method_id: i64, pat: const u8[:]) {
    if !cx.taken {
        if honk_match_pattern(cx.prefix, pat, cx.ctx.path, cx.params) {
            if honk_method_id(cx.ctx.method) == method_id {
                cx.taken = true;
                F();
            } else {
                cx.matched_other = true;
            }
        }
    }
}

inline fn get<F>(cx: Cx&, pat: const u8[:])    { cx.route(HONK_M_GET, pat) { F(); }; }
inline fn post<F>(cx: Cx&, pat: const u8[:])   { cx.route(HONK_M_POST, pat) { F(); }; }
inline fn put<F>(cx: Cx&, pat: const u8[:])    { cx.route(HONK_M_PUT, pat) { F(); }; }
inline fn delete<F>(cx: Cx&, pat: const u8[:]) { cx.route(HONK_M_DELETE, pat) { F(); }; }
inline fn patch<F>(cx: Cx&, pat: const u8[:])  { cx.route(HONK_M_PATCH, pat) { F(); }; }

inline fn security_headers<F>(cx: Cx&) {
    let prev = honk_mw_sec_hdrs;
    honk_mw_sec_hdrs = true;
    F(cx);
    honk_mw_sec_hdrs = prev;
}

inline fn serve<F>(cfg: Config) {
    var eng = HonkEngine { srv_fd: -1, port: cfg.port, active_conns: 0, served: 0, mw_logger: cfg.logger, mw_sec_headers: cfg.security_headers, tasks: [] };
    honk_new(eng);
    if cfg.security_headers { honk_use_security_headers(eng); }
    if cfg.logger { honk_use_logger(eng); }
    // Register catch-all wildcard for every HTTP method so `honk_next` delivers every request to the inlined handler!
    for m in 0..HONK_NUM_METHODS {
        honk_router_add(honk_rt, m, "/*any", 1);
    }
    if !honk_listen(eng, cfg.port) { return; }
    var raw_ctx = HonkContext { conn_idx: -1, task_slot: -1, fd: -1, method: [], path: [], query: [], body: [], params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8], n_params: 0, handler_id: -1 };
    var cx = Cx { ctx: raw_ctx, taken: false, matched_other: false, prefix: [], params: [] };
    while true {
        let hid = honk_next(eng, cx.ctx);
        if hid < 0 { break; }
        cx.taken = false;
        cx.matched_other = false;
        cx.prefix.resize(0, 0);
        cx.params.resize(0, CxParam { key: [], val: [] });
        F(cx);
        honk_done(eng, cx.ctx);
    }
}

inline fn serve_tls<F>(cfg: Config, fullchain: const u8[:], privkey: const u8[:]) {
    var eng = HonkEngine { srv_fd: -1, port: cfg.port, active_conns: 0, served: 0, mw_logger: cfg.logger, mw_sec_headers: cfg.security_headers, tasks: [] };
    honk_new(eng);
    if cfg.security_headers { honk_use_security_headers(eng); }
    if cfg.logger { honk_use_logger(eng); }
    for m in 0..HONK_NUM_METHODS {
        honk_router_add(honk_rt, m, "/*any", 1);
    }
    if !honk_listen_tls(eng, cfg.port, fullchain, privkey) { return; }
    var raw_ctx = HonkContext { conn_idx: -1, task_slot: -1, fd: -1, method: [], path: [], query: [], body: [], params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8], n_params: 0, handler_id: -1 };
    var cx = Cx { ctx: raw_ctx, taken: false, matched_other: false, prefix: [], params: [] };
    while true {
        let hid = honk_next(eng, cx.ctx);
        if hid < 0 { break; }
        cx.taken = false;
        cx.matched_other = false;
        cx.prefix.resize(0, 0);
        cx.params.resize(0, CxParam { key: [], val: [] });
        F(cx);
        honk_done(eng, cx.ctx);
    }
}
