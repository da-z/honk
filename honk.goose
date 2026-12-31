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
import crypto.crypto;
import static_fs;
import minijinja;
import filter;
import inertia;
import core.honk_core;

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
    workers: i64 = 0,
    security_headers: bool = false,
    logger: bool = false,
}

struct CxParam {
    key: u8[..32],
    val: u8[..128],
}

root struct Cx {
    ctx: HonkContext&,
    fast_out: u8[>..],
    req_hdrs: u8[>..],
    auth_payload: u8[>..],
    resp_hdrs: u8[..1024],
    inertia_ver: u8[..64],
    fast_mode: bool,
    keep_alive: bool,
    sec_headers: bool,
    streamed: bool,
    method_id: i64,
    fast_path: u8[..256],
    fast_query: u8[..256],
    taken: bool,
    matched_other: bool,
    prefix: u8[..128],
    params: CxParam[..8],
}

fn honk_push_bytes(out: u8[>..]&, s: const u8[:]) {
    let base = out.len;
    out.resize(base + s.len, 0);
    for i in 0..s.len { out[base + i] = s[i]; }
}

fn honk_push_u64(out: u8[>..]&, v: i64) {
    if v == 0 { out.push(48); return; }
    var n = v;
    var tmp: u8[20] = [0; 20];
    var k: i64 = 0;
    while n > 0 {
        tmp[k] = (48 + (n % 10)) as u8;
        n = n / 10;
        k = k + 1;
    }
    for i in 0..k { out.push(tmp[k - 1 - i]); }
}

fn honk_fast_write_resp(
    out: u8[>..]&, code: i64, ctype: const u8[:], body: const u8[:],
    keep_alive: bool, sec_hdrs: bool, extra_hdrs: const u8[:]
) {
    if code == 200 {
        honk_push_bytes(out, "HTTP/1.1 200 OK\r\nContent-Type: ");
    } else if code == 201 {
        honk_push_bytes(out, "HTTP/1.1 201 Created\r\nContent-Type: ");
    } else if code == 204 {
        honk_push_bytes(out, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n");
        if !keep_alive { honk_push_bytes(out, "Connection: close\r\n"); }
        if sec_hdrs {
            honk_push_bytes(out, "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n");
        }
        if extra_hdrs.len > 0 { honk_push_bytes(out, extra_hdrs); }
        honk_push_bytes(out, "\r\n");
        return;
    } else if code == 400 {
        honk_push_bytes(out, "HTTP/1.1 400 Bad Request\r\nContent-Type: ");
    } else if code == 401 {
        honk_push_bytes(out, "HTTP/1.1 401 Unauthorized\r\nContent-Type: ");
    } else if code == 404 {
        honk_push_bytes(out, "HTTP/1.1 404 Not Found\r\nContent-Type: ");
    } else if code == 405 {
        honk_push_bytes(out, "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: ");
    } else {
        honk_push_bytes(out, "HTTP/1.1 ");
        honk_push_u64(out, code);
        honk_push_bytes(out, " Error\r\nContent-Type: ");
    }
    honk_push_bytes(out, ctype);
    honk_push_bytes(out, "\r\nContent-Length: ");
    honk_push_u64(out, body.len);
    if !keep_alive { honk_push_bytes(out, "\r\nConnection: close"); }
    if sec_hdrs {
        honk_push_bytes(out, "\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY");
    }
    honk_push_bytes(out, "\r\n");
    if extra_hdrs.len > 0 { honk_push_bytes(out, extra_hdrs); }
    honk_push_bytes(out, "\r\n");
    honk_push_bytes(out, body);
}

fn honk_match_pattern(
    prefix: const u8[:], pat: const u8[:], path: const u8[:],
    params: CxParam[..8]&
) -> bool {
    // Fast path: no prefix and literal pattern (no ':' or '*') -> zero-copy direct match
    if prefix.len == 0 {
        var has_wild = false;
        for i in 0..pat.len {
            if pat[i] == 58 || pat[i] == 42 { has_wild = true; break; }
        }
        if !has_wild {
            if pat.len != path.len { return false; }
            for i in 0..pat.len {
                if pat[i] != path[i] { return false; }
            }
            return true;
        }
    }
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

fn honk_hdr_safe(s: const u8[:]) -> bool {
    for i in 0..s.len {
        let c = s[i];
        if c == 13 || c == 10 || c == 0 { return false; } // reject CR, LF, NUL (CRLF injection guard)
    }
    return true;
}

fn honk_parse_i64_slice(s: const u8[:], default_val: i64) -> i64 {
    if s.len == 0 { return default_val; }
    var i: i64 = 0;
    var neg = false;
    if s[0] == 45 { neg = true; i = 1; }
    if i >= s.len { return default_val; }
    var acc: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < 48 || c > 57 { return default_val; }
        acc = acc * 10 + ((c - 48) as i64);
        i = i + 1;
    }
    return if neg { -acc } else { acc };
}

fn set_header(cx: Cx&, name: const u8[:], val: const u8[:]) {
    if name.len == 0 || !honk_hdr_safe(name) || !honk_hdr_safe(val) { return; }
    let need = name.len + 2 + val.len + 2;
    if cx.resp_hdrs.len + need > 1024 { return; }
    for i in 0..name.len { cx.resp_hdrs.push(name[i]); }
    cx.resp_hdrs.push(58); cx.resp_hdrs.push(32); // ": "
    for i in 0..val.len { cx.resp_hdrs.push(val[i]); }
    cx.resp_hdrs.push(13); cx.resp_hdrs.push(10); // "\r\n"
}

fn set_cookie(cx: Cx&, name: const u8[:], val: const u8[:], attrs: const u8[:]) {
    if name.len == 0 || !honk_hdr_safe(name) || !honk_hdr_safe(val) || !honk_hdr_safe(attrs) { return; }
    var line: u8[..256] = [];
    for i in 0..name.len { if line.len < 256 { line.push(name[i]); } }
    if line.len < 256 { line.push(61); } // '='
    for i in 0..val.len { if line.len < 256 { line.push(val[i]); } }
    if attrs.len > 0 && line.len + 2 + attrs.len <= 256 {
        line.push(59); line.push(32); // "; "
        for i in 0..attrs.len { line.push(attrs[i]); }
    }
    cx.set_header("Set-Cookie", line);
}

fn header(cx: const Cx&, name: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    let h = cx.req_hdrs;
    if h.len == 0 || name.len == 0 { return false; }
    var i: i64 = 0;
    while i < h.len && h[i] != 10 { i = i + 1; }
    i = i + 1;
    while i < h.len {
        var line_end = i;
        while line_end < h.len && h[line_end] != 13 && h[line_end] != 10 { line_end = line_end + 1; }
        if line_end == i { break; }
        if i + name.len < line_end && h[i + name.len] == 58 {
            var ok = true;
            for j in 0..name.len {
                var a = h[i + j];
                var b = name[j];
                if a >= 65 && a <= 90 { a = a + 32; }
                if b >= 65 && b <= 90 { b = b + 32; }
                if a != b { ok = false; break; }
            }
            if ok {
                var v = i + name.len + 1;
                while v < line_end && (h[v] == 32 || h[v] == 9) { v = v + 1; }
                var ve = line_end;
                while ve > v && (h[ve - 1] == 32 || h[ve - 1] == 9) { ve = ve - 1; }
                for k in v..ve { out.push(h[k]); }
                return true;
            }
        }
        i = line_end;
        if i < h.len && h[i] == 13 { i = i + 1; }
        if i < h.len && h[i] == 10 { i = i + 1; }
    }
    return false;
}

fn cookie(cx: const Cx&, name: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    var raw: u8[>..] = [];
    if !cx.header("Cookie", raw) { return false; }
    var i: i64 = 0;
    while i < raw.len {
        while i < raw.len && (raw[i] == 32 || raw[i] == 9 || raw[i] == 59) { i = i + 1; }
        var semi = i;
        while semi < raw.len && raw[semi] != 59 { semi = semi + 1; }
        var eq = i;
        while eq < semi && raw[eq] != 61 { eq = eq + 1; }
        if eq < semi && eq - i == name.len {
            var ok = true;
            for j in 0..name.len { if raw[i + j] != name[j] { ok = false; break; } }
            if ok {
                var vs = eq + 1;
                var ve = semi;
                while ve > vs && (raw[ve - 1] == 32 || raw[ve - 1] == 9) { ve = ve - 1; }
                for k in vs..ve { out.push(raw[k]); }
                return true;
            }
        }
        i = semi + 1;
    }
    return false;
}

fn text(cx: Cx&, code: i64, body: const u8[:]) {
    honk_fast_write_resp(cx.fast_out, code, "text/plain", body, cx.keep_alive, cx.sec_headers, cx.resp_hdrs);
}
fn json(cx: Cx&, code: i64, body: const u8[:]) {
    honk_fast_write_resp(cx.fast_out, code, "application/json", body, cx.keep_alive, cx.sec_headers, cx.resp_hdrs);
}
fn html(cx: Cx&, code: i64, body: const u8[:]) {
    honk_fast_write_resp(cx.fast_out, code, "text/html; charset=utf-8", body, cx.keep_alive, cx.sec_headers, cx.resp_hdrs);
}
fn fail(cx: Cx&, code: i64, msg: const u8[:]) {
    var b: u8[>..] = [];
    format(b, "{\"error\":{\"message\":\"", msg, "\"}}");
    honk_fast_write_resp(cx.fast_out, code, "application/json", b, cx.keep_alive, cx.sec_headers, cx.resp_hdrs);
}
fn created(cx: Cx&, body: const u8[:])     { cx.json(201, body); }
fn bad_request(cx: Cx&, msg: const u8[:])  { cx.fail(400, msg); }
fn unauthorized(cx: Cx&, msg: const u8[:]) { cx.fail(401, msg); }
fn no_content(cx: Cx&) {
    honk_fast_write_resp(cx.fast_out, 204, "", "", cx.keep_alive, cx.sec_headers, cx.resp_hdrs);
}
fn redirect(cx: Cx&, code: i64, location: const u8[:]) {
    if !honk_hdr_safe(location) { cx.fail(400, "Invalid redirect"); return; }
    if code == 301 { honk_push_bytes(cx.fast_out, "HTTP/1.1 301 Moved Permanently\r\n"); }
    else if code == 303 { honk_push_bytes(cx.fast_out, "HTTP/1.1 303 See Other\r\n"); }
    else if code == 307 { honk_push_bytes(cx.fast_out, "HTTP/1.1 307 Temporary Redirect\r\n"); }
    else { honk_push_bytes(cx.fast_out, "HTTP/1.1 302 Found\r\n"); }
    honk_push_bytes(cx.fast_out, "Location: ");
    honk_push_bytes(cx.fast_out, location);
    honk_push_bytes(cx.fast_out, "\r\nContent-Length: 0\r\n");
    if !cx.keep_alive { honk_push_bytes(cx.fast_out, "Connection: close\r\n"); }
    if cx.sec_headers {
        honk_push_bytes(cx.fast_out, "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n");
    }
    if cx.resp_hdrs.len > 0 { honk_push_bytes(cx.fast_out, cx.resp_hdrs); }
    honk_push_bytes(cx.fast_out, "\r\n");
}
fn sse_start(cx: Cx&) -> bool {
    cx.streamed = true;
    cx.keep_alive = false;
    if cx.fast_out.len > 0 {
        if honk_net_send_all(cx.ctx.fd, cx.fast_out) != 0 { return false; }
        cx.fast_out.resize(0, 0);
    }
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    return honk_net_send_all(cx.ctx.fd, hdr) == 0;
}
fn sse_data(cx: const Cx&, data: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    format(frame, "data: ", data, "\n\n");
    var chunk: u8[>..] = [];
    honk_write_hex(chunk, frame.len);
    chunk.push(13); chunk.push(10);
    for i in 0..frame.len { chunk.push(frame[i]); }
    chunk.push(13); chunk.push(10);
    return honk_net_send_all(cx.ctx.fd, chunk) == 0;
}
fn sse_done(cx: const Cx&) {
    let _ = honk_net_send_all(cx.ctx.fd, "e\r\ndata: [DONE]\n\n\r\n0\r\n\r\n");
}

fn query(cx: const Cx&, key: const u8[:], out: u8[>..]&) -> bool {
    out.resize(0, 0);
    let q = cx.fast_query;
    var i: i64 = 0;
    while i < q.len {
        var amp = i;
        while amp < q.len && q[amp] != 38 { amp = amp + 1; }
        var eq = i;
        while eq < amp && q[eq] != 61 { eq = eq + 1; }
        if eq - i == key.len {
            var ok = true;
            for j in 0..key.len { if q[i + j] != key[j] { ok = false; break; } }
            if ok {
                if eq < amp {
                    for j in (eq + 1)..amp { out.push(q[j]); }
                }
                return true;
            }
        }
        i = amp + 1;
    }
    return false;
}

fn render(cx: Cx&, code: i64, env: const MjEnv&, name: const u8[:], mctx: MjCtx&) {
    var out: u8[>..] = [];
    if env.render(name, mctx, out) {
        cx.html(code, out);
    } else {
        cx.fail(500, "Template not found");
    }
}

fn send_static(cx: Cx&, root_dir: const u8[:], rel_path: const u8[:]) {
    if !honk_validate_static_rel(rel_path) {
        cx.fail(403, "Forbidden path");
        return;
    }
    var buf: u8[>..] = [];
    buf.resize(262144, 0);
    let n = honk_net_read_static(root_dir, rel_path, buf);
    if n == -2 { cx.fail(403, "Forbidden path"); return; }
    if n == -3 { cx.fail(413, "File too large"); return; }
    if n < 0   { cx.fail(404, "File not found"); return; }
    let mime = honk_mime_type(rel_path);
    honk_fast_write_resp(cx.fast_out, 200, mime, buf[0..n], cx.keep_alive, cx.sec_headers, cx.resp_hdrs);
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

fn param_i64(cx: const Cx&, key: const u8[:], default_val: i64) -> i64 {
    for i in 0..cx.params.len {
        if cx.params[i].key.len == key.len {
            var ok = true;
            for j in 0..key.len { if cx.params[i].key[j] != key[j] { ok = false; break; } }
            if ok { return honk_parse_i64_slice(cx.params[i].val, default_val); }
        }
    }
    return default_val;
}

fn query_i64(cx: const Cx&, key: const u8[:], default_val: i64) -> i64 {
    var tmp: u8[>..] = [];
    if !cx.query(key, tmp) { return default_val; }
    return honk_parse_i64_slice(tmp, default_val);
}

inline fn routes<F>(cx: Cx&) {
    cx.taken = false;
    cx.matched_other = false;
    F(cx);
    if !cx.taken {
        if cx.method_id == HONK_M_OPTIONS { cx.no_content(); }
        else if cx.matched_other { cx.fail(405, "Method not allowed"); }
        else { cx.fail(404, "Not found"); }
    }
}

inline fn not_found<F>(cx: Cx&) {
    if !cx.taken && !cx.matched_other && cx.method_id != HONK_M_OPTIONS {
        cx.taken = true;
        F();
    }
}

inline fn any<F>(cx: Cx&, pat: const u8[:]) {
    if !cx.taken {
        if cx.fast_mode {
            if honk_match_pattern(cx.prefix, pat, cx.fast_path, cx.params) {
                cx.taken = true;
                F();
            }
        } else {
            if honk_match_pattern(cx.prefix, pat, cx.ctx.path, cx.params) {
                cx.taken = true;
                F();
            }
        }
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
        let m_ok = if cx.fast_mode { cx.method_id == method_id } else { honk_method_id(cx.ctx.method) == method_id };
        if cx.fast_mode {
            if honk_match_pattern(cx.prefix, pat, cx.fast_path, cx.params) {
                if m_ok { cx.taken = true; F(); }
                else { cx.matched_other = true; }
            }
        } else {
            if honk_match_pattern(cx.prefix, pat, cx.ctx.path, cx.params) {
                if m_ok { cx.taken = true; F(); }
                else { cx.matched_other = true; }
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
    let prev = cx.sec_headers;
    cx.sec_headers = true;
    F(cx);
    cx.sec_headers = prev;
}

inline fn wrap_cors<F>(cx: Cx&, origin: const u8[:]) {
    let prev_len = cx.resp_hdrs.len;
    cx.set_header("Access-Control-Allow-Origin", origin);
    cx.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    cx.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization");
    if cx.method_id == HONK_M_OPTIONS {
        cx.no_content();
    } else {
        F(cx);
    }
    cx.resp_hdrs.resize(prev_len, 0);
}

inline fn wrap_logger<F>(cx: Cx&) {
    let t0 = honk_net_now_ms();
    F(cx);
    let dt = honk_net_now_ms() - t0;
    var lg: u8[>..] = [];
    format(lg, "[honk] ", cx.fast_path, " (", dt, " ms)");
    print(lg);
}

fn bearer_token(cx: const Cx&, out: u8[>..]&) -> bool {
    out.resize(0, 0);
    var auth: u8[>..] = [];
    if !cx.header("Authorization", auth) || auth.len < 8 { return false; }
    // Case-insensitive "Bearer " prefix
    let pfx = "bearer ";
    for i in 0..7 {
        var c = auth[i];
        if c >= 65 && c <= 90 { c = c + 32; }
        if c != pfx[i] { return false; }
    }
    for i in 7..auth.len { out.push(auth[i]); }
    return out.len > 0;
}

inline fn wrap_bearer_hs384<F>(cx: Cx&, secret: const u8[:]) {
    var tok: u8[>..] = [];
    cx.auth_payload.resize(0, 0);
    if !cx.bearer_token(tok) || !honk_jwt_verify_hs384(tok, secret, cx.auth_payload) {
        cx.unauthorized("Invalid or missing bearer token");
        cx.taken = true;
    } else {
        F(cx);
    }
}

inline fn wrap_bearer_hs256<F>(cx: Cx&, secret: const u8[:]) {
    var tok: u8[>..] = [];
    cx.auth_payload.resize(0, 0);
    if !cx.bearer_token(tok) || !honk_jwt_verify_hs256(tok, secret, cx.auth_payload) {
        cx.unauthorized("Invalid or missing bearer token");
        cx.taken = true;
    } else {
        F(cx);
    }
}

fn honk_is_inertia_req(cx: const Cx&) -> bool {
    var v: u8[>..] = [];
    if !cx.header("X-Inertia", v) { return false; }
    return v.len == 4 && v[0] == 116 && v[1] == 114 && v[2] == 117 && v[3] == 101; // "true"
}

fn honk_cx_full_url(cx: const Cx&, out: u8[>..]&) {
    out.resize(0, 0);
    if cx.fast_mode {
        for i in 0..cx.fast_path.len { out.push(cx.fast_path[i]); }
        if cx.fast_query.len > 0 {
            out.push(63); // '?'
            for i in 0..cx.fast_query.len { out.push(cx.fast_query[i]); }
        }
    } else {
        for i in 0..cx.ctx.path.len { out.push(cx.ctx.path[i]); }
        if cx.ctx.query.len > 0 {
            out.push(63); // '?'
            for i in 0..cx.ctx.query.len { out.push(cx.ctx.query[i]); }
        }
    }
}

// Optional Inertia.js (v1/v2/v3) middleware: sets Vary: X-Inertia and handles X-Inertia-Version 409 reloads on GET.
inline fn wrap_inertia<F>(cx: Cx&, version: const u8[:]) {
    cx.inertia_ver.resize(0, 0);
    for i in 0..version.len { if cx.inertia_ver.len < 64 { cx.inertia_ver.push(version[i]); } }
    var mismatch = false;
    if honk_is_inertia_req(cx) && cx.method_id == HONK_M_GET {
        var cver: u8[>..] = [];
        if cx.header("X-Inertia-Version", cver) {
            var match_v = cver.len == cx.inertia_ver.len;
            if match_v {
                for i in 0..cver.len { if cver[i] != cx.inertia_ver[i] { match_v = false; break; } }
            }
            if !match_v {
                mismatch = true;
                var raw_loc: u8[>..] = [];
                honk_cx_full_url(cx, raw_loc);
                var loc: u8[>..] = [];
                inertia_safe_url(raw_loc, loc);
                if honk_hdr_safe(loc) {
                    honk_push_bytes(cx.fast_out, "HTTP/1.1 409 Conflict\r\nVary: X-Inertia\r\nX-Inertia-Location: ");
                    honk_push_bytes(cx.fast_out, loc);
                    honk_push_bytes(cx.fast_out, "\r\nContent-Length: 0\r\n");
                    if !cx.keep_alive { honk_push_bytes(cx.fast_out, "Connection: close\r\n"); }
                    honk_push_bytes(cx.fast_out, "\r\n");
                } else {
                    cx.fail(400, "Invalid location");
                }
                cx.taken = true;
            }
        }
    }
    if !mismatch { F(cx); }
}

fn inertia_render_v3(
    cx: Cx&, env: const MjEnv&, root_tpl: const u8[:],
    component: const u8[:], props_json: const u8[:], opts: const InertiaV3Opts&
) {
    var url: u8[>..] = [];
    honk_cx_full_url(cx, url);
    var page_json: u8[>..] = [];
    inertia_build_page_json_v3(component, props_json, url, cx.inertia_ver, opts, page_json);
    cx.set_header("Vary", "X-Inertia");
    if honk_is_inertia_req(cx) {
        cx.set_header("X-Inertia", "true");
        cx.json(200, page_json);
    } else {
        var page_script: u8[>..] = [];
        inertia_script_tag(page_json, "app", page_script);
        var mctx = MjCtx { vars: [] };
        mctx.set("page", page_json);
        mctx.set("page_script", page_script);
        cx.render(200, env, root_tpl, mctx);
    }
}

fn inertia_render(cx: Cx&, env: const MjEnv&, root_tpl: const u8[:], component: const u8[:], props_json: const u8[:]) {
    var opts = InertiaV3Opts {
        flash_json: [], clear_history: false, encrypt_history: false, preserve_fragment: false,
        deferred_props_json: [], merge_props_json: [], prepend_props_json: [],
        deep_merge_props_json: [], match_props_on_json: [], once_props_json: [], scroll_props_json: []
    };
    inertia_render_v3(cx, env, root_tpl, component, props_json, opts);
}

fn inertia_redirect(cx: Cx&, location: const u8[:]) {
    let code = if cx.method_id == HONK_M_PUT || cx.method_id == HONK_M_PATCH || cx.method_id == HONK_M_DELETE {
        303
    } else {
        302
    };
    cx.set_header("Vary", "X-Inertia");
    cx.redirect(code, location);
}

// External / full-page / fragment-preserving redirect: 409 + X-Inertia-Location for Inertia XHRs, 302 otherwise.
fn inertia_location(cx: Cx&, location: const u8[:]) {
    var loc: u8[>..] = [];
    if location.len >= 2 && location[0] == 47 && location[1] == 47 {
        inertia_safe_url(location, loc);
    } else {
        for i in 0..location.len { loc.push(location[i]); }
    }
    if !honk_hdr_safe(loc) {
        cx.fail(400, "Invalid location");
        return;
    }
    if honk_is_inertia_req(cx) {
        honk_push_bytes(cx.fast_out, "HTTP/1.1 409 Conflict\r\nVary: X-Inertia\r\nX-Inertia-Location: ");
        honk_push_bytes(cx.fast_out, loc);
        honk_push_bytes(cx.fast_out, "\r\nContent-Length: 0\r\n");
        if !cx.keep_alive { honk_push_bytes(cx.fast_out, "Connection: close\r\n"); }
        honk_push_bytes(cx.fast_out, "\r\n");
        cx.taken = true;
    } else {
        cx.set_header("Vary", "X-Inertia");
        cx.redirect(302, loc);
    }
}

fn inertia_is_partial(cx: const Cx&, component: const u8[:]) -> bool {
    var pcomp: u8[>..] = [];
    if !cx.header("X-Inertia-Partial-Component", pcomp) || pcomp.len != component.len { return false; }
    for i in 0..component.len { if pcomp[i] != component[i] { return false; } }
    return true;
}

// Inertia v3 partial prop filter: supports both `X-Inertia-Partial-Data` (`only`) and `X-Inertia-Partial-Except` (`except`).
fn inertia_wants_prop(cx: const Cx&, component: const u8[:], prop_name: const u8[:]) -> bool {
    if !inertia_is_partial(cx, component) { return true; }
    var pdata: u8[>..] = [];
    if cx.header("X-Inertia-Partial-Data", pdata) && pdata.len > 0 {
        if !inertia_csv_has(pdata, prop_name) { return false; }
    }
    var pexcept: u8[>..] = [];
    if cx.header("X-Inertia-Partial-Except", pexcept) && pexcept.len > 0 {
        if inertia_csv_has(pexcept, prop_name) { return false; }
    }
    return true;
}

// True when the client requested resetting a merged or infinite-scroll prop via `X-Inertia-Reset`.
fn inertia_wants_reset(cx: const Cx&, prop_name: const u8[:]) -> bool {
    var rdata: u8[>..] = [];
    if !cx.header("X-Inertia-Reset", rdata) || rdata.len == 0 { return false; }
    return inertia_csv_has(rdata, prop_name);
}

// True when the client already cached a once-prop via `X-Inertia-Except-Once-Props` and does not need it resent.
fn inertia_skip_once_prop(cx: const Cx&, prop_key: const u8[:]) -> bool {
    var odata: u8[>..] = [];
    if !cx.header("X-Inertia-Except-Once-Props", odata) || odata.len == 0 { return false; }
    return inertia_csv_has(odata, prop_key);
}

// True when `X-Inertia-Infinite-Scroll-Merge-Intent: prepend` was sent by the client.
fn inertia_scroll_prepend(cx: const Cx&) -> bool {
    var v: u8[>..] = [];
    if !cx.header("X-Inertia-Infinite-Scroll-Merge-Intent", v) { return false; }
    let pat = "prepend";
    if v.len != pat.len { return false; }
    for i in 0..pat.len { if v[i] != pat[i] { return false; } }
    return true;
}

// Read the optional `X-Inertia-Error-Bag` header into `out`.
fn inertia_error_bag(cx: const Cx&, out: u8[>..]&) -> bool {
    return cx.header("X-Inertia-Error-Bag", out) && out.len > 0;
}

// True when the request is a browser/Inertia prefetch (`Purpose: prefetch` or `Sec-Purpose: prefetch`).
fn inertia_is_prefetch(cx: const Cx&) -> bool {
    var v: u8[>..] = [];
    let pat = "prefetch";
    if cx.header("Purpose", v) && v.len == pat.len {
        var eq = true;
        for i in 0..pat.len { if v[i] != pat[i] { eq = false; break; } }
        if eq { return true; }
    }
    if cx.header("Sec-Purpose", v) && v.len == pat.len {
        var eq = true;
        for i in 0..pat.len { if v[i] != pat[i] { eq = false; break; } }
        if eq { return true; }
    }
    return false;
}

// =========================================================================
// High-Concurrency, Ultra-Low-Memory epoll/kqueue Pipelined HTTP/1.1 Engine
// =========================================================================
// - Portable: epoll (Linux) / kqueue (macOS & BSD) + SO_REUSEPORT
// - Zero-alloc hot path: shared per-worker rx/tx scratch buffers; idle keep-alive
//   connections hold 0 bytes of buffer memory (32 B POD slot only -> < 6 MB @ 4,096 conns!)
// - Pipelined HTTP/1.1 Keep-Alive: drains all complete requests in one recv() into
//   a single coalesced send() syscall, guarded by AnTT `honk_http_frame_ok` & `honk_cl_step_ok`.
// - Thread-per-core shared-nothing: safe to call inside Goose `thread_fn` workers!

const HONK_FAST_IN_SLOT_CAP: i64  = 32768;
const HONK_FAST_OUT_SLOT_CAP: i64 = 266240; // 256 KiB static file + 4 KiB headers

struct FastConn {
    fd: i64,
    alive: bool,
    want_write: bool,
    close_after: bool,
    in_slot: i32,
    in_len: i32,
    out_slot: i32,
    out_len: i32,
    out_off: i32,
}

fn honk_fast_parse_method(buf: const u8[:], a: i64, b: i64) -> i64 {
    let n = b - a;
    if n == 3 && buf[a] == 71 && buf[a + 1] == 69 && buf[a + 2] == 84 { return HONK_M_GET; }
    if n == 4 && buf[a] == 80 && buf[a + 1] == 79 && buf[a + 2] == 83 && buf[a + 3] == 84 { return HONK_M_POST; }
    if n == 3 && buf[a] == 80 && buf[a + 1] == 85 && buf[a + 2] == 84 { return HONK_M_PUT; }
    if n == 6 && buf[a] == 68 && buf[a + 1] == 69 && buf[a + 2] == 76 && buf[a + 3] == 69 && buf[a + 4] == 84 && buf[a + 5] == 69 { return HONK_M_DELETE; }
    if n == 5 && buf[a] == 80 && buf[a + 1] == 65 && buf[a + 2] == 84 && buf[a + 3] == 67 && buf[a + 4] == 72 { return HONK_M_PATCH; }
    if n == 7 && buf[a] == 79 && buf[a + 1] == 80 && buf[a + 2] == 84 && buf[a + 3] == 73 && buf[a + 4] == 79 && buf[a + 5] == 78 && buf[a + 6] == 83 { return HONK_M_OPTIONS; }
    if n == 4 && buf[a] == 72 && buf[a + 1] == 69 && buf[a + 2] == 65 && buf[a + 3] == 68 { return HONK_M_HEAD; }
    return -1;
}

fn honk_ascii_eq_ci(buf: const u8[:], off: i64, pat: const u8[:]) -> bool {
    if off + pat.len > buf.len { return false; }
    for j in 0..pat.len {
        var c = buf[off + j];
        if c >= 65 && c <= 90 { c = c + 32; }
        if c != pat[j] { return false; }
    }
    return true;
}

// Single-pass RFC 9112 §6.3 header scanner:
//   - Rejects Transfer-Encoding (prevents TE/CL request smuggling)
//   - Rejects duplicate, empty, non-numeric, negative, or overflowing Content-Length
//   - Parses multi-token Connection: headers (e.g. `Upgrade, close`)
// Returns false on malformed/smuggled headers (caller responds 400 & closes).
fn honk_fast_scan_headers(
    hdr: const u8[:], hdr_end: i64, is_http10: bool,
    cl_out: i64&, want_close_out: bool&
) -> bool {
    cl_out = 0;
    want_close_out = is_http10;
    var saw_cl = false;
    // Skip request line to first header line
    var i: i64 = 0;
    while i < hdr_end && hdr[i] != 10 { i = i + 1; }
    i = i + 1;
    while i + 2 < hdr_end {
        var line_end = i;
        while line_end < hdr_end && hdr[line_end] != 13 && hdr[line_end] != 10 { line_end = line_end + 1; }
        if line_end == i { break; }
        let c0 = hdr[i];
        if c0 == 67 || c0 == 99 { // 'C'/'c': Content-Length or Connection
            if i + 15 <= line_end && honk_ascii_eq_ci(hdr, i, "content-length:") {
                if saw_cl { return false; } // RFC 9112 §6.3: reject duplicate Content-Length
                saw_cl = true;
                var v = i + 15;
                while v < line_end && (hdr[v] == 32 || hdr[v] == 9) { v = v + 1; }
                var digits: i64 = 0;
                var acc: i64 = 0;
                while v < line_end && hdr[v] >= 48 && hdr[v] <= 57 {
                    let d = (hdr[v] - 48) as i32;
                    if !honk_cl_step_ok(acc as i32, d, 32768) { return false; }
                    acc = acc * 10 + (d as i64);
                    digits = digits + 1;
                    v = v + 1;
                }
                while v < line_end && (hdr[v] == 32 || hdr[v] == 9) { v = v + 1; }
                if digits == 0 || v != line_end { return false; }
                cl_out = acc;
            } else if i + 11 <= line_end && honk_ascii_eq_ci(hdr, i, "connection:") {
                var v = i + 11;
                while v < line_end {
                    while v < line_end && (hdr[v] == 32 || hdr[v] == 9 || hdr[v] == 44) { v = v + 1; }
                    let ts = v;
                    while v < line_end && hdr[v] != 44 && hdr[v] != 32 && hdr[v] != 9 { v = v + 1; }
                    let tl = v - ts;
                    if tl == 5 && honk_ascii_eq_ci(hdr, ts, "close") {
                        want_close_out = true;
                    } else if tl == 10 && honk_ascii_eq_ci(hdr, ts, "keep-alive") && !want_close_out {
                        want_close_out = false;
                    }
                }
            }
        } else if c0 == 84 || c0 == 116 { // 'T'/'t': Transfer-Encoding
            if i + 18 <= line_end && honk_ascii_eq_ci(hdr, i, "transfer-encoding:") {
                return false; // Reject chunked/TE to prevent request smuggling
            }
        }
        i = line_end;
        if i < hdr_end && hdr[i] == 13 { i = i + 1; }
        if i < hdr_end && hdr[i] == 10 { i = i + 1; }
    }
    return true;
}

fn honk_fast_close_conn(
    lp: i64, cidx: i32,
    conns: FastConn[>..]&, fd_slot: i32[>..]&, free_conns: i32[>..]&,
    in_free: i32[>..]&, out_free: i32[>..]&
) {
    let c = conns[cidx];
    if !c.alive { return; }
    honk_loop_del(lp, c.fd);
    honk_net_close(c.fd);
    if c.fd >= 0 && c.fd < fd_slot.len { fd_slot[c.fd] = -1; }
    if c.in_slot >= 0  { in_free.push(c.in_slot); }
    if c.out_slot >= 0 { out_free.push(c.out_slot); }
    conns[cidx] = FastConn { fd: -1, alive: false, want_write: false, close_after: false, in_slot: -1, in_len: 0, out_slot: -1, out_len: 0, out_off: 0 };
    free_conns.push(cidx);
}

inline fn serve<F>(cfg: Config) {
    let srv_fd = honk_net_listen(cfg.port);
    if srv_fd < 0 { return; }
    let lp = honk_loop_create();
    if lp < 0 { honk_net_close(srv_fd); return; }
    if honk_loop_add(lp, srv_fd, 0) < 0 { honk_loop_close(lp); honk_net_close(srv_fd); return; }

    var fd_slot: i32[>..] = [];
    fd_slot.resize(1024, -1);
    var conns: FastConn[>..] = [];
    var free_conns: i32[>..] = [];

    // Lazy slab pools: only allocated when a connection actually has a partial read/write!
    var in_slab: u8[>..] = [];
    var in_free: i32[>..] = [];
    var in_slots_n: i32 = 0;
    var out_slab: u8[>..] = [];
    var out_free: i32[>..] = [];
    var out_slots_n: i32 = 0;

    // Shared per-worker zero-alloc scratch buffer
    var rx_buf: u8[>..] = [];
    rx_buf.resize(32768, 0);

    var ev_fds: i64[256] = [0; 256];
    var ev_masks: i64[256] = [0; 256];

    var raw_ctx = HonkContext { conn_idx: -1, task_slot: -1, fd: -1, method: [], path: [], query: [], body: [], params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8], n_params: 0, handler_id: -1 };
    var cx = Cx {
        ctx: raw_ctx, fast_out: [], req_hdrs: [], auth_payload: [], resp_hdrs: [], inertia_ver: [], fast_mode: true, keep_alive: true,
        sec_headers: cfg.security_headers, streamed: false, method_id: -1,
        fast_path: [], fast_query: [], taken: false, matched_other: false,
        prefix: [], params: []
    };
    cx.fast_out.resize(65536, 0);
    cx.fast_out.resize(0, 0);

    loop {
        let nev = honk_loop_wait(lp, ev_fds, ev_masks, 100);
        if nev < 0 { break; }
        if nev == 0 { continue; }
        for ei in 0..nev {
            let efd = ev_fds[ei];
            let emask = ev_masks[ei];
            if efd == srv_fd {
                // Accept all pending connections in a tight batch
                loop {
                    let cfd = honk_net_accept_nb(srv_fd);
                    if cfd < 0 { break; }
                    if cfd >= fd_slot.len {
                        var nsz = fd_slot.len * 2;
                        while nsz <= cfd { nsz = nsz * 2; }
                        fd_slot.resize(nsz, -1);
                    }
                    var cidx: i32 = -1;
                    if free_conns.len > 0 {
                        cidx = free_conns[free_conns.len - 1];
                        free_conns.resize(free_conns.len - 1, 0);
                    } else {
                        cidx = conns.len as i32;
                        conns.push(FastConn { fd: -1, alive: false, want_write: false, close_after: false, in_slot: -1, in_len: 0, out_slot: -1, out_len: 0, out_off: 0 });
                    }
                    conns[cidx] = FastConn { fd: cfd, alive: true, want_write: false, close_after: false, in_slot: -1, in_len: 0, out_slot: -1, out_len: 0, out_off: 0 };
                    fd_slot[cfd] = cidx;
                    if honk_loop_add(lp, cfd, 0) < 0 {
                        honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                    }
                }
                continue;
            }

            if efd < 0 || efd >= fd_slot.len { continue; }
            let cidx = fd_slot[efd];
            if cidx < 0 || !conns[cidx].alive { continue; }

            // 1. Drain pending write buffer if writable
            if (emask & 2) != 0 && conns[cidx].out_slot >= 0 {
                let oslot = conns[cidx].out_slot;
                let obase = (oslot as i64) * HONK_FAST_OUT_SLOT_CAP;
                let olen: i64 = conns[cidx].out_len;
                var ooff: i64 = conns[cidx].out_off;
                let sn = honk_net_send_nb(efd, out_slab[obase .. obase + olen], ooff);
                if sn > 0 {
                    ooff = ooff + sn;
                    conns[cidx].out_off = ooff as i32;
                    if ooff >= olen {
                        out_free.push(oslot);
                        conns[cidx].out_slot = -1;
                        conns[cidx].out_len = 0;
                        conns[cidx].out_off = 0;
                        conns[cidx].want_write = false;
                        if conns[cidx].close_after {
                            honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                            continue;
                        }
                        let _ = honk_loop_mod(lp, efd, 0);
                    }
                } else if sn == -2 {
                    honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                    continue;
                }
            }

            // 2. Read & pipeline-dispatch all complete HTTP/1.1 requests
            if (emask & 1) != 0 && conns[cidx].alive && conns[cidx].out_slot < 0 {
                var total_len: i64 = 0;
                if conns[cidx].in_slot >= 0 {
                    let islot = conns[cidx].in_slot;
                    let ibase = (islot as i64) * HONK_FAST_IN_SLOT_CAP;
                    let prev_n: i64 = conns[cidx].in_len;
                    for k in 0..prev_n { rx_buf[k] = in_slab[ibase + k]; }
                    in_free.push(islot);
                    conns[cidx].in_slot = -1;
                    conns[cidx].in_len = 0;
                    total_len = prev_n;
                }
                let rn = honk_net_recv_nb(efd, rx_buf[total_len .. 32768]);
                if rn == 0 || rn == -2 {
                    honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                    continue;
                }
                if rn > 0 { total_len = total_len + rn; }
                if total_len == 0 {
                    if (emask & 4) != 0 {
                        honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                    }
                    continue;
                }

                // Coalesce all pipelined responses into shared `cx.fast_out` (zero allocs!)
                cx.fast_out.resize(0, 0);
                var pos: i64 = 0;
                var bad_req = false;
                while pos < total_len {
                    let rem = total_len - pos;
                    let he_rel = honk_find_hdr_end(rx_buf[pos .. total_len], rem);
                    if he_rel < 0 { break; }
                    let hdr_slice = rx_buf[pos .. pos + he_rel];
                    // Parse request line: METHOD SP TARGET SP HTTP/1.x CRLF
                    var sp1: i64 = 0;
                    while sp1 < he_rel && hdr_slice[sp1] != 32 && hdr_slice[sp1] != 13 && hdr_slice[sp1] != 10 { sp1 = sp1 + 1; }
                    if sp1 == 0 || sp1 >= he_rel || hdr_slice[sp1] != 32 { bad_req = true; break; }
                    let mid = honk_fast_parse_method(hdr_slice, 0, sp1);
                    let t_start = sp1 + 1;
                    var sp2 = t_start;
                    while sp2 < he_rel && hdr_slice[sp2] != 32 && hdr_slice[sp2] != 13 && hdr_slice[sp2] != 10 { sp2 = sp2 + 1; }
                    if sp2 <= t_start || sp2 + 9 >= he_rel || hdr_slice[sp2] != 32 { bad_req = true; break; }
                    // Validate HTTP/1.0 or HTTP/1.1
                    let v0 = sp2 + 1;
                    if hdr_slice[v0] != 72 || hdr_slice[v0 + 1] != 84 || hdr_slice[v0 + 2] != 84 || hdr_slice[v0 + 3] != 80
                        || hdr_slice[v0 + 4] != 47 || hdr_slice[v0 + 5] != 49 || hdr_slice[v0 + 6] != 46
                        || (hdr_slice[v0 + 7] != 48 && hdr_slice[v0 + 7] != 49)
                        || hdr_slice[v0 + 8] != 13 || hdr_slice[v0 + 9] != 10 {
                        bad_req = true; break;
                    }
                    let is_http10 = hdr_slice[v0 + 7] == 48;

                    var cl: i64 = 0;
                    var want_close = is_http10;
                    if !honk_fast_scan_headers(hdr_slice, he_rel, is_http10, cl, want_close) {
                        bad_req = true; break;
                    }
                    if !honk_http_frame_ok(he_rel as i32, cl as i32, rem as i32, 32768) {
                        if he_rel + cl > 32768 { bad_req = true; }
                        break;
                    }

                    var qm = t_start;
                    while qm < sp2 && hdr_slice[qm] != 63 { qm = qm + 1; }

                    cx.keep_alive = !want_close;
                    cx.sec_headers = cfg.security_headers;
                    cx.streamed = false;
                    cx.method_id = mid;
                    cx.ctx.fd = efd;
                    cx.resp_hdrs.resize(0, 0);
                    cx.req_hdrs.resize(he_rel, 0);
                    for k in 0..he_rel { cx.req_hdrs[k] = hdr_slice[k]; }
                    cx.fast_path.resize(0, 0);
                    let plen = if qm - t_start < 256 { qm - t_start } else { 256 };
                    for k in 0..plen { cx.fast_path.push(hdr_slice[t_start + k]); }
                    cx.fast_query.resize(0, 0);
                    if qm < sp2 {
                        let qlen = if sp2 - (qm + 1) < 256 { sp2 - (qm + 1) } else { 256 };
                        for k in 0..qlen { cx.fast_query.push(hdr_slice[qm + 1 + k]); }
                    }
                    if cl > 0 {
                        cx.ctx.body.resize(cl, 0);
                        for k in 0..cl { cx.ctx.body[k] = rx_buf[pos + he_rel + k]; }
                    } else if cx.ctx.body.len > 0 {
                        cx.ctx.body.resize(0, 0);
                    }
                    if cfg.logger {
                        var lg: u8[>..] = [];
                        format(lg, "[honk] ", hdr_slice[0..sp1], " ", cx.fast_path);
                        print(lg);
                    }

                    cx.taken = false;
                    cx.matched_other = false;
                    cx.prefix.resize(0, 0);
                    cx.params.resize(0, CxParam { key: [], val: [] });

                    F(cx);

                    pos = pos + he_rel + cl;
                    if want_close || cx.streamed {
                        conns[cidx].close_after = true;
                        break;
                    }
                }

                if bad_req {
                    var no_hdrs: u8[0] = [];
                    honk_fast_write_resp(cx.fast_out, 400, "application/json", "{\"error\":{\"message\":\"Bad request\"}}", false, cfg.security_headers, no_hdrs);
                    conns[cidx].close_after = true;
                } else if pos < total_len && !conns[cidx].close_after {
                    // Stash incomplete tail into lazy `in_slab`
                    let tail = total_len - pos;
                    if tail > HONK_FAST_IN_SLOT_CAP {
                        honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                        continue;
                    }
                    var islot: i32 = -1;
                    if in_free.len > 0 {
                        islot = in_free[in_free.len - 1];
                        in_free.resize(in_free.len - 1, 0);
                    } else {
                        islot = in_slots_n;
                        in_slots_n = in_slots_n + 1;
                        in_slab.resize((in_slots_n as i64) * HONK_FAST_IN_SLOT_CAP, 0);
                    }
                    let ibase = (islot as i64) * HONK_FAST_IN_SLOT_CAP;
                    for k in 0..tail { in_slab[ibase + k] = rx_buf[pos + k]; }
                    conns[cidx].in_slot = islot;
                    conns[cidx].in_len = tail as i32;
                }

                // Flush entire coalesced response batch in ONE send() syscall!
                if cx.fast_out.len > 0 {
                    let sn = honk_net_send_nb(efd, cx.fast_out, 0);
                    if sn == -2 {
                        honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                        continue;
                    }
                    let sent = if sn > 0 { sn } else { 0 };
                    if sent < cx.fast_out.len {
                        let unsent = cx.fast_out.len - sent;
                        if unsent > HONK_FAST_OUT_SLOT_CAP {
                            honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                            continue;
                        }
                        var oslot: i32 = -1;
                        if out_free.len > 0 {
                            oslot = out_free[out_free.len - 1];
                            out_free.resize(out_free.len - 1, 0);
                        } else {
                            oslot = out_slots_n;
                            out_slots_n = out_slots_n + 1;
                            out_slab.resize((out_slots_n as i64) * HONK_FAST_OUT_SLOT_CAP, 0);
                        }
                        let obase = (oslot as i64) * HONK_FAST_OUT_SLOT_CAP;
                        for k in 0..unsent { out_slab[obase + k] = cx.fast_out[sent + k]; }
                        conns[cidx].out_slot = oslot;
                        conns[cidx].out_len = unsent as i32;
                        conns[cidx].out_off = 0;
                        conns[cidx].want_write = true;
                        if honk_loop_mod(lp, efd, 1) < 0 {
                            honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                            continue;
                        }
                    } else if conns[cidx].close_after {
                        honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                        continue;
                    }
                } else if conns[cidx].close_after {
                    honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
                    continue;
                }
            }

            if (emask & 4) != 0 && conns[cidx].alive && conns[cidx].out_slot < 0 {
                honk_fast_close_conn(lp, cidx, conns, fd_slot, free_conns, in_free, out_free);
            }
        }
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
    var cx = Cx {
        ctx: raw_ctx, fast_out: [], req_hdrs: [], auth_payload: [], resp_hdrs: [], inertia_ver: [], fast_mode: false, keep_alive: false,
        sec_headers: cfg.security_headers, streamed: false, method_id: -1,
        fast_path: [], fast_query: [], taken: false, matched_other: false,
        prefix: [], params: []
    };
    while true {
        let hid = honk_next(eng, cx.ctx);
        if hid < 0 { break; }
        cx.fast_out.resize(0, 0);
        cx.resp_hdrs.resize(0, 0);
        cx.req_hdrs.resize(0, 0);
        cx.keep_alive = false;
        cx.sec_headers = cfg.security_headers;
        cx.streamed = false;
        cx.method_id = honk_method_id(cx.ctx.method);
        cx.fast_path.resize(0, 0);
        let plen = if cx.ctx.path.len < 256 { cx.ctx.path.len } else { 256 };
        for i in 0..plen { cx.fast_path.push(cx.ctx.path[i]); }
        cx.fast_query.resize(0, 0);
        let qlen = if cx.ctx.query.len < 256 { cx.ctx.query.len } else { 256 };
        for i in 0..qlen { cx.fast_query.push(cx.ctx.query[i]); }
        cx.taken = false;
        cx.matched_other = false;
        cx.prefix.resize(0, 0);
        cx.params.resize(0, CxParam { key: [], val: [] });
        F(cx);
        if cx.fast_out.len > 0 && !cx.streamed {
            let _ = honk_tls_write_app(cx.ctx.fd, honk_tls_active, cx.fast_out);
            honk_conns.items[cx.ctx.conn_idx].streamed = true;
        }
        honk_done(eng, cx.ctx);
    }
}
