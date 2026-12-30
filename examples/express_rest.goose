// honk: Batteries-Included Express.js-Inspired REST API + Ninja Templates + AnTT-Safe Static Files!
//
// Demonstrates:
//   - Middleware: `honk_use_logger(app)`, `honk_use_security_headers(app)`
//   - Routing:    `honk_get`, `honk_post`, `honk_put`, `honk_delete`, `honk_static` (Radix Trie, zero allocs)
//   - Templates:  `honk_render` with `{{ var }}`, `{{ var | upper }}`, `{% if %}`, `{% for %}`,
//                 and AnTT-verified HTML XSS auto-escaping (`honk_html_raw_safe`)
//   - Static FS:  `honk_send_static` with AnTT-proved path-traversal prevention
//                 (`honk_path_byte_safe` + `honk_path_seg_safe`) + OS `realpath()` jail

import std;
import honk from "../src";
import honk_core from "../core";

const H_HOME: i32       = 1;
const H_STATIC: i32     = 2;
const H_LIST_ITEMS: i32 = 3;
const H_GET_ITEM: i32   = 4;
const H_ADD_ITEM: i32   = 5;
const H_DEL_ITEM: i32   = 6;

fn main() {
    var app = HonkEngine {
        srv_fd: -1, port: 0, tasks: [], active_conns: 0, served: 0,
        mw_logger: false, mw_sec_headers: false
    };
    honk_new(app);
    honk_use_logger(app);
    honk_use_security_headers(app);

    // Express.js-style route table
    honk_get(app,    "/",              H_HOME);
    honk_static(app, "/static",        H_STATIC);
    honk_get(app,    "/api/items",     H_LIST_ITEMS);
    honk_get(app,    "/api/items/:id", H_GET_ITEM);
    honk_post(app,   "/api/items",     H_ADD_ITEM);
    honk_delete(app, "/api/items/:id", H_DEL_ITEM);

    if !honk_listen(app, 8098) {
        print("honk: failed to listen on 8098");
        return;
    }
    print("honk Express-style REST + Ninja + Static server listening on http://127.0.0.1:8098");

    let page_tpl = "<!doctype html><html><head><title>{{ title }}</title></head><body><h1>{{ title | upper }}</h1>{% if user %}<p>Hello, {{ user }}!</p>{% else %}<p>Hello, guest!</p>{% endif %}<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul></body></html>";

    var ctx = HonkContext {
        conn_idx: -1, task_slot: -1, fd: -1,
        method: [], path: [], query: [], body: [],
        params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8],
        n_params: 0, handler_id: -1
    };
    var nc = NinjaCtx { vars: [] };
    var pbuf: u8[>..] = [];
    var qbuf: u8[>..] = [];
    var out: u8[>..] = [];

    loop {
        let hid = honk_next(app, ctx);
        if hid == H_HOME {
            ninja_new(nc);
            ninja_set(nc, "title", "Honk Dashboard");
            if honk_query(ctx, "user", qbuf) {
                ninja_set(nc, "user", qbuf);
            }
            ninja_set(nc, "items", "Radix Trie, AnTT Proofs, TLS 1.3, Ninja Templates");
            honk_render(ctx, 200, page_tpl, nc);
        } else if hid == H_STATIC {
            honk_param(ctx, "filepath", pbuf);
            honk_send_static(ctx, "/tmp/honk-public", pbuf);
        } else if hid == H_LIST_ITEMS {
            if honk_query(ctx, "q", qbuf) {
                out.resize(0, 0);
                format(out, "{\"query\":\"");
                honk_json_escape(out, qbuf);
                format(out, "\",\"items\":[\"honk\",\"goose\",\"antt\"]}");
                honk_json(ctx, 200, out);
            } else {
                honk_json(ctx, 200, "{\"items\":[\"honk\",\"goose\",\"antt\"]}");
            }
        } else if hid == H_GET_ITEM {
            honk_param(ctx, "id", pbuf);
            out.resize(0, 0);
            format(out, "{\"id\":\"");
            honk_json_escape(out, pbuf);
            format(out, "\",\"status\":\"active\"}");
            honk_json(ctx, 200, out);
        } else if hid == H_ADD_ITEM {
            honk_json(ctx, 201, ctx.body);
        } else if hid == H_DEL_ITEM {
            honk_no_content(ctx);
        }
        honk_done(app, ctx);
    }
}
