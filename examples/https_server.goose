// honk: Live Pure-Goose TLS 1.3 HTTPS Server with Let's Encrypt PEM Certificate Chain Support!
//
// Zero OpenSSL, zero C crypto FFI. Speaks RFC 8446 TLS 1.3 (X25519 + Ed25519 + ChaCha20-Poly1305 / AES-128-GCM)
// directly with curl, browsers, and OpenSSL 3.x.
//
// Usage with Let's Encrypt (Ed25519 key):
//   ./https_server /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem

import std;
import os;
import honk from "../src";
import honk_core from "../core";

const H_HOME: i32   = 1;
const H_HEALTH: i32 = 2;
const H_ECHO: i32   = 3;
const H_STATIC: i32 = 4;

fn main() {
    var fullchain: u8[>..] = [];
    var privkey: u8[>..] = [];
    let ac = arg_count();
    if ac >= 3 {
        arg(1, fullchain);
        arg(2, privkey);
    } else {
        format(fullchain, "/tmp/honk-certs/fullchain.pem");
        format(privkey,   "/tmp/honk-certs/privkey.pem");
    }

    var app = HonkEngine {
        srv_fd: -1, port: 0, tasks: [], active_conns: 0, served: 0,
        mw_logger: false, mw_sec_headers: false
    };
    honk_new(app);
    honk_use_logger(app);
    honk_use_security_headers(app);

    honk_get(app,    "/",       H_HOME);
    honk_get(app,    "/health", H_HEALTH);
    honk_post(app,   "/echo",   H_ECHO);
    honk_static(app, "/static", H_STATIC);

    if !honk_listen_tls(app, 8443, fullchain, privkey) {
        print("honk HTTPS: failed to load PEM certs or bind port 8443");
        return;
    }
    print("honk LIVE TLS 1.3 HTTPS server listening on https://127.0.0.1:8443");

    let tpl = "<!doctype html><html><body><h1>{{ title }}</h1><p>Served over pure-Goose TLS 1.3 (zero OpenSSL)!</p></body></html>";
    var ctx = HonkContext {
        conn_idx: -1, task_slot: -1, fd: -1,
        method: [], path: [], query: [], body: [],
        params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8],
        n_params: 0, handler_id: -1
    };
    var nc = NinjaCtx { vars: [] };
    var pbuf: u8[>..] = [];

    loop {
        let hid = honk_next(app, ctx);
        if hid == H_HOME {
            ninja_new(nc);
            ninja_set(nc, "title", "Honk Live TLS 1.3 HTTPS");
            honk_render(ctx, 200, tpl, nc);
        } else if hid == H_HEALTH {
            honk_json(ctx, 200, "{\"status\":\"ok\",\"tls\":\"1.3\",\"crypto\":\"pure-goose\",\"engine\":\"honk\"}");
        } else if hid == H_ECHO {
            honk_json(ctx, 200, ctx.body);
        } else if hid == H_STATIC {
            honk_param(ctx, "filepath", pbuf);
            honk_send_static(ctx, "/tmp/honk-public", pbuf);
        }
        honk_done(app, ctx);
    }
}
