// honk: Live Pure-Goose TLS 1.3 HTTPS Server with Let's Encrypt PEM Certificate Chain Support!
//
// Zero OpenSSL, zero liboqs, zero C crypto FFI. Speaks RFC 8446 TLS 1.3
// (X25519MLKEM768 hybrid PQ + TLS_AES_256_GCM_SHA384 preferred, with X25519 / ChaCha20-Poly1305 /
// AES-128-GCM fallback) directly with curl, browsers, and OpenSSL 3.x / 4.x.
//
// Usage with Let's Encrypt (Ed25519 key):
//   ./https_server /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem

import std;
import os;
import honk from "..";

fn handle(cx: Cx&, env: const MjEnv&) {
    cx.security_headers() { cx =>
        cx.routes() { cx =>
            cx.get("/") {
                var mctx = MjCtx { vars: [] };
                mctx.set("title", "Honk Live TLS 1.3 HTTPS");
                cx.render(200, env, "index.html", mctx);
            };
            cx.get("/health") {
                cx.json(200, "{\"status\":\"ok\",\"tls\":\"1.3\",\"crypto\":\"pure-goose\",\"engine\":\"honk\"}");
            };
            cx.post("/echo") {
                cx.json(200, cx.ctx.body);
            };
            cx.get("/static/*filepath") {
                var pbuf: u8[>..] = [];
                let _ = cx.param("filepath", pbuf);
                cx.send_static("/tmp/honk-public", pbuf);
            };
        };
    };
}

fn main() {
    var fullchain: u8[>..] = [];
    var privkey: u8[>..] = [];
    if arg_count() >= 3 {
        arg(1, fullchain);
        arg(2, privkey);
    } else {
        format(fullchain, "/tmp/honk-certs/fullchain.pem");
        format(privkey,   "/tmp/honk-certs/privkey.pem");
    }

    var env = MjEnv { templates: [] };
    env.add_template("index.html",
        "<!doctype html><html><body><h1>{{ title }}</h1><p>Served over pure-Goose TLS 1.3 (zero OpenSSL)!</p></body></html>"
    );

    print("honk LIVE TLS 1.3 HTTPS server listening on https://127.0.0.1:8443");
    serve_tls(Config { port: 8443, security_headers: true, logger: true, .. }, fullchain, privkey) { cx =>
        handle(cx, env);
    };
}
