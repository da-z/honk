// honk: Batteries-Included Fluent REST API + MiniJinja Templates + AnTT-Safe Static Files!
//
// Demonstrates:
//   - Middleware: `cx.security_headers() { cx => ... }` + `Config { logger: true, .. }`
//   - Routing:    `cx.routes() { cx => cx.get/post/delete(...) { ... }; cx.scope("/api") { ... }; }`
//   - Templates:  `cx.render` with MiniJinja (`{{ var | upper }}`, `{% if %}`, `{% for %}`,
//                 and AnTT-verified HTML XSS auto-escaping via `honk_html_raw_safe`)
//   - Static FS:  `cx.send_static` with AnTT-proved path-traversal prevention
//                 (`honk_path_byte_safe` + `honk_path_seg_safe`) + OS `realpath()` jail

import std;
import honk from "../src";
import honk_core from "../core";

fn handle(cx: Cx&, env: const MjEnv&) {
    cx.security_headers() { cx =>
        cx.routes() { cx =>
            cx.get("/") {
                var mctx = MjCtx { vars: [] };
                mctx.set("title", "Honk Dashboard");
                var qbuf: u8[>..] = [];
                if cx.query("user", qbuf) {
                    mctx.set("user", qbuf);
                }
                mctx.set("items", "Radix Trie, AnTT Proofs, TLS 1.3, MiniJinja Templates");
                cx.render(200, env, "home.html", mctx);
            };
            cx.get("/static/*filepath") {
                var pbuf: u8[>..] = [];
                let _ = cx.param("filepath", pbuf);
                cx.send_static("/tmp/honk-public", pbuf);
            };
            cx.scope("/api") {
                cx.get("/items") {
                    var qbuf: u8[>..] = [];
                    if cx.query("q", qbuf) {
                        var out: u8[>..] = [];
                        format(out, "{\"query\":\"");
                        honk_json_escape(out, qbuf);
                        format(out, "\",\"items\":[\"honk\",\"goose\",\"antt\"]}");
                        cx.json(200, out);
                    } else {
                        cx.json(200, "{\"items\":[\"honk\",\"goose\",\"antt\"]}");
                    }
                };
                cx.get("/items/:id") {
                    var pbuf: u8[>..] = [];
                    let _ = cx.param("id", pbuf);
                    var out: u8[>..] = [];
                    format(out, "{\"id\":\"");
                    honk_json_escape(out, pbuf);
                    format(out, "\",\"status\":\"active\"}");
                    cx.json(200, out);
                };
                cx.post("/items") {
                    cx.json(201, cx.ctx.body);
                };
                cx.delete("/items/:id") {
                    cx.no_content();
                };
            };
        };
    };
}

fn main() {
    var env = MjEnv { templates: [] };
    env.add_template("home.html",
        "<!doctype html><html><head><title>{{ title }}</title></head><body><h1>{{ title | upper }}</h1>{% if user %}<p>Hello, {{ user }}!</p>{% else %}<p>Hello, guest!</p>{% endif %}<ul>{% for item in items %}<li>{{ loop.index }}. {{ item }}</li>{% endfor %}</ul></body></html>"
    );

    print("honk Fluent REST + MiniJinja + Static server listening on http://127.0.0.1:8098");
    serve(Config { port: 8098, security_headers: true, logger: true }) { cx => handle(cx, env) };
}
