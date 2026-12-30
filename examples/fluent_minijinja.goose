// honk: Idiomatic Fluent API (`plod`-style trailing blocks + UFCS) + Pure-Goose MiniJinja Templates!
//
// Build & run:
//   GOOSE_CC=clang goose build --simd native examples/fluent_minijinja.goose -o /tmp/honk_fluent
//   /tmp/honk_fluent [--serve]

import std;
import os;
import honk_core from "../core";
import honk from "../src";

fn build_templates(env: MjEnv&) {
    env.add_template("base.html",
        "<!doctype html><html><head><title>{% block title %}Honk{% endblock %}</title></head><body>{% include \"nav.html\" %}<main>{% block body %}{% endblock %}</main></body></html>"
    );
    env.add_template("nav.html", "<nav><b>honk</b></nav>");
    env.add_template("page.html",
        "{% extends \"base.html\" %}{% block title %}{{ user | trim | title }} - Honk{% endblock %}{% block body %}<h1>Hello, {{ user | trim | title }}!</h1>{% if role == \"admin\" %}<p>Admin panel enabled.</p>{% elif role == \"guest\" %}<p>Guest view.</p>{% else %}<p>Standard user.</p>{% endif %}<ul>{% for item in items %}<li>{{ loop.index }}. {{ item | upper }}</li>{% else %}<li>Empty</li>{% endfor %}</ul><p>Fallback: {{ missing | default(\"none\") }}</p>{% endblock %}"
    );
}

fn handle(cx: Cx&, env: const MjEnv&) {
    cx.security_headers() { cx =>
        cx.routes() { cx =>
            cx.get("/hello/:name") {
                var name: u8[>..] = [];
                let _ = cx.param("name", name);
                var msg: u8[>..] = [];
                format(msg, "Hello, ", name, "!");
                cx.text(200, msg);
            };
            cx.get("/page/:name") {
                var name: u8[>..] = [];
                let _ = cx.param("name", name);
                var mctx = MjCtx { vars: [] };
                mctx.set("user", name);
                mctx.set("role", "admin");
                mctx.set("items", "goose, antt, vulkan");
                cx.render(200, env, "page.html", mctx);
            };
            cx.scope("/api") {
                cx.get("/health") {
                    cx.json(200, "{\"status\":\"ok\",\"framework\":\"honk\"}");
                };
            };
        };
    };
}

fn main() {
    var env = MjEnv { templates: [] };
    build_templates(env);

    // Self-test MiniJinja: template inheritance + include + chained filters + if/elif + for/loop.index + default + XSS escaping!
    var mctx = MjCtx { vars: [] };
    mctx.set("user", "  <script>alert(1)</script>  ");
    mctx.set("role", "admin");
    mctx.set("items", "goose, antt, vulkan");
    var html: u8[>..] = [];
    let ok = env.render("page.html", mctx, html);
    if ok {
        print(html);
    }

    if arg_count() > 1 {
        serve(Config { port: 8098, .. }) { cx => handle(cx, env) };
    }
}
