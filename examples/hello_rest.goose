// honk standalone example: AnTT-verified HTTP/1.1 + Stackless Coroutine REST & SSE server!

import std;
import honk from "../src";
import honk_core from "../core";

fn handle(cx: Cx&) {
    cx.routes() { cx =>
        cx.get("/health") {
            cx.json(200, "{\"status\":\"ok\",\"engine\":\"honk\"}");
        };
        cx.get("/users/:id") {
            var id_buf: u8[>..] = [];
            let _ = cx.param("id", id_buf);
            var out: u8[>..] = [];
            format(out, "{\"user_id\":\"");
            honk_json_escape(out, id_buf);
            format(out, "\"}");
            cx.json(200, out);
        };
        cx.post("/echo") {
            cx.json(200, cx.ctx.body);
        };
        cx.get("/stream") {
            if cx.sse_start() {
                let _ = cx.sse_data("{\"chunk\":1}");
                let _ = cx.sse_data("{\"chunk\":2}");
                cx.sse_done();
            }
        };
    };
}

fn main() {
    print("honk listening on http://127.0.0.1:8099");
    serve(Config { port: 8099, security_headers: false, .. }) { cx => handle(cx) };
}
