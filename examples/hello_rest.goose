// honk standalone example: AnTT-verified HTTP/1.1 + Radix Trie + Stackless Coroutine REST & SSE server!

import std;
import honk from "../src";
import honk_core from "../core";

const H_HEALTH: i32 = 1;
const H_USER: i32   = 2;
const H_ECHO: i32   = 3;
const H_STREAM: i32 = 4;

fn main() {
    var eng = HonkEngine { srv_fd: -1, port: 0, tasks: [], active_conns: 0, served: 0, mw_logger: false, mw_sec_headers: false };
    honk_new(eng);
    honk_get(eng, "/health", H_HEALTH);
    honk_get(eng, "/users/:id", H_USER);
    honk_post(eng, "/echo", H_ECHO);
    honk_get(eng, "/stream", H_STREAM);

    if !honk_listen(eng, 8099) {
        print("honk: failed to listen on 8099");
        return;
    }
    print("honk listening on http://127.0.0.1:8099");

    var ctx = HonkContext {
        conn_idx: -1, task_slot: -1, fd: -1,
        method: [], path: [], query: [], body: [],
        params: [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8],
        n_params: 0, handler_id: -1
    };
    var id_buf: u8[>..] = [];
    var out: u8[>..] = [];

    loop {
        let hid = honk_next(eng, ctx);
        if hid == H_HEALTH {
            honk_json(ctx, 200, "{\"status\":\"ok\",\"engine\":\"honk\"}");
        } else if hid == H_USER {
            honk_param(ctx, "id", id_buf);
            out.resize(0, 0);
            format(out, "{\"user_id\":\"");
            honk_json_escape(out, id_buf);
            format(out, "\"}");
            honk_json(ctx, 200, out);
        } else if hid == H_ECHO {
            honk_json(ctx, 200, ctx.body);
        } else if hid == H_STREAM {
            if honk_sse_start(ctx) {
                let _ = honk_sse_data(ctx, "{\"chunk\":1}");
                let _ = honk_sse_data(ctx, "{\"chunk\":2}");
                honk_sse_done(ctx);
            }
        }
        honk_done(eng, ctx);
    }
}
