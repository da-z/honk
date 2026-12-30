// honk: TechEmpower Plaintext + JSON + Param Multi-Core Shared-Nothing HTTP/1.1 Benchmark Server.
//
// Uses Goose `thread_fn` shared-nothing workers (zero locks, zero shared mutable state),
// portable epoll (Linux) / kqueue (macOS) + SO_REUSEPORT, pipelined HTTP/1.1 keep-alive,
// zero-alloc hot path, and AnTT-verified HTTP/1.1 framing.

import std;
import os;
import honk from "..";

thread_fn worker(cfg: Config) {
    serve(cfg) { cx =>
        cx.routes() { cx =>
            cx.get("/plaintext") { cx.text(200, "Hello, World!"); };
            cx.get("/json")      { cx.json(200, "{\"message\":\"Hello, World!\"}"); };
            cx.get("/users/:id") {
                var id: u8[>..] = [];
                let _ = cx.param("id", id);
                cx.text(200, id);
            };
        };
    };
}

fn main() {
    var workers: i64 = 4;
    if arg_count() >= 2 {
        var a1: u8[>..] = [];
        arg(1, a1);
        var w: i64 = 0;
        for i in 0..a1.len {
            if a1[i] >= 48 && a1[i] <= 57 { w = w * 10 + (a1[i] - 48); }
        }
        if w > 0 { workers = w; }
    }
    let cfg = Config { port: 8088, workers: workers, .. };
    var tids: i64[>..] = [];
    for _ in 0..workers {
        tids.push(thread_spawn(worker, cfg));
    }
    for i in 0..tids.len {
        let _ = thread_wait(tids[i]);
    }
}
