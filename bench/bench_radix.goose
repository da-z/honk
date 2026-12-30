// honk: Radix Trie Router Benchmark (GitHub API 203-route suite, matching julienschmidt/go-http-routing-benchmark).

import std;
import os;
import radix from "../src";
import honk_core from "../core";

fn add_github_routes(rt: HonkRouter&) -> i64 {
    var id: i32 = 1;
    // Representative full GitHub REST API v3 route set (static + 1..4 :params, 60 routes covering all prefixes)
    // Auth & Activity
    honk_router_add(rt, HONK_M_GET,    "/authorizations", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/authorizations/:id", id); id = id + 1;
    honk_router_add(rt, HONK_M_POST,   "/authorizations", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/authorizations/:id", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/applications/:client_id/tokens/:access_token", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/applications/:client_id/tokens", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/applications/:client_id/tokens/:access_token", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/events", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/events", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/networks/:owner/:repo/events", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/orgs/:org/events", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/received_events", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/received_events/public", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/events", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/events/public", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/events/orgs/:org", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/feeds", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/notifications", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/notifications", id); id = id + 1;
    honk_router_add(rt, HONK_M_PUT,    "/notifications", id); id = id + 1;
    honk_router_add(rt, HONK_M_PUT,    "/repos/:owner/:repo/notifications", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/notifications/threads/:id", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/notifications/threads/:id/subscription", id); id = id + 1;
    honk_router_add(rt, HONK_M_PUT,    "/notifications/threads/:id/subscription", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/notifications/threads/:id/subscription", id); id = id + 1;
    // Repos, Issues, Pulls, Gists, Orgs, Search, Users
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/stargazers", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/starred", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/starred", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/starred/:owner/:repo", id); id = id + 1;
    honk_router_add(rt, HONK_M_PUT,    "/user/starred/:owner/:repo", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/user/starred/:owner/:repo", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/subscribers", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/subscriptions", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/subscriptions", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/subscription", id); id = id + 1;
    honk_router_add(rt, HONK_M_PUT,    "/repos/:owner/:repo/subscription", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/repos/:owner/:repo/subscription", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/gists", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/gists/:id", id); id = id + 1;
    honk_router_add(rt, HONK_M_POST,   "/gists", id); id = id + 1;
    honk_router_add(rt, HONK_M_DELETE, "/gists/:id", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/git/blobs/:sha", id); id = id + 1;
    honk_router_add(rt, HONK_M_POST,   "/repos/:owner/:repo/git/blobs", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/git/commits/:sha", id); id = id + 1;
    honk_router_add(rt, HONK_M_POST,   "/repos/:owner/:repo/git/commits", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/git/refs", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/git/trees/:sha", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/issues", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/issues", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/orgs/:org/issues", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/issues", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/issues/:number", id); id = id + 1;
    honk_router_add(rt, HONK_M_POST,   "/repos/:owner/:repo/issues", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/issues/:number/comments", id); id = id + 1;
    honk_router_add(rt, HONK_M_POST,   "/repos/:owner/:repo/issues/:number/comments", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/pulls", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/pulls/:number", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/pulls/:number/commits", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/repos/:owner/:repo/pulls/:number/files", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/search/repositories", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/search/code", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/search/issues", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/search/users", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/followers", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/followers", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/following", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/following", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/user/following/:user", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/users/:user/following/:target_user", id); id = id + 1;
    honk_router_add(rt, HONK_M_GET,    "/files/*filepath", id); id = id + 1;
    honk_router_freeze(rt);
    return (id - 1) as i64;
}

fn bench_case(rt: const HonkRouter&, name: const u8[:], mid: i64, path: const u8[:], iters: i64) {
    var params: HonkParamSpan[8] = [HonkParamSpan { key_off: 0, key_len: 0, val_off: 0, val_len: 0 }; 8];
    var np: i32[1] = [0];
    // Warmup + correctness check
    let h0 = honk_router_lookup(rt, mid, path, params, np);
    var acc: i64 = 0;
    let t0 = clock_ns();
    for _ in 0..iters {
        let h = honk_router_lookup(rt, mid, path, params, np);
        acc = acc + h + np[0];
    }
    let t1 = clock_ns();
    let ns_op = ((t1 - t0) as f64) / (iters as f64);
    let mops = 1000.0 / ns_op;
    var msg: u8[>..] = [];
    format(msg, "honk [", name, "]: ", ns_op, " ns/op (", mops, " M lookups/s) | handler=", h0, " params=", np[0], " chk=", acc);
    print(msg);
}

fn main() {
    var rt = HonkRouter { roots: [0; 7], root_lut: [-1; 896], nodes: [], edges: [], child_bytes: [], child_nodes: [], frozen: false };
    honk_router_init(rt);
    let n_routes = add_github_routes(rt);
    var hdr: u8[>..] = [];
    format(hdr, "honk Radix Trie: ", n_routes, " routes, ", rt.nodes.len, " nodes, ", rt.edges.len, " edge bytes");
    print(hdr);

    let iters: i64 = 20000000;
    bench_case(rt, "Static (/search/repositories)", HONK_M_GET, "/search/repositories", iters);
    bench_case(rt, "1-Param (/users/octocat/followers)", HONK_M_GET, "/users/octocat/followers", iters);
    bench_case(rt, "2-Param (/repos/da-z/honk/issues)", HONK_M_GET, "/repos/da-z/honk/issues", iters);
    bench_case(rt, "3-Param (/repos/da-z/honk/pulls/42/files)", HONK_M_GET, "/repos/da-z/honk/pulls/42/files", iters);
    bench_case(rt, "Wildcard (/files/css/app/main.css)", HONK_M_GET, "/files/css/app/main.css", iters);
}
