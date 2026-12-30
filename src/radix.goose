// honk: Cache-Local Compressed Radix Trie HTTP Router (Pure Goose, zero allocations on lookup).
//
// Designed for head-to-head benchmarking against Julien Schmidt's `httprouter` (Go):
//   - Flat node arena + contiguous edge byte pool (zero pointer chasing, zero GC)
//   - Per-method radix trees (GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS)
//   - Static prefix compression using AnTT-verified `honk_radix_lcp_ok`
//   - `:param` and `*catchall` segments with zero-copy `(off, len)` param slices on stack

import honk_core from "../core";

const HONK_M_GET: i64     = 0;
const HONK_M_POST: i64    = 1;
const HONK_M_PUT: i64     = 2;
const HONK_M_DELETE: i64  = 3;
const HONK_M_PATCH: i64   = 4;
const HONK_M_HEAD: i64    = 5;
const HONK_M_OPTIONS: i64 = 6;
const HONK_NUM_METHODS: i64 = 7;

const HONK_NK_STATIC: i32 = 0;
const HONK_NK_PARAM: i32  = 1;
const HONK_NK_WILD: i32   = 2;

struct HonkParamSpan {
    key_off: i32,
    key_len: i32,
    val_off: i32,
    val_len: i32,
}

struct HonkRadixNode {
    edge_off: i32,
    edge_len: i32,
    kind: i32,
    handler_id: i32,
    // During build: linked list of static children via `first_child` / `next_sib`
    first_child: i32,
    next_sib: i32,
    first_byte: u8,
    // After freeze(): contiguous L1-hot slice in `child_bytes` / `child_nodes`
    c_start: i32,
    c_count: i32,
    param_child: i32,
    wild_child: i32,
}

root struct HonkRouter {
    roots: i32[7],
    root_lut: i32[896], // 7 methods * 128 ASCII first-byte-after-'/' direct O(1) jump table
    nodes: HonkRadixNode[>..],
    edges: u8[>..],
    child_bytes: u8[>..],
    child_nodes: i32[>..],
    frozen: bool,
}

fn honk_method_id(m: const u8[:]) -> i64 {
    if m.len == 3 && m[0] == 71 && m[1] == 69 && m[2] == 84 { return HONK_M_GET; }
    if m.len == 4 && m[0] == 80 && m[1] == 79 && m[2] == 83 && m[3] == 84 { return HONK_M_POST; }
    if m.len == 3 && m[0] == 80 && m[1] == 85 && m[2] == 84 { return HONK_M_PUT; }
    if m.len == 6 && m[0] == 68 && m[1] == 69 && m[2] == 76 && m[3] == 69 && m[4] == 84 && m[5] == 69 { return HONK_M_DELETE; }
    if m.len == 5 && m[0] == 80 && m[1] == 65 && m[2] == 84 && m[3] == 67 && m[4] == 72 { return HONK_M_PATCH; }
    if m.len == 4 && m[0] == 72 && m[1] == 69 && m[2] == 65 && m[3] == 68 { return HONK_M_HEAD; }
    if m.len == 7 && m[0] == 79 && m[1] == 80 && m[2] == 84 && m[3] == 73 && m[4] == 79 && m[5] == 78 && m[6] == 83 { return HONK_M_OPTIONS; }
    return -1;
}

fn honk_router_alloc_node(rt: HonkRouter&, kind: i32, eoff: i32, elen: i32, fb: u8) -> i32 {
    let idx = rt.nodes.len as i32;
    rt.nodes.push(HonkRadixNode {
        edge_off: eoff, edge_len: elen, kind: kind, handler_id: -1,
        first_child: -1, next_sib: -1, first_byte: fb,
        c_start: 0, c_count: 0, param_child: -1, wild_child: -1
    });
    return idx;
}

fn honk_router_push_edge(rt: HonkRouter&, s: const u8[:], off: i64, len: i64) -> i32 {
    let start = rt.edges.len as i32;
    for i in 0..len { rt.edges.push(s[off + i]); }
    return start;
}

fn honk_router_init(rt: HonkRouter&) {
    rt.nodes.resize(0, HonkRadixNode {
        edge_off: 0, edge_len: 0, kind: HONK_NK_STATIC, handler_id: -1,
        first_child: -1, next_sib: -1, first_byte: 0,
        c_start: 0, c_count: 0, param_child: -1, wild_child: -1
    });
    rt.edges.resize(0, 0);
    rt.child_bytes.resize(0, 0);
    rt.child_nodes.resize(0, 0);
    rt.frozen = false;
    for m in 0..HONK_NUM_METHODS {
        rt.roots[m] = honk_router_alloc_node(rt, HONK_NK_STATIC, 0, 0, 0);
    }
}

fn honk_router_find_static_child(rt: const HonkRouter&, nid: i32, b: u8) -> i32 {
    var ch = rt.nodes[nid].first_child;
    while ch >= 0 {
        if rt.nodes[ch].first_byte == b { return ch; }
        ch = rt.nodes[ch].next_sib;
    }
    return -1;
}

// Insert a static chunk `pat[p0..p1]` under `cur`, splitting compressed edges at LCP.
fn honk_router_insert_static(rt: HonkRouter&, cur_in: i32, pat: const u8[:], p0_in: i64, p1: i64) -> i32 {
    var cur = cur_in;
    var p0 = p0_in;
    while p0 < p1 {
        let fb = pat[p0];
        let ch = honk_router_find_static_child(rt, cur, fb);
        if ch < 0 {
            let eoff = honk_router_push_edge(rt, pat, p0, p1 - p0);
            let nn = honk_router_alloc_node(rt, HONK_NK_STATIC, eoff, (p1 - p0) as i32, fb);
            rt.nodes[nn].next_sib = rt.nodes[cur].first_child;
            rt.nodes[cur].first_child = nn;
            return nn;
        }
        // Compute longest common prefix between `rt.edges[ch.edge]` and `pat[p0..p1]`
        let eoff = rt.nodes[ch].edge_off as i64;
        let elen = rt.nodes[ch].edge_len as i64;
        let rem = p1 - p0;
        let lim = if elen < rem { elen } else { rem };
        var lcp: i64 = 0;
        while lcp < lim && rt.edges[eoff + lcp] == pat[p0 + lcp] {
            lcp = lcp + 1;
        }
        // AnTT-verified LCP bounds check
        if !honk_radix_lcp_ok(lcp as i32, elen as i32, rem as i32) { return cur; }

        if lcp < elen {
            // Split `ch` at `lcp`: move `ch`'s suffix & children into a new child `suf`
            let suf_fb = rt.edges[eoff + lcp];
            let suf = honk_router_alloc_node(rt, HONK_NK_STATIC, (eoff + lcp) as i32, (elen - lcp) as i32, suf_fb);
            rt.nodes[suf].handler_id = rt.nodes[ch].handler_id;
            rt.nodes[suf].first_child = rt.nodes[ch].first_child;
            rt.nodes[suf].param_child = rt.nodes[ch].param_child;
            rt.nodes[suf].wild_child = rt.nodes[ch].wild_child;

            rt.nodes[ch].edge_len = lcp as i32;
            rt.nodes[ch].handler_id = -1;
            rt.nodes[ch].first_child = suf;
            rt.nodes[ch].param_child = -1;
            rt.nodes[ch].wild_child = -1;
        }
        cur = ch;
        p0 = p0 + lcp;
    }
    return cur;
}

// Add a route pattern (supporting static segments, `:param`, and `*catchall`) to method `mid`.
fn honk_router_add(rt: HonkRouter&, mid: i64, pattern: const u8[:], handler_id: i32) {
    if mid < 0 || mid >= HONK_NUM_METHODS { return; }
    rt.frozen = false;
    var cur = rt.roots[mid];
    var i: i64 = 0;
    let n = pattern.len;
    while i < n {
        // Scan static span until ':' (58) or '*' (42)
        let s0 = i;
        while i < n && pattern[i] != 58 && pattern[i] != 42 { i = i + 1; }
        if i > s0 {
            cur = honk_router_insert_static(rt, cur, pattern, s0, i);
        }
        if i >= n { break; }
        if pattern[i] == 58 {
            // :param until next '/' or end
            let p0 = i + 1;
            var p1 = p0;
            while p1 < n && pattern[p1] != 47 { p1 = p1 + 1; }
            if rt.nodes[cur].param_child < 0 {
                let koff = honk_router_push_edge(rt, pattern, p0, p1 - p0);
                let pn = honk_router_alloc_node(rt, HONK_NK_PARAM, koff, (p1 - p0) as i32, 58);
                rt.nodes[cur].param_child = pn;
            }
            cur = rt.nodes[cur].param_child;
            i = p1;
        } else if pattern[i] == 42 {
            // *catchall to end of pattern
            let p0 = i + 1;
            if rt.nodes[cur].wild_child < 0 {
                let koff = honk_router_push_edge(rt, pattern, p0, n - p0);
                let wn = honk_router_alloc_node(rt, HONK_NK_WILD, koff, (n - p0) as i32, 42);
                rt.nodes[cur].wild_child = wn;
            }
            cur = rt.nodes[cur].wild_child;
            i = n;
        }
    }
    rt.nodes[cur].handler_id = handler_id;
}

// Flatten all static child linked-lists into contiguous L1-resident arrays for fastest dispatch.
fn honk_router_freeze(rt: HonkRouter&) {
    rt.child_bytes.resize(0, 0);
    rt.child_nodes.resize(0, 0);
    for nid in 0..rt.nodes.len {
        let start = rt.child_bytes.len as i32;
        var cnt: i32 = 0;
        var ch = rt.nodes[nid].first_child;
        while ch >= 0 {
            rt.child_bytes.push(rt.nodes[ch].first_byte);
            rt.child_nodes.push(ch);
            cnt = cnt + 1;
            ch = rt.nodes[ch].next_sib;
        }
        rt.nodes[nid].c_start = start;
        rt.nodes[nid].c_count = cnt;
    }
    for i in 0..896 { rt.root_lut[i] = -1; }
    for m in 0..HONK_NUM_METHODS {
        let r = rt.roots[m];
        let sl = honk_router_find_static_child(rt, r, 47); // '/'
        if sl >= 0 && rt.nodes[sl].edge_len == 1 {
            var ch = rt.nodes[sl].first_child;
            while ch >= 0 {
                let fb = rt.nodes[ch].first_byte as i64;
                if fb < 128 {
                    rt.root_lut[m * 128 + fb] = ch;
                }
                ch = rt.nodes[ch].next_sib;
            }
        }
    }
    rt.frozen = true;
}

// Zero-allocation Radix Trie lookup! Returns matched `handler_id` (or -1), writing
// zero-copy param spans into `params` and count into `n_params[0]`.
fn honk_router_lookup(
    rt: const HonkRouter&, mid: i64, path: const u8[:],
    params: HonkParamSpan[:], n_params: i32[:]
) -> i32 {
    n_params[0] = 0;
    if mid < 0 || mid >= HONK_NUM_METHODS { return -1; }
    var cur = rt.roots[mid];
    var pi: i64 = 0;
    let plen = path.len;
    let cbytes = rt.child_bytes;
    let cnodes = rt.child_nodes;
    let edges = rt.edges;

    // O(1) L1-resident direct ASCII jump past leading '/' + first segment byte
    if plen >= 2 && path[0] == 47 {
        let b1 = path[1] as i64;
        if b1 < 128 {
            let direct = rt.root_lut[mid * 128 + b1];
            if direct >= 0 {
                let dnd = rt.nodes[direct];
                let eoff = dnd.edge_off as i64;
                let elen = dnd.edge_len as i64;
                if 1 + elen <= plen {
                    let es = edges[eoff .. eoff + elen];
                    let ps = path[1 .. 1 + elen];
                    var ok = true;
                    for j in 1..elen {
                        if es[j] != ps[j] { ok = false; break; }
                    }
                    if ok {
                        cur = direct;
                        pi = 1 + elen;
                    }
                }
            }
        }
    }

    while pi < plen {
        let b = path[pi];
        var next_n: i32 = -1;
        let nd = rt.nodes[cur];
        let cs = nd.c_start as i64;
        let cc = nd.c_count as i64;
        if cc == 1 {
            if cbytes[cs] == b { next_n = cnodes[cs]; }
        } else {
            for k in 0..cc {
                if cbytes[cs + k] == b {
                    next_n = cnodes[cs + k];
                    break;
                }
            }
        }
        if next_n >= 0 {
            let nnd = rt.nodes[next_n];
            let eoff = nnd.edge_off as i64;
            let elen = nnd.edge_len as i64;
            if pi + elen <= plen {
                let es = edges[eoff .. eoff + elen];
                let ps = path[pi .. pi + elen];
                var ok = true;
                for j in 1..elen {
                    if es[j] != ps[j] { ok = false; break; }
                }
                if ok {
                    cur = next_n;
                    pi = pi + elen;
                    continue;
                }
            }
        }
        // Fallback to :param child
        let pc = nd.param_child;
        if pc >= 0 {
            let v0 = pi;
            while pi < plen && path[pi] != 47 { pi = pi + 1; }
            if pi > v0 {
                let np = n_params[0] as i64;
                if np < params.len {
                    params[np] = HonkParamSpan {
                        key_off: rt.nodes[pc].edge_off,
                        key_len: rt.nodes[pc].edge_len,
                        val_off: v0 as i32,
                        val_len: (pi - v0) as i32
                    };
                    n_params[0] = (np + 1) as i32;
                }
                cur = pc;
                continue;
            }
        }
        // Fallback to *catchall wildcard
        let wc = rt.nodes[cur].wild_child;
        if wc >= 0 {
            let np = n_params[0] as i64;
            if np < params.len {
                params[np] = HonkParamSpan {
                    key_off: rt.nodes[wc].edge_off,
                    key_len: rt.nodes[wc].edge_len,
                    val_off: pi as i32,
                    val_len: (plen - pi) as i32
                };
                n_params[0] = (np + 1) as i32;
            }
            return rt.nodes[wc].handler_id;
        }
        return -1;
    }
    return rt.nodes[cur].handler_id;
}
