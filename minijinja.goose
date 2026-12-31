// honk: Pure-Goose MiniJinja Template Engine (AnTT-verified XSS auto-escaping + path safety).
//
// Inspired by Mitsuhiko's MiniJinja (https://docs.rs/minijinja/latest/minijinja/):
//   - `{{ var }}` and `{{ var | filter1 | filter2 }}` chained filters:
//       `upper`, `lower`, `trim`, `title`, `capitalize`, `length`, `reverse`, `default("...")`, `safe`, `escape`
//   - AnTT-verified HTML auto-escaping by default (`honk_html_raw_safe`)
//   - `{% if cond %} ... {% elif cond %} ... {% else %} ... {% endif %}`
//       with `not`, `==`, `!=`, `and`, `or`, string literals `"..."`, and truthiness
//   - `{% for item in items %} ... {% else %} ... {% endfor %}`
//       with `loop.index`, `loop.index0`, `loop.first`, `loop.last`, `loop.length`
//   - `{% set key = "val" %}`
//   - `{% extends "base.html" %}` + `{% block name %} ... {% endblock %}` inheritance
//   - `{% include "partial.html" %}` (guarded by AnTT `honk_validate_static_rel`)
//   - `{# comments #}` and `{%- ... -%}` whitespace control

import std;
import static_fs;
import core.honk_core;

struct MjVar {
    key: u8[..64],
    val: u8[..65536],
}

root struct MjCtx {
    vars: MjVar[>..],
}

struct MjTemplate {
    name: u8[..128],
    src: u8[..16384],
}

root struct MjEnv {
    templates: MjTemplate[>..],
}

fn mj_eq(a: const u8[:], a0: i64, alen: i64, b: const u8[:], b0: i64, blen: i64) -> bool {
    if alen != blen { return false; }
    for i in 0..alen {
        if a[a0 + i] != b[b0 + i] { return false; }
    }
    return true;
}

fn mj_starts_with(s: const u8[:], p: i64, end: i64, pref: const u8[:]) -> bool {
    if p + pref.len > end { return false; }
    for i in 0..pref.len {
        if s[p + i] != pref[i] { return false; }
    }
    return true;
}

fn mj_trim(s: const u8[:], a_in: i64, b_in: i64, out_span: i64[:]) {
    var a = a_in;
    var b = b_in;
    while a < b && (s[a] == 32 || s[a] == 9 || s[a] == 10 || s[a] == 13) { a = a + 1; }
    while b > a && (s[b - 1] == 32 || s[b - 1] == 9 || s[b - 1] == 10 || s[b - 1] == 13) { b = b - 1; }
    out_span[0] = a;
    out_span[1] = b;
}

fn mj_find_close(s: const u8[:], start: i64, end: i64, c0: u8, c1: u8) -> i64 {
    var i = start;
    while i + 1 < end {
        if s[i] == c0 && s[i + 1] == c1 { return i; }
        i = i + 1;
    }
    return -1;
}

// ---- Context & Environment API (UFCS-friendly!) ----

fn set(ctx: MjCtx&, key: const u8[:], val: const u8[:]) {
    for i in 0..ctx.vars.len {
        if mj_eq(ctx.vars[i].key, 0, ctx.vars[i].key.len, key, 0, key.len) {
            ctx.vars[i].val.resize(0, 0);
            for j in 0..val.len { if ctx.vars[i].val.len < 65536 { ctx.vars[i].val.push(val[j]); } }
            return;
        }
    }
    var k: u8[..64] = [];
    for j in 0..key.len { if k.len < 64 { k.push(key[j]); } }
    let idx = ctx.vars.len;
    ctx.vars.push(MjVar { key: k, val: [] });
    for j in 0..val.len { if ctx.vars[idx].val.len < 65536 { ctx.vars[idx].val.push(val[j]); } }
}

fn set_int(ctx: MjCtx&, key: const u8[:], val: i64) {
    var buf: u8[>..] = [];
    format(buf, val);
    ctx.set(key, buf);
}

fn mj_lookup(ctx: const MjCtx&, key: const u8[:], k0: i64, klen: i64) -> i64 {
    for i in 0..ctx.vars.len {
        if mj_eq(ctx.vars[i].key, 0, ctx.vars[i].key.len, key, k0, klen) {
            return i;
        }
    }
    return -1;
}

fn add_template(env: MjEnv&, name: const u8[:], src: const u8[:]) {
    if !honk_validate_static_rel(name) { return; }
    for i in 0..env.templates.len {
        if mj_eq(env.templates[i].name, 0, env.templates[i].name.len, name, 0, name.len) {
            env.templates[i].src.resize(0, 0);
            for j in 0..src.len { if env.templates[i].src.len < 16384 { env.templates[i].src.push(src[j]); } }
            return;
        }
    }
    var nm: u8[..128] = [];
    for j in 0..name.len { if nm.len < 128 { nm.push(name[j]); } }
    var sr: u8[..16384] = [];
    for j in 0..src.len { if sr.len < 16384 { sr.push(src[j]); } }
    env.templates.push(MjTemplate { name: nm, src: sr });
}

fn mj_find_template(env: const MjEnv&, name: const u8[:], n0: i64, nlen: i64) -> i64 {
    for i in 0..env.templates.len {
        if mj_eq(env.templates[i].name, 0, env.templates[i].name.len, name, n0, nlen) {
            return i;
        }
    }
    return -1;
}

// ---- Filters & AnTT-verified HTML escaping ----

fn mj_apply_filter(val: u8[>..]&, fname: const u8[:], f0: i64, flen: i64, is_safe: bool&) {
    if mj_eq(fname, f0, flen, "safe", 0, 4) {
        is_safe = true;
    } else if mj_eq(fname, f0, flen, "escape", 0, 6) || mj_eq(fname, f0, flen, "e", 0, 1) {
        is_safe = false;
    } else if mj_eq(fname, f0, flen, "upper", 0, 5) {
        for i in 0..val.len {
            if val[i] >= 97 && val[i] <= 122 { val[i] = val[i] - 32; }
        }
    } else if mj_eq(fname, f0, flen, "lower", 0, 5) {
        for i in 0..val.len {
            if val[i] >= 65 && val[i] <= 90 { val[i] = val[i] + 32; }
        }
    } else if mj_eq(fname, f0, flen, "trim", 0, 4) {
        var sp: i64[2] = [0, 0];
        mj_trim(val, 0, val.len, sp);
        var tmp: u8[>..] = [];
        for i in sp[0]..sp[1] { tmp.push(val[i]); }
        val.resize(0, 0);
        for i in 0..tmp.len { val.push(tmp[i]); }
    } else if mj_eq(fname, f0, flen, "capitalize", 0, 10) {
        for i in 0..val.len {
            if i == 0 && val[i] >= 97 && val[i] <= 122 { val[i] = val[i] - 32; }
            else if i > 0 && val[i] >= 65 && val[i] <= 90 { val[i] = val[i] + 32; }
        }
    } else if mj_eq(fname, f0, flen, "title", 0, 5) {
        var cap = true;
        for i in 0..val.len {
            let c = val[i];
            if c == 32 || c == 9 || c == 10 || c == 45 || c == 95 {
                cap = true;
            } else if cap {
                if c >= 97 && c <= 122 { val[i] = c - 32; }
                cap = false;
            } else {
                if c >= 65 && c <= 90 { val[i] = c + 32; }
            }
        }
    } else if mj_eq(fname, f0, flen, "length", 0, 6) {
        let n = val.len;
        val.resize(0, 0);
        format(val, n);
    } else if mj_eq(fname, f0, flen, "reverse", 0, 7) {
        var i: i64 = 0;
        var j = val.len - 1;
        while i < j {
            let t = val[i]; val[i] = val[j]; val[j] = t;
            i = i + 1; j = j - 1;
        }
    } else if mj_starts_with(fname, f0, f0 + flen, "default(") {
        if val.len == 0 {
            var q0 = f0 + 8;
            var q1 = f0 + flen;
            if q1 > q0 && fname[q1 - 1] == 41 { q1 = q1 - 1; }
            if q1 - q0 >= 2 && (fname[q0] == 34 || fname[q0] == 39) && fname[q1 - 1] == fname[q0] {
                q0 = q0 + 1; q1 = q1 - 1;
            }
            for i in q0..q1 { val.push(fname[i]); }
        }
    }
}

fn mj_emit_escaped(out: u8[>..]&, s: const u8[:], is_safe: bool) {
    if is_safe {
        for i in 0..s.len { out.push(s[i]); }
        return;
    }
    for i in 0..s.len {
        let b = s[i];
        if honk_html_raw_safe(b) { out.push(b); }
        else if b == 38 { format(out, "&amp;"); }
        else if b == 60 { format(out, "&lt;"); }
        else if b == 62 { format(out, "&gt;"); }
        else if b == 34 { format(out, "&quot;"); }
        else if b == 39 { format(out, "&#39;"); }
    }
}

fn mj_eval_atom(ctx: const MjCtx&, s: const u8[:], a: i64, b: i64, out: u8[>..]&) {
    out.resize(0, 0);
    var sp: i64[2] = [0, 0];
    mj_trim(s, a, b, sp);
    let p0 = sp[0]; let p1 = sp[1];
    if p1 <= p0 { return; }
    if p1 - p0 >= 2 && (s[p0] == 34 || s[p0] == 39) && s[p1 - 1] == s[p0] {
        for i in (p0 + 1)..(p1 - 1) { out.push(s[i]); }
        return;
    }
    let idx = mj_lookup(ctx, s, p0, p1 - p0);
    if idx >= 0 {
        for i in 0..ctx.vars[idx].val.len { out.push(ctx.vars[idx].val[i]); }
    }
}

fn mj_is_truthy(val: const u8[:]) -> bool {
    if val.len == 0 { return false; }
    if mj_eq(val, 0, val.len, "false", 0, 5) || mj_eq(val, 0, val.len, "0", 0, 1) { return false; }
    return true;
}

fn mj_eval_cond(ctx: const MjCtx&, s: const u8[:], a: i64, b: i64) -> bool {
    var sp: i64[2] = [0, 0];
    mj_trim(s, a, b, sp);
    var p0 = sp[0]; let p1 = sp[1];
    if p1 <= p0 { return false; }
    var neg = false;
    if mj_starts_with(s, p0, p1, "not ") {
        neg = true;
        p0 = p0 + 4;
        mj_trim(s, p0, p1, sp);
        p0 = sp[0];
    }
    // Check `==` or `!=`
    var op_pos: i64 = -1;
    var op_eq = true;
    var i = p0;
    while i + 1 < p1 {
        if s[i] == 61 && s[i + 1] == 61 { op_pos = i; op_eq = true; break; }
        if s[i] == 33 && s[i + 1] == 61 { op_pos = i; op_eq = false; break; }
        i = i + 1;
    }
    var res = false;
    var lhs: u8[>..] = [];
    if op_pos >= 0 {
        var rhs: u8[>..] = [];
        mj_eval_atom(ctx, s, p0, op_pos, lhs);
        mj_eval_atom(ctx, s, op_pos + 2, p1, rhs);
        let eq = mj_eq(lhs, 0, lhs.len, rhs, 0, rhs.len);
        res = if op_eq { eq } else { !eq };
    } else {
        mj_eval_atom(ctx, s, p0, p1, lhs);
        res = mj_is_truthy(lhs);
    }
    return if neg { !res } else { res };
}

// Resolve `{% extends "base.html" %}` + `{% block name %}...{% endblock %}` overrides into `merged`.
fn mj_resolve_extends(env: const MjEnv&, src: const u8[:], merged: u8[>..]&) {
    merged.resize(0, 0);
    var p: i64 = 0;
    while p < src.len && (src[p] == 32 || src[p] == 9 || src[p] == 10 || src[p] == 13) { p = p + 1; }
    if !(p + 1 < src.len && src[p] == 123 && src[p + 1] == 37) {
        for i in 0..src.len { merged.push(src[i]); }
        return;
    }
    let tc = mj_find_close(src, p + 2, src.len, 37, 125);
    if tc < 0 { for i in 0..src.len { merged.push(src[i]); } return; }
    var sp: i64[2] = [0, 0];
    mj_trim(src, p + 2, tc, sp);
    if !mj_starts_with(src, sp[0], sp[1], "extends ") {
        for i in 0..src.len { merged.push(src[i]); }
        return;
    }
    mj_trim(src, sp[0] + 8, sp[1], sp);
    var p0 = sp[0]; var p1 = sp[1];
    if p1 - p0 >= 2 && (src[p0] == 34 || src[p0] == 39) && src[p1 - 1] == src[p0] {
        p0 = p0 + 1; p1 = p1 - 1;
    }
    let pidx = mj_find_template(env, src, p0, p1 - p0);
    if pidx < 0 { for i in 0..src.len { merged.push(src[i]); } return; }

    // Walk parent template and substitute any `{% block NAME %}...{% endblock %}` found in child `src`!
    let par = env.templates[pidx].src;
    var i: i64 = 0;
    while i < par.len {
        if i + 1 < par.len && par[i] == 123 && par[i + 1] == 37 {
            let c = mj_find_close(par, i + 2, par.len, 37, 125);
            if c >= 0 {
                mj_trim(par, i + 2, c, sp);
                if mj_starts_with(par, sp[0], sp[1], "block ") {
                    var bn: i64[2] = [0, 0];
                    mj_trim(par, sp[0] + 6, sp[1], bn);
                    // Find matching {% endblock %} in parent
                    var pe = c + 2;
                    var p_body_end = par.len;
                    var p_after = par.len;
                    while pe + 1 < par.len {
                        if par[pe] == 123 && par[pe + 1] == 37 {
                            let c2 = mj_find_close(par, pe + 2, par.len, 37, 125);
                            if c2 >= 0 {
                                var sp2: i64[2] = [0, 0];
                                mj_trim(par, pe + 2, c2, sp2);
                                if mj_starts_with(par, sp2[0], sp2[1], "endblock") {
                                    p_body_end = pe;
                                    p_after = c2 + 2;
                                    break;
                                }
                                pe = c2 + 2; continue;
                            }
                        }
                        pe = pe + 1;
                    }
                    // Search child `src` for matching `{% block NAME %}`
                    var found_child = false;
                    var ci: i64 = tc + 2;
                    while ci + 1 < src.len {
                        if src[ci] == 123 && src[ci + 1] == 37 {
                            let cc = mj_find_close(src, ci + 2, src.len, 37, 125);
                            if cc >= 0 {
                                var csp: i64[2] = [0, 0];
                                mj_trim(src, ci + 2, cc, csp);
                                if mj_starts_with(src, csp[0], csp[1], "block ") {
                                    var cbn: i64[2] = [0, 0];
                                    mj_trim(src, csp[0] + 6, csp[1], cbn);
                                    if mj_eq(par, bn[0], bn[1] - bn[0], src, cbn[0], cbn[1] - cbn[0]) {
                                        var ce = cc + 2;
                                        while ce + 1 < src.len {
                                            if src[ce] == 123 && src[ce + 1] == 37 {
                                                let cc2 = mj_find_close(src, ce + 2, src.len, 37, 125);
                                                if cc2 >= 0 {
                                                    var csp2: i64[2] = [0, 0];
                                                    mj_trim(src, ce + 2, cc2, csp2);
                                                    if mj_starts_with(src, csp2[0], csp2[1], "endblock") {
                                                        for k in (cc + 2)..ce { merged.push(src[k]); }
                                                        found_child = true;
                                                        break;
                                                    }
                                                    ce = cc2 + 2; continue;
                                                }
                                            }
                                            ce = ce + 1;
                                        }
                                        if found_child { break; }
                                    }
                                }
                                ci = cc + 2; continue;
                            }
                        }
                        ci = ci + 1;
                    }
                    if !found_child {
                        for k in (c + 2)..p_body_end { merged.push(par[k]); }
                    }
                    i = p_after;
                    continue;
                }
            }
        }
        merged.push(par[i]);
        i = i + 1;
    }
}

recursive fn mj_render_range(
    env: const MjEnv&, tpl: const u8[:], start: i64, end: i64,
    ctx: MjCtx&, depth: i64, out: u8[>..]&
) {
    if depth > 12 { return; }
    var sp: i64[2] = [0, 0];
    var i = start;
    while i < end {
        if i + 1 < end && tpl[i] == 123 && tpl[i + 1] == 35 {
            // {# comment #}
            let c = mj_find_close(tpl, i + 2, end, 35, 125);
            if c < 0 { break; }
            i = c + 2;
        } else if i + 1 < end && tpl[i] == 123 && tpl[i + 1] == 123 {
            // {{ expr | filter1 | filter2 }}
            let c = mj_find_close(tpl, i + 2, end, 125, 125);
            if c < 0 { out.push(tpl[i]); i = i + 1; continue; }
            mj_trim(tpl, i + 2, c, sp);
            let e0 = sp[0]; let e1 = sp[1];
            // Split on `|`
            var pipe = e0;
            while pipe < e1 && tpl[pipe] != 124 { pipe = pipe + 1; }
            var val: u8[>..] = [];
            mj_eval_atom(ctx, tpl, e0, pipe, val);
            var is_safe = false;
            var fp = pipe;
            while fp < e1 {
                var fnxt = fp + 1;
                while fnxt < e1 && tpl[fnxt] != 124 { fnxt = fnxt + 1; }
                var fsp: i64[2] = [0, 0];
                mj_trim(tpl, fp + 1, fnxt, fsp);
                mj_apply_filter(val, tpl, fsp[0], fsp[1] - fsp[0], is_safe);
                fp = fnxt;
            }
            mj_emit_escaped(out, val, is_safe);
            i = c + 2;
        } else if i + 1 < end && tpl[i] == 123 && tpl[i + 1] == 37 {
            // {% tag %} (with optional `{%- ... -%}` whitespace control)
            let c = mj_find_close(tpl, i + 2, end, 37, 125);
            if c < 0 { out.push(tpl[i]); i = i + 1; continue; }
            var t0 = i + 2;
            var t1 = c;
            if t0 < t1 && tpl[t0] == 45 {
                while out.len > 0 && (out[out.len - 1] == 32 || out[out.len - 1] == 9 || out[out.len - 1] == 10 || out[out.len - 1] == 13) {
                    out.resize(out.len - 1, 0);
                }
                t0 = t0 + 1;
            }
            var trim_after = false;
            if t1 > t0 && tpl[t1 - 1] == 45 { trim_after = true; t1 = t1 - 1; }
            mj_trim(tpl, t0, t1, sp);
            let a = sp[0]; let b = sp[1];
            var next_i = c + 2;
            if trim_after {
                while next_i < end && (tpl[next_i] == 32 || tpl[next_i] == 9 || tpl[next_i] == 10 || tpl[next_i] == 13) {
                    next_i = next_i + 1;
                }
            }

            if mj_starts_with(tpl, a, b, "include ") {
                var isp: i64[2] = [0, 0];
                mj_trim(tpl, a + 8, b, isp);
                var p0 = isp[0]; var p1 = isp[1];
                if p1 - p0 >= 2 && (tpl[p0] == 34 || tpl[p0] == 39) && tpl[p1 - 1] == tpl[p0] {
                    p0 = p0 + 1; p1 = p1 - 1;
                }
                let tidx = mj_find_template(env, tpl, p0, p1 - p0);
                if tidx >= 0 {
                    mj_render_range(env, env.templates[tidx].src, 0, env.templates[tidx].src.len, ctx, depth + 1, out);
                }
                i = next_i;
            } else if mj_starts_with(tpl, a, b, "set ") {
                var eqp = a + 4;
                while eqp < b && tpl[eqp] != 61 { eqp = eqp + 1; }
                if eqp < b {
                    var ksp: i64[2] = [0, 0];
                    mj_trim(tpl, a + 4, eqp, ksp);
                    var kn: u8[>..] = [];
                    for k in ksp[0]..ksp[1] { kn.push(tpl[k]); }
                    var kv: u8[>..] = [];
                    mj_eval_atom(ctx, tpl, eqp + 1, b, kv);
                    ctx.set(kn, kv);
                }
                i = next_i;
            } else if mj_starts_with(tpl, a, b, "if ") {
                // Collect branches: if / elif* / else / endif
                var conds_a: i64[..16] = [];
                var conds_b: i64[..16] = [];
                var body_a: i64[..16] = [];
                var body_b: i64[..16] = [];
                var is_else: bool[..16] = [];
                conds_a.push(a + 3); conds_b.push(b); body_a.push(next_i); is_else.push(false);

                var scan = next_i;
                var nest: i64 = 1;
                var end_after = end;
                while scan + 1 < end && nest > 0 {
                    if tpl[scan] == 123 && tpl[scan + 1] == 37 {
                        let sc = mj_find_close(tpl, scan + 2, end, 37, 125);
                        if sc >= 0 {
                            var sa = scan + 2; var sb = sc;
                            if sa < sb && tpl[sa] == 45 { sa = sa + 1; }
                            if sb > sa && tpl[sb - 1] == 45 { sb = sb - 1; }
                            var ssp: i64[2] = [0, 0];
                            mj_trim(tpl, sa, sb, ssp);
                            if mj_starts_with(tpl, ssp[0], ssp[1], "if ") {
                                nest = nest + 1;
                            } else if mj_starts_with(tpl, ssp[0], ssp[1], "endif") {
                                nest = nest - 1;
                                if nest == 0 {
                                    body_b.push(scan);
                                    end_after = sc + 2;
                                    break;
                                }
                            } else if nest == 1 && mj_starts_with(tpl, ssp[0], ssp[1], "elif ") && conds_a.len < 16 {
                                body_b.push(scan);
                                conds_a.push(ssp[0] + 5); conds_b.push(ssp[1]); body_a.push(sc + 2); is_else.push(false);
                            } else if nest == 1 && mj_starts_with(tpl, ssp[0], ssp[1], "else") && conds_a.len < 16 {
                                body_b.push(scan);
                                conds_a.push(0); conds_b.push(0); body_a.push(sc + 2); is_else.push(true);
                            }
                            scan = sc + 2; continue;
                        }
                    }
                    scan = scan + 1;
                }
                while body_b.len < body_a.len { body_b.push(end); }
                for bi in 0..conds_a.len {
                    if is_else[bi] || mj_eval_cond(ctx, tpl, conds_a[bi], conds_b[bi]) {
                        mj_render_range(env, tpl, body_a[bi], body_b[bi], ctx, depth + 1, out);
                        break;
                    }
                }
                i = end_after;
            } else if mj_starts_with(tpl, a, b, "for ") {
                // {% for item in list %} ... {% else %} ... {% endfor %}
                var inp = a + 4;
                while inp + 3 < b && !(tpl[inp] == 32 && tpl[inp + 1] == 105 && tpl[inp + 2] == 110 && tpl[inp + 3] == 32) {
                    inp = inp + 1;
                }
                var vsp: i64[2] = [0, 0]; mj_trim(tpl, a + 4, inp, vsp);
                var lsp: i64[2] = [0, 0]; mj_trim(tpl, inp + 4, b, lsp);
                var var_name: u8[..64] = [];
                for k in vsp[0]..vsp[1] { if var_name.len < 64 { var_name.push(tpl[k]); } }

                var scan = next_i;
                var nest: i64 = 1;
                var else_start: i64 = -1;
                var body_end = end;
                var end_after = end;
                while scan + 1 < end && nest > 0 {
                    if tpl[scan] == 123 && tpl[scan + 1] == 37 {
                        let sc = mj_find_close(tpl, scan + 2, end, 37, 125);
                        if sc >= 0 {
                            var sa = scan + 2; var sb = sc;
                            if sa < sb && tpl[sa] == 45 { sa = sa + 1; }
                            if sb > sa && tpl[sb - 1] == 45 { sb = sb - 1; }
                            var ssp: i64[2] = [0, 0];
                            mj_trim(tpl, sa, sb, ssp);
                            if mj_starts_with(tpl, ssp[0], ssp[1], "for ") { nest = nest + 1; }
                            else if mj_starts_with(tpl, ssp[0], ssp[1], "endfor") {
                                nest = nest - 1;
                                if nest == 0 {
                                    if else_start < 0 { body_end = scan; }
                                    end_after = sc + 2;
                                    break;
                                }
                            } else if nest == 1 && mj_starts_with(tpl, ssp[0], ssp[1], "else") {
                                body_end = scan;
                                else_start = sc + 2;
                            }
                            scan = sc + 2; continue;
                        }
                    }
                    scan = scan + 1;
                }
                let lidx = mj_lookup(ctx, tpl, lsp[0], lsp[1] - lsp[0]);
                var raw_list: u8[..1024] = [];
                if lidx >= 0 {
                    for k in 0..ctx.vars[lidx].val.len { if raw_list.len < 1024 { raw_list.push(ctx.vars[lidx].val[k]); } }
                }
                var item_a: i64[..64] = [];
                var item_b: i64[..64] = [];
                var lp: i64 = 0;
                while lp < raw_list.len && item_a.len < 64 {
                    var le = lp;
                    while le < raw_list.len && raw_list[le] != 44 && raw_list[le] != 10 { le = le + 1; }
                    var isp: i64[2] = [0, 0];
                    mj_trim(raw_list, lp, le, isp);
                    if isp[1] > isp[0] { item_a.push(isp[0]); item_b.push(isp[1]); }
                    lp = le + 1;
                }
                if item_a.len == 0 {
                    if else_start >= 0 && scan > else_start {
                        mj_render_range(env, tpl, else_start, scan, ctx, depth + 1, out);
                    }
                } else {
                    ctx.set_int("loop.length", item_a.len);
                    for ii in 0..item_a.len {
                        var iv: u8[..256] = [];
                        for k in item_a[ii]..item_b[ii] { if iv.len < 256 { iv.push(raw_list[k]); } }
                        ctx.set(var_name, iv);
                        ctx.set_int("loop.index0", ii);
                        ctx.set_int("loop.index", ii + 1);
                        ctx.set("loop.first", if ii == 0 { "true" } else { "false" });
                        ctx.set("loop.last", if ii + 1 == item_a.len { "true" } else { "false" });
                        mj_render_range(env, tpl, next_i, body_end, ctx, depth + 1, out);
                    }
                }
                i = end_after;
            } else {
                i = next_i;
            }
        } else {
            out.push(tpl[i]);
            i = i + 1;
        }
    }
}

// Render a named template from `MjEnv` (supports `{% extends %}`, `{% block %}`, `{% include %}`).
fn render(env: const MjEnv&, name: const u8[:], ctx: MjCtx&, out: u8[>..]&) -> bool {
    out.resize(0, 0);
    let tidx = mj_find_template(env, name, 0, name.len);
    if tidx < 0 { return false; }
    var merged: u8[>..] = [];
    mj_resolve_extends(env, env.templates[tidx].src, merged);
    mj_render_range(env, merged, 0, merged.len, ctx, 0, out);
    return true;
}

// Render an inline template string directly (without registering in an environment).
fn mj_render_str(tpl: const u8[:], ctx: MjCtx&, out: u8[>..]&) {
    var empty_env = MjEnv { templates: [] };
    mj_render_range(empty_env, tpl, 0, tpl.len, ctx, 0, out);
}
