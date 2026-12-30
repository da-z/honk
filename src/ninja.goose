// honk: Ninja Template Engine (Jinja2-inspired, Pure Goose, AnTT-verified HTML XSS auto-escaping).
//
// Supports:
//   - `{{ name }}`               : variable interpolation with AnTT-guarded HTML escaping
//   - `{{ name | safe }}`        : raw unescaped HTML
//   - `{{ name | upper }}` / `{{ name | lower }}` : case filters
//   - `{% if key %} ... {% else %} ... {% endif %}` : truthy/non-empty conditionals
//   - `{% for item in list %} ... {% endfor %}`     : loop over comma- or newline-separated items
//   - `{# comment #}`            : template comments

import std;
import honk_core from "../core";

struct NinjaVar {
    key: u8[..64],
    val: u8[..512],
}

root struct NinjaCtx {
    vars: NinjaVar[>..],
}

fn ninja_new(nc: NinjaCtx&) {
    nc.vars.resize(0, NinjaVar { key: [], val: [] });
}

fn ninja_eq(a: const u8[:], a0: i64, alen: i64, b: const u8[:], b0: i64, blen: i64) -> bool {
    if alen != blen { return false; }
    for i in 0..alen {
        if a[a0 + i] != b[b0 + i] { return false; }
    }
    return true;
}

fn ninja_set(nc: NinjaCtx&, key: const u8[:], val: const u8[:]) {
    for i in 0..nc.vars.len {
        if ninja_eq(nc.vars[i].key, 0, nc.vars[i].key.len, key, 0, key.len) {
            nc.vars[i].val.resize(0, 0);
            for j in 0..val.len { if nc.vars[i].val.len < 512 { nc.vars[i].val.push(val[j]); } }
            return;
        }
    }
    var k: u8[..64] = [];
    for j in 0..key.len { if k.len < 64 { k.push(key[j]); } }
    var v: u8[..512] = [];
    for j in 0..val.len { if v.len < 512 { v.push(val[j]); } }
    nc.vars.push(NinjaVar { key: k, val: v });
}

fn ninja_lookup(nc: const NinjaCtx&, key: const u8[:], k0: i64, klen: i64) -> i64 {
    for i in 0..nc.vars.len {
        if ninja_eq(nc.vars[i].key, 0, nc.vars[i].key.len, key, k0, klen) {
            return i;
        }
    }
    return -1;
}

// AnTT-verified HTML auto-escaping: every raw emitted byte is proved safe by `honk_html_raw_safe`.
fn ninja_html_escape(out: u8[>..]&, s: const u8[:], filter: i64) {
    for i in 0..s.len {
        var b = s[i];
        if filter == 2 && b >= 97 && b <= 122 { b = b - 32; }      // upper
        else if filter == 3 && b >= 65 && b <= 90 { b = b + 32; }  // lower
        if filter == 1 {
            out.push(b); // | safe
        } else if honk_html_raw_safe(b) {
            out.push(b);
        } else if b == 38 { format(out, "&amp;"); }
        else if b == 60 { format(out, "&lt;"); }
        else if b == 62 { format(out, "&gt;"); }
        else if b == 34 { format(out, "&quot;"); }
        else if b == 39 { format(out, "&#39;"); }
    }
}

fn ninja_trim(s: const u8[:], a_in: i64, b_in: i64, out_span: i64[:]) {
    var a = a_in;
    var b = b_in;
    while a < b && (s[a] == 32 || s[a] == 9 || s[a] == 10 || s[a] == 13) { a = a + 1; }
    while b > a && (s[b - 1] == 32 || s[b - 1] == 9 || s[b - 1] == 10 || s[b - 1] == 13) { b = b - 1; }
    out_span[0] = a;
    out_span[1] = b;
}

fn ninja_find_close(tpl: const u8[:], start: i64, end: i64, c0: u8, c1: u8) -> i64 {
    var i = start;
    while i + 1 < end {
        if tpl[i] == c0 && tpl[i + 1] == c1 { return i; }
        i = i + 1;
    }
    return -1;
}

fn ninja_starts_kw(tpl: const u8[:], a: i64, b: i64, kw: const u8[:]) -> bool {
    if b - a < kw.len { return false; }
    for i in 0..kw.len {
        if tpl[a + i] != kw[i] { return false; }
    }
    return b - a == kw.len || tpl[a + kw.len] == 32 || tpl[a + kw.len] == 9;
}

fn ninja_is_truthy(nc: const NinjaCtx&, key: const u8[:], k0: i64, klen: i64) -> bool {
    let idx = ninja_lookup(nc, key, k0, klen);
    if idx < 0 { return false; }
    let v = nc.vars[idx].val;
    if v.len == 0 { return false; }
    if ninja_eq(v, 0, v.len, "0", 0, 1) || ninja_eq(v, 0, v.len, "false", 0, 5) { return false; }
    return true;
}

recursive fn ninja_render_span(tpl: const u8[:], t0: i64, t1: i64, nc: NinjaCtx&, out: u8[>..]&, rec_depth: i64) {
    if rec_depth > 16 { return; }
    var p = t0;
    var sp: i64[2] = [0, 0];
    while p < t1 {
        if p + 1 < t1 && tpl[p] == 123 && tpl[p + 1] == 35 { // {# comment #}
            let cl = ninja_find_close(tpl, p + 2, t1, 35, 125);
            if cl < 0 { break; }
            p = cl + 2;
            continue;
        }
        if p + 1 < t1 && tpl[p] == 123 && tpl[p + 1] == 123 { // {{ expr }}
            let cl = ninja_find_close(tpl, p + 2, t1, 125, 125);
            if cl < 0 { out.push(tpl[p]); p = p + 1; continue; }
            // Check for optional `| filter`
            var bar: i64 = -1;
            for bi in (p + 2)..cl { if tpl[bi] == 124 { bar = bi; break; } }
            var filter: i64 = 0; // 0=escape, 1=safe, 2=upper, 3=lower
            let name_end = if bar >= 0 { bar } else { cl };
            if bar >= 0 {
                ninja_trim(tpl, bar + 1, cl, sp);
                if ninja_eq(tpl, sp[0], sp[1] - sp[0], "safe", 0, 4) { filter = 1; }
                else if ninja_eq(tpl, sp[0], sp[1] - sp[0], "upper", 0, 5) { filter = 2; }
                else if ninja_eq(tpl, sp[0], sp[1] - sp[0], "lower", 0, 5) { filter = 3; }
            }
            ninja_trim(tpl, p + 2, name_end, sp);
            let vi = ninja_lookup(nc, tpl, sp[0], sp[1] - sp[0]);
            if vi >= 0 {
                ninja_html_escape(out, nc.vars[vi].val, filter);
            }
            p = cl + 2;
            continue;
        }
        if p + 1 < t1 && tpl[p] == 123 && tpl[p + 1] == 37 { // {% tag %}
            let cl = ninja_find_close(tpl, p + 2, t1, 37, 125);
            if cl < 0 { out.push(tpl[p]); p = p + 1; continue; }
            ninja_trim(tpl, p + 2, cl, sp);
            let ka = sp[0]; let kb = sp[1];
            if ninja_starts_kw(tpl, ka, kb, "if") {
                ninja_trim(tpl, ka + 2, kb, sp);
                let cond = ninja_is_truthy(nc, tpl, sp[0], sp[1] - sp[0]);
                // Locate matching {% else %} (optional) and {% endif %}
                var depth: i64 = 1;
                var scan = cl + 2;
                var else_open: i64 = -1;
                var else_close: i64 = -1;
                var end_open: i64 = -1;
                var end_close: i64 = -1;
                while scan + 1 < t1 && depth > 0 {
                    if tpl[scan] == 123 && tpl[scan + 1] == 37 {
                        let c2 = ninja_find_close(tpl, scan + 2, t1, 37, 125);
                        if c2 < 0 { break; }
                        ninja_trim(tpl, scan + 2, c2, sp);
                        if ninja_starts_kw(tpl, sp[0], sp[1], "if") { depth = depth + 1; }
                        else if ninja_starts_kw(tpl, sp[0], sp[1], "endif") {
                            depth = depth - 1;
                            if depth == 0 { end_open = scan; end_close = c2 + 2; break; }
                        } else if depth == 1 && ninja_starts_kw(tpl, sp[0], sp[1], "else") {
                            else_open = scan; else_close = c2 + 2;
                        }
                        scan = c2 + 2;
                    } else {
                        scan = scan + 1;
                    }
                }
                if end_open < 0 { p = cl + 2; continue; }
                if cond {
                    let b_end = if else_open >= 0 { else_open } else { end_open };
                    ninja_render_span(tpl, cl + 2, b_end, nc, out, rec_depth + 1);
                } else if else_close >= 0 {
                    ninja_render_span(tpl, else_close, end_open, nc, out, rec_depth + 1);
                }
                p = end_close;
                continue;
            }
            if ninja_starts_kw(tpl, ka, kb, "for") {
                // {% for var in list_var %} ... {% endfor %}
                ninja_trim(tpl, ka + 3, kb, sp);
                let fa = sp[0]; let fb = sp[1];
                var in_pos: i64 = -1;
                var fi = fa;
                while fi + 4 <= fb {
                    if tpl[fi] == 32 && tpl[fi + 1] == 105 && tpl[fi + 2] == 110 && tpl[fi + 3] == 32 {
                        in_pos = fi; break;
                    }
                    fi = fi + 1;
                }
                // Find matching {% endfor %}
                var depth: i64 = 1;
                var scan = cl + 2;
                var end_open: i64 = -1;
                var end_close: i64 = -1;
                while scan + 1 < t1 && depth > 0 {
                    if tpl[scan] == 123 && tpl[scan + 1] == 37 {
                        let c2 = ninja_find_close(tpl, scan + 2, t1, 37, 125);
                        if c2 < 0 { break; }
                        ninja_trim(tpl, scan + 2, c2, sp);
                        if ninja_starts_kw(tpl, sp[0], sp[1], "for") { depth = depth + 1; }
                        else if ninja_starts_kw(tpl, sp[0], sp[1], "endfor") {
                            depth = depth - 1;
                            if depth == 0 { end_open = scan; end_close = c2 + 2; break; }
                        }
                        scan = c2 + 2;
                    } else {
                        scan = scan + 1;
                    }
                }
                if in_pos >= 0 && end_open >= 0 {
                    ninja_trim(tpl, fa, in_pos, sp);
                    let v0 = sp[0]; let v1 = sp[1];
                    ninja_trim(tpl, in_pos + 4, fb, sp);
                    let li = ninja_lookup(nc, tpl, sp[0], sp[1] - sp[0]);
                    if li >= 0 {
                        var list_copy: u8[..512] = [];
                        for ci in 0..nc.vars[li].val.len { if list_copy.len < 512 { list_copy.push(nc.vars[li].val[ci]); } }
                        var vname: u8[..64] = [];
                        for ci in v0..v1 { if vname.len < 64 { vname.push(tpl[ci]); } }
                        var ip: i64 = 0;
                        while ip < list_copy.len {
                            var ie = ip;
                            while ie < list_copy.len && list_copy[ie] != 44 && list_copy[ie] != 10 { ie = ie + 1; }
                            ninja_trim(list_copy, ip, ie, sp);
                            if sp[1] > sp[0] {
                                ninja_set(nc, vname, list_copy[sp[0]..sp[1]]);
                                ninja_render_span(tpl, cl + 2, end_open, nc, out, rec_depth + 1);
                            }
                            ip = ie + 1;
                        }
                    }
                }
                p = if end_close >= 0 { end_close } else { cl + 2 };
                continue;
            }
            p = cl + 2;
            continue;
        }
        out.push(tpl[p]);
        p = p + 1;
    }
}

fn ninja_render(tpl: const u8[:], nc: NinjaCtx&, out: u8[>..]&) {
    out.resize(0, 0);
    ninja_render_span(tpl, 0, tpl.len, nc, out, 0);
}
