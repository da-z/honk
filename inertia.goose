// honk: Optional Inertia.js (v1/v2/v3) Protocol Helpers in Pure Goose.
//
// Builds RFC 8259 + HTML-script-safe Inertia v3 page objects (`component`, `props`, `url`,
// `version`, top-level `flash`, `clearHistory`, `encryptHistory`, `preserveFragment`,
// `deferredProps`, `mergeProps`, `prependProps`, `deepMergeProps`, `matchPropsOn`,
// `onceProps`, `scrollProps`), renders v3 `<script data-page="app" type="application/json">`
// bootstrap tags with `\u003c`/`\u003e`/`\u0026` XSS escaping, and parses comma-separated
// Inertia request headers (`X-Inertia-Partial-Data`, `X-Inertia-Partial-Except`,
// `X-Inertia-Reset`, `X-Inertia-Except-Once-Props`) with zero external dependencies.

root struct InertiaV3Opts {
    flash_json: u8[>..],
    clear_history: bool,
    encrypt_history: bool,
    preserve_fragment: bool,
    deferred_props_json: u8[>..],
    merge_props_json: u8[>..],
    prepend_props_json: u8[>..],
    deep_merge_props_json: u8[>..],
    match_props_on_json: u8[>..],
    once_props_json: u8[>..],
    scroll_props_json: u8[>..],
}

fn inertia_v3_opts_reset(opts: InertiaV3Opts&) {
    opts.flash_json.resize(0, 0);
    opts.clear_history = false;
    opts.encrypt_history = false;
    opts.preserve_fragment = false;
    opts.deferred_props_json.resize(0, 0);
    opts.merge_props_json.resize(0, 0);
    opts.prepend_props_json.resize(0, 0);
    opts.deep_merge_props_json.resize(0, 0);
    opts.match_props_on_json.resize(0, 0);
    opts.once_props_json.resize(0, 0);
    opts.scroll_props_json.resize(0, 0);
}

fn inertia_push_raw(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len { out.push(s[i]); }
}

fn inertia_push_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push(34); // '"'
    for i in 0..s.len {
        let c = s[i];
        if c == 34 { out.push(92); out.push(34); }            // \"
        else if c == 92 { out.push(92); out.push(92); }       // \\
        else if c == 10 { out.push(92); out.push(110); }      // \n
        else if c == 13 { out.push(92); out.push(114); }      // \r
        else if c == 9  { out.push(92); out.push(116); }      // \t
        else if c == 60 { inertia_push_raw(out, "\\u003c"); } // '<' (blocks </script> breakout)
        else if c == 62 { inertia_push_raw(out, "\\u003e"); } // '>'
        else if c == 38 { inertia_push_raw(out, "\\u0026"); } // '&'
        else if c >= 32 { out.push(c); }
    }
    out.push(34); // '"'
}

// Escape `<`, `>`, and `&` inside pre-serialized JSON so embedding inside
// `<script data-page="app" type="application/json">...</script>` cannot break out of the tag.
fn inertia_escape_script_json(raw_json: const u8[:], out: u8[>..]&) {
    out.resize(0, 0);
    for i in 0..raw_json.len {
        let c = raw_json[i];
        if c == 60 { inertia_push_raw(out, "\\u003c"); }
        else if c == 62 { inertia_push_raw(out, "\\u003e"); }
        else if c == 38 { inertia_push_raw(out, "\\u0026"); }
        else { out.push(c); }
    }
}

// Build an Inertia.js v3 `<script data-page="app" type="application/json">...</script>` tag.
fn inertia_script_tag(page_json: const u8[:], app_id: const u8[:], out: u8[>..]&) {
    out.resize(0, 0);
    var safe_json: u8[>..] = [];
    inertia_escape_script_json(page_json, safe_json);
    inertia_push_raw(out, "<script data-page=\"");
    if app_id.len > 0 { inertia_push_raw(out, app_id); }
    else { inertia_push_raw(out, "app"); }
    inertia_push_raw(out, "\" type=\"application/json\">");
    inertia_push_raw(out, safe_json);
    inertia_push_raw(out, "</script>");
}

// Collapse leading repeated `/` on relative paths so `//evil.com` cannot become a protocol-relative redirect.
fn inertia_safe_url(url: const u8[:], out: u8[>..]&) {
    out.resize(0, 0);
    var i: i64 = 0;
    if url.len >= 2 && url[0] == 47 && url[1] == 47 {
        while i < url.len && url[i] == 47 { i = i + 1; }
        out.push(47);
    }
    while i < url.len {
        out.push(url[i]);
        i = i + 1;
    }
    if out.len == 0 { out.push(47); }
}

fn inertia_build_page_json_v3(
    component: const u8[:],
    props_json: const u8[:],
    url: const u8[:],
    version: const u8[:],
    opts: const InertiaV3Opts&,
    out: u8[>..]&
) {
    out.resize(0, 0);
    var safe_url: u8[>..] = [];
    inertia_safe_url(url, safe_url);
    inertia_push_raw(out, "{\"component\":");
    inertia_push_json_str(out, component);
    inertia_push_raw(out, ",\"props\":");
    if props_json.len > 0 { inertia_push_raw(out, props_json); }
    else { inertia_push_raw(out, "{}"); }
    inertia_push_raw(out, ",\"url\":");
    inertia_push_json_str(out, safe_url);
    inertia_push_raw(out, ",\"version\":");
    inertia_push_json_str(out, version);
    if opts.clear_history { inertia_push_raw(out, ",\"clearHistory\":true"); }
    if opts.encrypt_history { inertia_push_raw(out, ",\"encryptHistory\":true"); }
    if opts.preserve_fragment { inertia_push_raw(out, ",\"preserveFragment\":true"); }
    if opts.flash_json.len > 0 {
        inertia_push_raw(out, ",\"flash\":");
        inertia_push_raw(out, opts.flash_json);
    }
    if opts.deferred_props_json.len > 0 {
        inertia_push_raw(out, ",\"deferredProps\":");
        inertia_push_raw(out, opts.deferred_props_json);
    }
    if opts.merge_props_json.len > 0 {
        inertia_push_raw(out, ",\"mergeProps\":");
        inertia_push_raw(out, opts.merge_props_json);
    }
    if opts.prepend_props_json.len > 0 {
        inertia_push_raw(out, ",\"prependProps\":");
        inertia_push_raw(out, opts.prepend_props_json);
    }
    if opts.deep_merge_props_json.len > 0 {
        inertia_push_raw(out, ",\"deepMergeProps\":");
        inertia_push_raw(out, opts.deep_merge_props_json);
    }
    if opts.match_props_on_json.len > 0 {
        inertia_push_raw(out, ",\"matchPropsOn\":");
        inertia_push_raw(out, opts.match_props_on_json);
    }
    if opts.once_props_json.len > 0 {
        inertia_push_raw(out, ",\"onceProps\":");
        inertia_push_raw(out, opts.once_props_json);
    }
    if opts.scroll_props_json.len > 0 {
        inertia_push_raw(out, ",\"scrollProps\":");
        inertia_push_raw(out, opts.scroll_props_json);
    }
    out.push(125); // '}'
}

fn inertia_build_page_json(
    component: const u8[:],
    props_json: const u8[:],
    url: const u8[:],
    version: const u8[:],
    out: u8[>..]&
) {
    var opts = InertiaV3Opts {
        flash_json: [], clear_history: false, encrypt_history: false, preserve_fragment: false,
        deferred_props_json: [], merge_props_json: [], prepend_props_json: [],
        deep_merge_props_json: [], match_props_on_json: [], once_props_json: [], scroll_props_json: []
    };
    inertia_build_page_json_v3(component, props_json, url, version, opts, out);
}

// Check if `prop` is listed in a comma-separated Inertia header value.
fn inertia_csv_has(csv: const u8[:], prop: const u8[:]) -> bool {
    if prop.len == 0 { return false; }
    var i: i64 = 0;
    while i < csv.len {
        while i < csv.len && (csv[i] == 32 || csv[i] == 9 || csv[i] == 44) { i = i + 1; }
        let s = i;
        while i < csv.len && csv[i] != 44 { i = i + 1; }
        var e = i;
        while e > s && (csv[e - 1] == 32 || csv[e - 1] == 9) { e = e - 1; }
        if e - s == prop.len {
            var ok = true;
            for j in 0..prop.len { if csv[s + j] != prop[j] { ok = false; break; } }
            if ok { return true; }
        }
        i = i + 1;
    }
    return false;
}
