// honk: Optional Inertia.js (v1/v2) Protocol Helpers in Pure Goose.
//
// Builds RFC 8259-escaped Inertia page objects (`{"component","props","url","version"}`)
// and parses `X-Inertia-Partial-Data` comma-separated prop lists with zero external deps.

fn inertia_push_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push(34); // '"'
    for i in 0..s.len {
        let c = s[i];
        if c == 34 { out.push(92); out.push(34); }       // \"
        else if c == 92 { out.push(92); out.push(92); }  // \\
        else if c == 10 { out.push(92); out.push(110); } // \n
        else if c == 13 { out.push(92); out.push(114); } // \r
        else if c == 9  { out.push(92); out.push(116); } // \t
        else if c >= 32 { out.push(c); }
    }
    out.push(34); // '"'
}

fn inertia_push_raw(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len { out.push(s[i]); }
}

fn inertia_build_page_json(
    component: const u8[:],
    props_json: const u8[:],
    url: const u8[:],
    version: const u8[:],
    out: u8[>..]&
) {
    out.resize(0, 0);
    inertia_push_raw(out, "{\"component\":");
    inertia_push_json_str(out, component);
    inertia_push_raw(out, ",\"props\":");
    if props_json.len > 0 { inertia_push_raw(out, props_json); }
    else { inertia_push_raw(out, "{}"); }
    inertia_push_raw(out, ",\"url\":");
    inertia_push_json_str(out, url);
    inertia_push_raw(out, ",\"version\":");
    inertia_push_json_str(out, version);
    out.push(125); // '}'
}

// Check if `prop` is listed in a comma-separated `X-Inertia-Partial-Data` header value.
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
