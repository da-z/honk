// honk: Sluurp-Inspired AnTT-Verified Identifier Validator & Parameterized Filter Compiler.
//
// Zero SQL injection by construction:
//   - Every identifier is checked by AnTT-verified `honk_ident_first_safe` (`[a-z_]`) and
//     `honk_ident_byte_safe` (`[a-z0-9_]`), PLUS matched against the caller's column allowlist.
//   - Filter expressions like `status = "open" && priority >= 2 || active = true` are lexed
//     and compiled into parameterized SQL (`status = ? AND priority >= ? OR active = ?`) with
//     all values bound separately in `params_out` (never interpolated).

import core.honk_core;

const FLT_VAL_STR: i32  = 1;
const FLT_VAL_INT: i32  = 2;
const FLT_VAL_BOOL: i32 = 3;

struct HonkFilterParam {
    kind: i32,
    val: u8[..128],
}

fn honk_ident_valid(s: const u8[:]) -> bool {
    if s.len <= 0 || s.len > 64 { return false; }
    if !honk_ident_first_safe(s[0]) { return false; }
    for i in 1..s.len {
        if !honk_ident_byte_safe(s[i]) { return false; }
    }
    return true;
}

fn flt_push(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len { out.push(s[i]); }
}

fn flt_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len { if a[i] != b[i] { return false; } }
    return true;
}

fn flt_col_allowed(col: const u8[:], allowed: const u8[:][:]) -> bool {
    if !honk_ident_valid(col) { return false; }
    for i in 0..allowed.len {
        if flt_eq(col, allowed[i]) { return true; }
    }
    return false;
}

// Compile Sluurp-style filter expression into parameterized SQL + bound values.
// Grammar: clause (( '&&' | '||' ) clause)*
//   clause := ident op literal
//   op     := '=' | '!=' | '<' | '<=' | '>' | '>='
//   literal := '"' ... '"' | ['-'] digit+ | 'true' | 'false'
fn honk_filter_compile(
    expr: const u8[:],
    allowed_cols: const u8[:][:],
    sql_out: u8[>..]&,
    params_out: HonkFilterParam[>..]&
) -> bool {
    sql_out.resize(0, 0);
    params_out.resize(0, HonkFilterParam { kind: 0, val: [] });
    if expr.len == 0 || expr.len > 2048 { return false; }

    var i: i64 = 0;
    var n_clauses: i64 = 0;
    loop {
        while i < expr.len && (expr[i] == 32 || expr[i] == 9) { i = i + 1; }
        if i >= expr.len { return false; }

        // 1. Parse column identifier
        let c_start = i;
        while i < expr.len && honk_ident_byte_safe(expr[i]) { i = i + 1; }
        if i == c_start || !flt_col_allowed(expr[c_start..i], allowed_cols) { return false; }
        let col_slice = expr[c_start..i];

        while i < expr.len && (expr[i] == 32 || expr[i] == 9) { i = i + 1; }
        if i >= expr.len { return false; }

        // 2. Parse operator: =, !=, <=, >=, <, >
        var op_id: i32 = 0; // 1:=, 2:!=, 3:<, 4:<=, 5:>, 6:>=
        if expr[i] == 61 { // '='
            op_id = 1; i = i + 1;
            if i < expr.len && expr[i] == 61 { i = i + 1; } // also accept '=='
        } else if expr[i] == 33 && i + 1 < expr.len && expr[i + 1] == 61 { // '!='
            op_id = 2; i = i + 2;
        } else if expr[i] == 60 { // '<' or '<='
            if i + 1 < expr.len && expr[i + 1] == 61 { op_id = 4; i = i + 2; }
            else { op_id = 3; i = i + 1; }
        } else if expr[i] == 62 { // '>' or '>='
            if i + 1 < expr.len && expr[i + 1] == 61 { op_id = 6; i = i + 2; }
            else { op_id = 5; i = i + 1; }
        } else {
            return false;
        }

        while i < expr.len && (expr[i] == 32 || expr[i] == 9) { i = i + 1; }
        if i >= expr.len { return false; }

        // 3. Parse literal value (string, int, or bool)
        var p = HonkFilterParam { kind: 0, val: [] };
        if expr[i] == 34 { // '"' string literal
            i = i + 1;
            p.kind = FLT_VAL_STR;
            var closed = false;
            while i < expr.len {
                if expr[i] == 34 { closed = true; i = i + 1; break; }
                if expr[i] == 92 && i + 1 < expr.len { // escape \" or \\
                    i = i + 1;
                }
                if p.val.len >= 128 { return false; }
                p.val.push(expr[i]);
                i = i + 1;
            }
            if !closed { return false; }
        } else if (expr[i] >= 48 && expr[i] <= 57) || (expr[i] == 45 && i + 1 < expr.len && expr[i + 1] >= 48 && expr[i + 1] <= 57) {
            p.kind = FLT_VAL_INT;
            if expr[i] == 45 { p.val.push(45); i = i + 1; }
            var digits: i64 = 0;
            while i < expr.len && expr[i] >= 48 && expr[i] <= 57 {
                if p.val.len >= 32 { return false; }
                p.val.push(expr[i]);
                digits = digits + 1;
                i = i + 1;
            }
            if digits == 0 { return false; }
        } else if i + 4 <= expr.len && flt_eq(expr[i .. i + 4], "true") {
            p.kind = FLT_VAL_BOOL;
            p.val.push(49); // "1"
            i = i + 4;
        } else if i + 5 <= expr.len && flt_eq(expr[i .. i + 5], "false") {
            p.kind = FLT_VAL_BOOL;
            p.val.push(48); // "0"
            i = i + 5;
        } else {
            return false;
        }

        // Emit parameterized SQL fragment: `<col> <op> ?`
        flt_push(sql_out, col_slice);
        if op_id == 1 { flt_push(sql_out, " = ?"); }
        else if op_id == 2 { flt_push(sql_out, " != ?"); }
        else if op_id == 3 { flt_push(sql_out, " < ?"); }
        else if op_id == 4 { flt_push(sql_out, " <= ?"); }
        else if op_id == 5 { flt_push(sql_out, " > ?"); }
        else { flt_push(sql_out, " >= ?"); }
        params_out.push(p);
        n_clauses = n_clauses + 1;
        if n_clauses > 32 { return false; }

        while i < expr.len && (expr[i] == 32 || expr[i] == 9) { i = i + 1; }
        if i >= expr.len { break; }

        // 4. Parse combinator: '&&' or '||'
        if i + 2 <= expr.len && expr[i] == 38 && expr[i + 1] == 38 {
            flt_push(sql_out, " AND ");
            i = i + 2;
        } else if i + 2 <= expr.len && expr[i] == 124 && expr[i + 1] == 124 {
            flt_push(sql_out, " OR ");
            i = i + 2;
        } else {
            return false;
        }
    }
    return n_clauses > 0;
}
