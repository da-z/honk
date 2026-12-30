// honk unit tests: Pure-Goose MiniJinja Template Engine & AnTT XSS Auto-Escaping.

import std;
import honk from "..";

fn str_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len { if a[i] != b[i] { return false; } }
    return true;
}

fn check(cond: bool, name: const u8[:], fails: i64&) {
    if !cond {
        var msg: u8[>..] = [];
        format(msg, "FAIL: ", name);
        print(msg);
        fails = fails + 1;
    }
}

fn main() {
    var fails: i64 = 0;
    var env = MjEnv { templates: [] };
    var out: u8[>..] = [];

    // 1. XSS auto-escaping (AnTT `honk_html_raw_safe`) & `| safe`
    env.add_template("xss.html", "<p>{{ msg }}</p><p>{{ msg | safe }}</p>");
    var ctx = MjCtx { vars: [] };
    ctx.set("msg", "<script>alert(\"x\" & 'y')</script>");
    check(env.render("xss.html", ctx, out), "render xss.html", fails);
    check(str_eq(out, "<p>&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;</p><p><script>alert(\"x\" & 'y')</script></p>"), "xss escape & safe", fails);

    // 2. Chained filters: trim, upper, lower, capitalize, reverse, length, default
    env.add_template("filters.html", "{{ s | trim | upper }}|{{ s | trim | lower }}|{{ w | capitalize }}|{{ w | reverse }}|{{ w | length }}|{{ missing | default(\"fallback\") }}");
    var fctx = MjCtx { vars: [] };
    fctx.set("s", "  Hello  ");
    fctx.set("w", "honk");
    check(env.render("filters.html", fctx, out), "render filters.html", fails);
    check(str_eq(out, "HELLO|hello|Honk|knoh|4|fallback"), "chained filters output", fails);

    // 3. Control flow: if / elif / else, for + loop metadata, set, comments
    env.add_template("ctrl.html", "{# ignored #}{% set tag = \"ok\" %}{% if a %}A{% elif b %}B{% else %}C{% endif %}:{% for x in items %}{{ loop.index }}.{{ x }}{% if not loop.last %},{% endif %}{% endfor %}:{{ tag }}");
    var cctx = MjCtx { vars: [] };
    cctx.set("a", "");
    cctx.set("b", "true");
    cctx.set("items", "one\ntwo\nthree");
    check(env.render("ctrl.html", cctx, out), "render ctrl.html", fails);
    check(str_eq(out, "B:1.one,2.two,3.three:ok"), "if/elif/for/set/comment output", fails);

    // 4. Template inheritance: {% extends %} + {% block %}
    env.add_template("base.html", "<html><title>{% block title %}Default{% endblock %}</title><body>{% block body %}{% endblock %}</body></html>");
    env.add_template("child.html", "{% extends \"base.html\" %}{% block title %}Honk{% endblock %}{% block body %}Hi {{ user }}{% endblock %}");
    var ictx = MjCtx { vars: [] };
    ictx.set("user", "Ada");
    check(env.render("child.html", ictx, out), "render child.html", fails);
    check(str_eq(out, "<html><title>Honk</title><body>Hi Ada</body></html>"), "extends/block inheritance", fails);

    // 5. {% include %} + path traversal rejection
    env.add_template("part.html", "[PART:{{ v }}]");
    env.add_template("inc.html", "A{% include \"part.html\" %}B");
    env.add_template("bad_inc.html", "{% include \"../etc/passwd\" %}");
    var pctx = MjCtx { vars: [] };
    pctx.set("v", "7");
    check(env.render("inc.html", pctx, out) && str_eq(out, "A[PART:7]B"), "safe include", fails);
    let _ = env.render("bad_inc.html", pctx, out);
    check(out.len == 0, "traversal include blocked", fails);

    // 6. Missing template returns false
    check(!env.render("does_not_exist.html", pctx, out), "missing template returns false", fails);

    assert(fails == 0);
    print("test_minijinja: ALL 11 CHECKS PASSED!");
}
