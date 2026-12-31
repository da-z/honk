// honk: Todo REST API + Inertia.js + Vue 3 Single-Binary Example.
//
// Zero npm / zero bundler required:
//   - First browser visit `GET /` renders the MiniJinja `app.html` shell with Vue 3
//     hydrated from AnTT-escaped `<div id="app" data-page="{{ page }}"></div>`.
//   - Inertia navigations (`X-Inertia: true`) return pure JSON page objects + 303 redirects
//     on PATCH/DELETE + 409 Conflict on asset-version mismatch.
//   - Standard JSON REST API lives under `/api/todos` with CORS enabled.
//
// Run:
//   GOOSE_CC=clang goose build --simd native examples/todo_inertia.goose -o /tmp/honk_todo
//   /tmp/honk_todo   # open http://127.0.0.1:8091/

import std;
import honk from "..";

struct Todo {
    id: i64,
    title: u8[..128],
    done: bool,
}

root struct TodoStore {
    next_id: i64,
    items: Todo[>..],
}

fn todo_add(st: TodoStore&, title: const u8[:]) -> i64 {
    if title.len == 0 { return -1; }
    let id = st.next_id;
    st.next_id = st.next_id + 1;
    var t: u8[..128] = [];
    for i in 0..title.len { if t.len < 128 { t.push(title[i]); } }
    st.items.push(Todo { id: id, title: t, done: false });
    return id;
}

fn todo_toggle(st: TodoStore&, id: i64) -> bool {
    for i in 0..st.items.len {
        if st.items[i].id == id {
            st.items[i].done = !st.items[i].done;
            return true;
        }
    }
    return false;
}

fn todo_delete(st: TodoStore&, id: i64) -> bool {
    for i in 0..st.items.len {
        if st.items[i].id == id {
            for j in i..(st.items.len - 1) { st.items[j] = st.items[j + 1]; }
            st.items.resize(st.items.len - 1, Todo { id: 0, title: [], done: false });
            return true;
        }
    }
    return false;
}

fn todo_serialize_list(st: const TodoStore&, out: u8[>..]&) {
    out.resize(0, 0);
    out.push(91); // '['
    for i in 0..st.items.len {
        if i > 0 { out.push(44); }
        var row: u8[>..] = [];
        format(row, "{\"id\":", st.items[i].id, ",\"title\":");
        inertia_push_json_str(row, st.items[i].title);
        format(row, ",\"done\":", if st.items[i].done { "true" } else { "false" }, "}");
        for k in 0..row.len { out.push(row[k]); }
    }
    out.push(93); // ']'
}

// Extract `"title":"..."` from a JSON body, or fall back to raw trimmed body text.
fn extract_title(body: const u8[:], out: u8[>..]&) {
    out.resize(0, 0);
    let key = "\"title\"";
    var kpos: i64 = -1;
    if body.len >= key.len {
        for i in 0..(body.len - key.len + 1) {
            var ok = true;
            for j in 0..key.len { if body[i + j] != key[j] { ok = false; break; } }
            if ok { kpos = i + key.len; break; }
        }
    }
    if kpos >= 0 {
        var i = kpos;
        while i < body.len && body[i] != 34 { i = i + 1; }
        if i < body.len && body[i] == 34 {
            i = i + 1;
            while i < body.len && body[i] != 34 && out.len < 128 {
                if body[i] == 92 && i + 1 < body.len { i = i + 1; }
                out.push(body[i]);
                i = i + 1;
            }
            return;
        }
    }
    for i in 0..body.len {
        if body[i] >= 32 && out.len < 128 { out.push(body[i]); }
    }
}

fn handle(cx: Cx&, env: const MjEnv&, store: TodoStore&) {
    cx.security_headers() { cx =>
        cx.wrap_cors("*") { cx =>
            cx.wrap_inertia("todo-v1") { cx =>
                cx.routes() { cx =>
                    // --- Inertia.js Vue 3 App Routes ---
                    cx.get("/") {
                        var list_json: u8[>..] = [];
                        todo_serialize_list(store, list_json);
                        var props: u8[>..] = [];
                        format(props, "{\"todos\":", list_json, "}");
                        cx.inertia_render(env, "app.html", "Todos/Index", props);
                    };
                    cx.post("/todos") {
                        var title: u8[>..] = [];
                        extract_title(cx.ctx.body, title);
                        if todo_add(store, title) < 0 { cx.bad_request("Title required"); }
                        else { cx.inertia_redirect("/"); }
                    };
                    cx.patch("/todos/:id/toggle") {
                        let id = cx.param_i64("id", -1);
                        if !todo_toggle(store, id) { cx.fail(404, "Todo not found"); }
                        else { cx.inertia_redirect("/"); }
                    };
                    cx.delete("/todos/:id") {
                        let id = cx.param_i64("id", -1);
                        if !todo_delete(store, id) { cx.fail(404, "Todo not found"); }
                        else { cx.inertia_redirect("/"); }
                    };

                    // --- JSON REST API (`/api/todos`) ---
                    cx.scope("/api") {
                        cx.get("/todos") {
                            var list_json: u8[>..] = [];
                            todo_serialize_list(store, list_json);
                            cx.json(200, list_json);
                        };
                        cx.post("/todos") {
                            var title: u8[>..] = [];
                            extract_title(cx.ctx.body, title);
                            let id = todo_add(store, title);
                            if id < 0 {
                                cx.bad_request("Title required");
                            } else {
                                var resp: u8[>..] = [];
                                format(resp, "{\"id\":", id, "}");
                                cx.created(resp);
                            }
                        };
                        cx.patch("/todos/:id/toggle") {
                            let id = cx.param_i64("id", -1);
                            if !todo_toggle(store, id) { cx.fail(404, "Todo not found"); }
                            else {
                                var list_json: u8[>..] = [];
                                todo_serialize_list(store, list_json);
                                cx.json(200, list_json);
                            }
                        };
                        cx.delete("/todos/:id") {
                            let id = cx.param_i64("id", -1);
                            if !todo_delete(store, id) { cx.fail(404, "Todo not found"); }
                            else { cx.no_content(); }
                        };
                    };
                };
            };
        };
    };
}

fn main() {
    var store = TodoStore { next_id: 1, items: [] };
    let _ = todo_add(store, "Verify 22 zero-axiom AnTT proofs");
    let _ = todo_add(store, "Ship honk REST + Inertia Vue 3");

    var tpl: u8[>..] = [];
    format(tpl,
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>honk Todo (Inertia + Vue 3)</title>",
        "<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:40px auto;padding:0 16px}",
        "form{display:flex;gap:8px;margin-bottom:16px}input{flex:1;padding:8px}li{display:flex;gap:8px;align-items:center;padding:6px 0}",
        ".done{text-decoration:line-through;opacity:.6}</style></head><body>",
        "<div id=\"app\" data-page=\"{{ page }}\"></div>",
        "<script type=\"module\">",
        "import { createApp, ref } from 'https://unpkg.com/vue@3/dist/vue.esm-browser.prod.js';",
        "const el = document.getElementById('app');",
        "const page = ref(JSON.parse(el.dataset.page));",
        "async function visit(url, method='GET', body=null) {",
        "  const res = await fetch(url, { method, headers: { 'X-Inertia': 'true', 'X-Inertia-Version': page.value.version, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : null });",
        "  if (res.status === 409) { window.location.href = res.headers.get('X-Inertia-Location') || '/'; return; }",
        "  if (res.ok) page.value = await res.json();",
        "}",
        "createApp({ setup() {",
        "  const title = ref('');",
        "  const add = async () => { if (!title.value.trim()) return; await visit('/todos', 'POST', { title: title.value }); title.value = ''; };",
        "  const toggle = (id) => visit('/todos/' + id + '/toggle', 'PATCH');",
        "  const remove = (id) => visit('/todos/' + id, 'DELETE');",
        "  return { page, title, add, toggle, remove };",
        "}, template: `<h1>honk Todo (Inertia + Vue 3)</h1>",
        "<form @submit.prevent=\"add\"><input v-model=\"title\" placeholder=\"Add a todo...\"/><button>Add</button></form>",
        "<ul><li v-for=\"t in page.props.todos\" :key=\"t.id\">",
        "<input type=\"checkbox\" :checked=\"t.done\" @change=\"toggle(t.id)\"/>",
        "<span :class=\"{ done: t.done }\" style=\"flex:1\" v-text=\"t.title\"></span>",
        "<button @click=\"remove(t.id)\">x</button></li></ul>` }).mount(el);",
        "</script></body></html>"
    );
    var env = MjEnv { templates: [] };
    env.add_template("app.html", tpl);

    print("honk Todo REST + Inertia Vue 3 listening on http://127.0.0.1:8091");
    serve(Config { port: 8091, security_headers: true, .. }) { cx =>
        handle(cx, env, store);
    };
}
