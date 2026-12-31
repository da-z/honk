# honk

> [!WARNING]
> **Experimental & moving target:** This project is experimental and under active development. APIs, file layouts, CLI flags, and behavior may change without notice, and it is not intended for production use yet.

An **AnTT-verified** HTTP/1.1, compressed Radix Trie router, TLS 1.3 record/crypto core, and stackless coroutine web framework written in pure [Goose](https://github.com/aardappel/goose).

## Highlights

- **Zero-axiom AnTT-verified core (`core/honk_core.goose` + `core/proofs/Lib.antt`):**
  22 formally verified contracts (`antt-core: verify.seal proved`, `axioms: 0`, `externs: 0`, `spec warnings: 0`, `"check-non-vacuity": true`):
  1. `honk_http_frame_ok` — HTTP/1.1 framing + `Content-Length` bounds (zero OOB / request-smuggling guard)
  2. `honk_cl_step_ok` — Overflow-safe line-anchored `Content-Length:` decimal digit guard
  3. `honk_utf8_lead_need` — Exact UTF-8 codepoint byte length in `[1, 4]` (ASCII `< 128 -> 1`)
  4. `honk_radix_lcp_ok` — Radix Trie longest-common-prefix edge-split bounds certificate
  5. `honk_tls_record_ok` — RFC 8446 §5.1 TLS 1.3 record framing & `16,640 B` ciphertext limit
  6. `honk_tls_state_step` — RFC 8446 §A.2 server state machine (proves **no AppData before `CONNECTED`** and **Alert -> `CLOSED`**)
  7. `honk_tls_nonce_ok` — RFC 8446 §5.3 AEAD nonce sequence monotonicity & non-wrap
  8. `honk_ct_eq_ok` — Constant-time 16/32-byte MAC & signature verification soundness
  9. `honk_x25519_clamp_ok` — RFC 7748 §5 / RFC 8032 scalar clamping bounds certificate
  10. `honk_hkdf_len_ok` — RFC 5869 §2.3 HKDF-Expand output length non-wrap guard (`1 <= out_len <= 8160`)
  11. `honk_path_byte_safe` — Static file path allowlist `[0-9A-Za-z._/-]` (mechanically excludes NUL, `%`, `\`, control chars)
  12. `honk_path_seg_safe` — Path-traversal segment certificate (mechanically excludes empty, `.`, and `..` segments)
  13. `honk_html_raw_safe` — MiniJinja template XSS auto-escaping certificate (mechanically excludes raw `&`, `<`, `>`, `"`, `'`)
  14. `honk_mlkem_coeff_ok` — FIPS 203 §7.2 ML-KEM-768/1024 encapsulation key modulus certificate (`0 <= c < 3329`)
  15. `honk_pq_share_ok` — Exact TLS 1.3 group-to-length binding certificate (`SecP384r1MLKEM1024` `1665 B`, `MLKEM1024` `1568 B`, `X25519MLKEM768` `1216 B`, `secp384r1` `97 B`, `X25519` `32 B`)
  16. `honk_tls_hash_len` — RFC 8446 cipher-suite transcript digest length certificate (`0x1302 -> 48 B` SHA-384, `0x1301/0x1303 -> 32 B` SHA-256)
  17. `honk_mldsa_hint_ok` — FIPS 204 Algorithm 21 ML-DSA-87 `HintBitUnpack` monotonicity & `<= 75` (`omega`) certificate
  18. `honk_mldsa_z_ok` — FIPS 204 ML-DSA-87 signature infinity-norm certificate (`0 <= |z| < 524168`)
  19. `honk_p384_point_ok` — NIST P-384 uncompressed SEC1 point header certificate (`tag == 0x04 && len == 97`)
  20. `honk_tls_sig_alg_ok` — TLS 1.3 `CertificateVerify` signature allowlist (ML-DSA-87, ECDSA P-384-SHA384, Ed25519; mechanically excludes SHA-1 / PKCS#1 v1.5 / P-256)
  21. `honk_ident_first_safe` — Identifier first-byte allowlist `[a-z_]` (mechanically excludes NUL, quotes, `;`, `-`)
  22. `honk_ident_byte_safe` — Identifier body-byte allowlist `[a-z0-9_]` (mechanically excludes NUL, quotes, `;`, `-`)
- **Idiomatic Ring & Compojure-Inspired Fluent Router (`honk.goose`):**
  - **Zero-overhead `<F>` trailing-block routing & middleware:** `serve(Config { port: 8080, .. }) { cx => ... }`, `serve_tls(...)`, `cx.wrap_cors("*") { cx => ... }`, `cx.wrap_logger() { cx => ... }`, `cx.security_headers() { cx => ... }`, `cx.routes() { cx => ... }`, `cx.scope("/api") { ... }`, `cx.get/post/put/delete/patch/any(pat) { ... }`, `cx.not_found() { ... }`.
  - **Headers, cookies, redirects & typed extractors (0 heap allocs, CRLF-injection safe):** `cx.header`, `cx.cookie`, `cx.set_header`, `cx.set_cookie`, `cx.redirect`, `cx.created`, `cx.bad_request`, `cx.unauthorized`, `cx.param`, `cx.param_i64`, `cx.query`, `cx.query_i64`, `cx.text`, `cx.json`, `cx.html`, `cx.render`, `cx.send_static`, `cx.sse_start`/`sse_data`/`sse_done`.
  - **Static File Serving (`static_fs.goose`):** Two-layer path-traversal prevention (AnTT-proved byte allowlist + segment check AND OS `realpath()`/`_fullpath` prefix jail + symlink/junction rejection) with automatic MIME types.
  - **Pure-Goose JWT & Safe Query Filters (`crypto/jwt.goose`, `filter.goose`):** Constant-time `HS384`/`HS256` JWT sign & verify with strict algorithm pinning (`cx.wrap_bearer_hs384` / `cx.wrap_bearer_hs256`), plus Sluurp-inspired AnTT-verified identifier validation and parameterized filter compilation (`status = "open" && priority >= 2` -> `status = ? AND priority >= ?` with bound parameters).
  - **Optional Inertia.js Middleware (`inertia.goose`):** Full Inertia.js v1/v2 protocol (`cx.wrap_inertia(version)`, `cx.inertia_render`, `cx.inertia_redirect`, `cx.inertia_wants_prop`) for React/Vue/Svelte SPAs — first-visit MiniJinja HTML with AnTT-escaped `data-page`, `X-Inertia: true` JSON navigation, `409 Conflict` asset-version reloads, `303` PUT/PATCH/DELETE redirects, and partial reloads.
  - **Pure-Goose MiniJinja (Jinja2) Template Engine (`minijinja.goose`):** `MjEnv`/`MjCtx` supporting `{% extends %}` / `{% block %}` inheritance, `{% include %}` (with AnTT path-traversal guard), `{% if / elif / else %}`, `{% for %}` with `loop.index`/`index0`/`first`/`last`/`length`, `{% set %}`, `{# comments #}`, `{%- ... -%}` whitespace control, chained filters (`upper`, `lower`, `trim`, `title`, `capitalize`, `length`, `reverse`, `default("...")`, `safe`, `escape`), and AnTT-verified HTML XSS auto-escaping (`honk_html_raw_safe`).
- **Compressed Radix Trie Router (`radix.goose`):**
  Flat L1-resident node arena + contiguous edge pool + 128-entry ASCII first-byte jump table, supporting static segments, `:param`, and `*catchall` wildcards with **zero heap allocations on lookup**.
- **Portable High-Concurrency Event Loop (`honk.goose` + `honk_net.h`):**
  Shared-nothing multi-core `thread_fn` workers (zero locks, zero shared mutable globals) over portable **`epoll` (Linux) / `kqueue` (macOS & FreeBSD) / `WSAPoll` (Windows)** + `SO_REUSEPORT`, with pipelined HTTP/1.1 keep-alive, RFC 9112 §6.3 smuggling guards, zero-alloc per-worker scratch buffers (0 B per idle keep-alive connection -> **3.15 MB Peak RSS at 4,096 concurrent connections**), automatic `OPTIONS -> 204`, `404`, `405`, and chunked SSE streaming.
- **Full Pure-Goose CNSA 2.0 & Post-Quantum Crypto Suite (`crypto/`, zero OpenSSL / zero liboqs / zero C crypto FFI):**
  - **Key Exchange (negotiated in preference order):**
    - `SecP384r1MLKEM1024` (`0x11ed`, CNSA 2.0 + P-384 hybrid) & `MLKEM1024` (`0x0202`, pure FIPS 203 Category 5)
    - `X25519MLKEM768` (`0x11ec`, FIPS 203 ML-KEM-768 + X25519 hybrid)
    - `secp384r1` (`0x0018`, CNSA 1.0 P-384 ECDHE in `crypto/p384.goose`) & `X25519` (`0x001d`, RFC 7748 fallback in `crypto/x25519.goose`, with all-zero low-order point rejection)
    - Full FIPS 202 Keccak-f[1600] / SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 + constant-time Barrett reduction & multiply-shift `Compress_d` (KyberSlash-safe) + Fujisaki-Okamoto implicit rejection + AnTT-guarded FIPS 203 §7.2 modulus checks (`crypto/mlkem768.goose`).
  - **CNSA 2.0 AEAD & Hash:** `TLS_AES_256_GCM_SHA384` (`0x1302`, preferred; FIPS 197 AES-256-GCM in `crypto/aes_gcm.goose` + FIPS 180-4 SHA-384 / HMAC-SHA384 / HKDF-SHA384 in `crypto/sha384.goose`), plus `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) and `TLS_AES_128_GCM_SHA256` (`0x1301`).
  - **Certificate Signatures & CSPRNG:**
    - **ML-DSA-87 (`0x0906`)** — FIPS 204 Category 5 / CNSA 2.0 post-quantum digital signatures (`crypto/mldsa87.goose`, PKCS#8 OID `2.16.840.1.101.3.4.3.19`)
    - **ECDSA P-384 with SHA-384 (`0x0503`)** — FIPS 186-5 / CNSA 1.0 NIST interim (`crypto/p384.goose`, Let's Encrypt P-384 certs, OID `1.3.132.0.34`)
    - **Ed25519 (`0x0807`)** — RFC 8032 legacy fallback (`crypto/ed25519.goose`, OID `1.3.101.112`)
    - OS CSPRNG: `getrandom(2)` (Linux), `arc4random_buf` (macOS/FreeBSD), `BCryptGenRandom` (Windows).
- **Live RFC 8446 TLS 1.3 HTTPS Server (`crypto/pem.goose`, `crypto/tls13_srv.goose`):**
  Drop-in `serve_tls(Config { port: 443, .. }, fullchain_pem, privkey_pem) { cx => ... }` auto-detecting ML-DSA-87, ECDSA P-384, and Ed25519 keys, verified live against **OpenSSL 4.1.1** and stress-tested with **47,000+ adversarial & randomized fuzz cases** (`bench/fuzz_crypto.goose`).

## Radix Trie Benchmark vs Julien Schmidt's `httprouter` (Go)

Head-to-head on the **exact same 73 GitHub REST API v3 routes** (static, 1–3 `:param`s, and `*catchall` wildcard) on AMD Ryzen 7 9800X3D (Linux x86_64):

| Benchmark | `httprouter` v1.3.0 (Go 1.27.5) | **`honk` Radix Trie (Pure Goose)** | Speedup |
|---|---:|---:|---:|
| **Static** (`/search/repositories`) | 12.48 ns/op (0 B, 0 allocs) | **9.34 ns/op** (107.1 M/s, 0 B, 0 allocs) | **1.34× faster** |
| **1-Param** (`/users/octocat/followers`) | 33.60 ns/op (64 B, 1 alloc) | **20.81 ns/op** (48.0 M/s, 0 B, 0 allocs) | **1.61× faster** |
| **2-Param** (`/repos/da-z/honk/issues`) | 37.35 ns/op (96 B, 1 alloc) | **17.13 ns/op** (58.4 M/s, 0 B, 0 allocs) | **2.18× faster** |
| **3-Param** (`/repos/da-z/honk/pulls/42/files`) | 45.09 ns/op (96 B, 1 alloc) | **27.64 ns/op** (36.2 M/s, 0 B, 0 allocs) | **1.63× faster** |
| **Wildcard** (`/files/css/app/main.css`) | 24.30 ns/op (32 B, 1 alloc) | **7.94 ns/op** (125.9 M/s, 0 B, 0 allocs) | **3.06× faster** |

All 73 routes compress into **163 nodes** and **844 edge bytes** (14 L1 cache lines).

## TechEmpower-Style HTTP/1.1 Server Benchmark (4 Workers, Bare-Metal Linux)

Measured on AMD Ryzen 7 9800X3D (server pinned to 4 cores `0-3`, 8-thread `epoll` load generator on cores `4-15`, 0 errors across 170M+ requests, with full RFC 9112 §6.3 header validation & AnTT-verified framing enabled):

| Workload | Go `net/http` (Go 1.27, 4 workers) | **`honk` (Pure Goose, 4 `thread_fn` workers, `epoll`)** | Speedup / Savings |
|---|---:|---:|---:|
| **Plaintext** (`c=256`, `p=16`) | 0.81 M req/s | **18.52 M req/s** | **22.9× faster** |
| **Plaintext** (`c=1,024`, `p=16`) | 0.87 M req/s | **17.38 M req/s** | **20.0× faster** |
| **Plaintext** (`c=4,096`, `p=16`) | 0.82 M req/s | **16.86 M req/s** | **20.5× faster** |
| **JSON** (`c=256`, `p=1`) | 655 K req/s | **1.71 M req/s** | **2.61× faster** |
| **JSON** (`c=1,024`, `p=1`) | 688 K req/s | **1.75 M req/s** | **2.55× faster** |
| **`:param` route** (`/users/42`, `c=256`, `p=1`) | 654 K req/s | **1.65 M req/s** | **2.53× faster** |
| **Peak RSS (`VmHWM`) @ 4,096 conns** | 150.1 MB | **3.15 MB** | **47.7× less RAM** |

**Why the gap is 20–23× on pipelined `/plaintext` vs 2.5–2.6× on unpipelined `/json`:**
- **Pipelining (`p=16`):** Go's standard `net/http` serves one request per goroutine and flushes (`write()` syscall) after *every* response, doing 16 syscalls per 16 pipelined requests. `honk` drains all 16 pipelined requests from one `recv()` into a single coalesced `send()` syscall (similar to `gnet` / `fasthttp` / `goose-http`).
- **Unpipelined (`p=1`):** Both servers do 1 `recv()` + 1 `send()` per request; `honk`'s **2.55–2.61×** lead comes from zero heap allocations, zero GC, 32-byte POD connection slots, and no per-connection goroutine stacks.
- **Note:** Go `net/http` automatically emits a `Date:` header (`115 B` plaintext response vs `honk`'s `78 B`).

## Install & Quick Start

Use `honk` directly as a Goose package (zero submodules, zero vendoring):

```goose
import honk from "da-z/honk@v0.3.0";

thread_fn worker(cfg: Config) {
    serve(cfg) { cx =>
        cx.routes() { cx =>
            cx.get("/plaintext") { cx.text(200, "Hello, World!"); };
            cx.get("/json")      { cx.json(200, "{\"message\":\"Hello, World!\"}"); };
            cx.get("/hello/:name") {
                var name: u8[>..] = [];
                let _ = cx.param("name", name);
                var msg: u8[>..] = [];
                format(msg, "Hello, ", name, "!");
                cx.text(200, msg);
            };
        };
    };
}

fn main() {
    let cfg = Config { port: 8080, workers: 4, .. };
    var tids: i64[>..] = [];
    for _ in 0..cfg.workers { tids.push(thread_spawn(worker, cfg)); }
    for i in 0..tids.len { let _ = thread_wait(tids[i]); }
}
```

## Build, Verify & Benchmark

```bash
# 0. Run the full test suite (AnTT proofs + unit tests + crypto KATs + 47K+ fuzzer + live HTTP/1.1)
./tests/run_tests.sh

# 1. Verify all 20 zero-axiom AnTT contracts with non-vacuity witnesses
./upstream/goose-antt/bin/goose-antt verify core --no-cache --core
./upstream/goose-antt/bin/goose-antt audit core

# 2. Run the Radix Trie router benchmark & 47,000+ adversarial crypto/parser fuzzer
GOOSE_CC=clang goose build --simd native bench/bench_radix.goose -o /tmp/honk_bench_radix && /tmp/honk_bench_radix
GOOSE_CC=clang goose build --simd native bench/fuzz_crypto.goose -o /tmp/honk_fuzz_crypto && /tmp/honk_fuzz_crypto

# 3. Run the FIPS 180-4 / RFC 8439 / RFC 8446 TLS 1.3 self-test
GOOSE_CC=clang goose build --simd native examples/test_tls13.goose -o /tmp/honk_test_tls13
/tmp/honk_test_tls13

# 4. Run the Express-style REST + MiniJinja Templates + AnTT-Safe Static server
GOOSE_CC=clang goose build --simd native examples/express_rest.goose -o /tmp/honk_express
/tmp/honk_express

# 5. Run the Todo REST API + Inertia.js + Vue 3 single-binary example (http://127.0.0.1:8091/)
GOOSE_CC=clang goose build --simd native examples/todo_inertia.goose -o /tmp/honk_todo
/tmp/honk_todo

# 5. Run the LIVE pure-Goose TLS 1.3 HTTPS server (Let's Encrypt fullchain.pem + privkey.pem)
GOOSE_CC=clang goose build --simd native examples/https_server.goose -o /tmp/honk_https
/tmp/honk_https /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem
```

## License

Apache-2.0
