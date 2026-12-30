# honk

An **AnTT-verified** HTTP/1.1, compressed Radix Trie router, TLS 1.3 record/crypto core, and stackless coroutine web framework written in pure [Goose](https://github.com/aardappel/goose).

## Highlights

- **Zero-axiom AnTT-verified core (`core/honk_core.goose` + `core/proofs/Lib.antt`):**
  16 formally verified contracts (`antt-core: verify.seal proved`, `axioms: 0`, `externs: 0`, `spec warnings: 0`, `"check-non-vacuity": true`):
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
  13. `honk_html_raw_safe` — Jinja template XSS auto-escaping certificate (mechanically excludes raw `&`, `<`, `>`, `"`, `'`)
  14. `honk_mlkem_coeff_ok` — FIPS 203 §7.2 ML-KEM-768/1024 encapsulation key modulus certificate (`0 <= c < 3329`)
  15. `honk_pq_share_ok` — TLS 1.3 key-share length certificate (`SecP384r1MLKEM1024` `1665 B`, `MLKEM1024` `1568 B`, `X25519MLKEM768` `1216 B`, `secp384r1` `97 B`, `X25519` `32 B`)
  16. `honk_tls_hash_len` — RFC 8446 cipher-suite transcript digest length certificate (`0x1302 -> 48 B` SHA-384, `0x1301/0x1303 -> 32 B` SHA-256)
- **Idiomatic Fluent Router & Batteries-Included Features:**
  - **Zero-overhead `<F>` trailing-block router (`honk.goose`):** `serve(Config { port: 8080, .. }) { cx => ... }`, `serve_tls(...)`, `cx.routes() { cx => ... }`, `cx.scope("/api") { ... }`, `cx.get/post/put/delete/patch(pat) { ... }`, `cx.security_headers() { cx => ... }`, `cx.param`, `cx.query`, `cx.text`, `cx.json`, `cx.html`, `cx.render`, `cx.send_static`, `cx.sse_start`/`sse_data`/`sse_done`.
  - **Static File Serving (`static_fs.goose`):** Two-layer path-traversal prevention (AnTT-proved byte allowlist + segment check AND OS `realpath()` prefix jail + `O_NOFOLLOW`) with automatic MIME types.
  - **Pure-Goose MiniJinja (Jinja2) Template Engine (`minijinja.goose`):** `MjEnv`/`MjCtx` supporting `{% extends %}` / `{% block %}` inheritance, `{% include %}` (with AnTT path-traversal guard), `{% if / elif / else %}`, `{% for %}` with `loop.index`/`index0`/`first`/`last`/`length`, `{% set %}`, `{# comments #}`, `{%- ... -%}` whitespace control, chained filters (`upper`, `lower`, `trim`, `title`, `capitalize`, `length`, `reverse`, `default("...")`, `safe`, `escape`), and AnTT-verified HTML XSS auto-escaping (`honk_html_raw_safe`).
- **Compressed Radix Trie Router (`radix.goose`):**
  Flat L1-resident node arena + contiguous edge pool + 128-entry ASCII first-byte jump table, supporting static segments, `:param`, and `*catchall` wildcards with **zero heap allocations on lookup**.
- **Stackless Coroutine Scheduler (`honk.goose` + `honk_net.h`):**
  Uses Goose `coro fn`, `yield`/`resume`, and `slot_pool` over non-blocking POSIX `poll()` to multiplex up to 64 concurrent connections on a single thread, with clean route registration, automatic `OPTIONS -> 204`, `404`, `405`, idle timeouts, and chunked SSE streaming with client-disconnect detection.
- **Full Pure-Goose CNSA 2.0 & Post-Quantum Crypto Suite (zero OpenSSL / zero liboqs / zero C crypto FFI):**
  - **Key Exchange (negotiated in preference order):**
    - `SecP384r1MLKEM1024` (`0x11ed`, CNSA 2.0 + P-384 hybrid) & `MLKEM1024` (`0x0202`, pure FIPS 203 Category 5)
    - `X25519MLKEM768` (`0x11ec`, FIPS 203 ML-KEM-768 + X25519 hybrid)
    - `secp384r1` (`0x0018`, CNSA 1.0 P-384 ECDHE in `p384.goose`) & `X25519` (`0x001d`, RFC 7748 fallback in `x25519.goose`)
    - Full FIPS 202 Keccak-f[1600] / SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 + Fujisaki-Okamoto implicit rejection + AnTT-guarded FIPS 203 §7.2 modulus checks (`mlkem768.goose`).
  - **CNSA 2.0 AEAD & Hash:** `TLS_AES_256_GCM_SHA384` (`0x1302`, preferred; FIPS 197 AES-256-GCM in `aes_gcm.goose` + FIPS 180-4 SHA-384 / HMAC-SHA384 / HKDF-SHA384 in `sha384.goose`), plus `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) and `TLS_AES_128_GCM_SHA256` (`0x1301`).
  - **Certificate Signatures & CSPRNG:**
    - **ML-DSA-87 (`0x0906`)** — FIPS 204 Category 5 / CNSA 2.0 post-quantum digital signatures (`mldsa87.goose`, PKCS#8 OID `2.16.840.1.101.3.4.3.19`)
    - **ECDSA P-384 with SHA-384 (`0x0503`)** — FIPS 186-5 / CNSA 1.0 NIST interim (`p384.goose`, Let's Encrypt P-384 certs, OID `1.3.132.0.34`)
    - **Ed25519 (`0x0807`)** — RFC 8032 legacy fallback (`ed25519.goose`, OID `1.3.101.112`)
    - Linux `getrandom(2)` OS CSPRNG (`honk_net_rand`).
- **Live RFC 8446 TLS 1.3 HTTPS Server (`pem.goose`, `tls13_srv.goose`):**
  Drop-in `serve_tls(Config { port: 443, .. }, fullchain_pem, privkey_pem) { cx => ... }` auto-detecting ML-DSA-87, ECDSA P-384, and Ed25519 keys, verified live against **OpenSSL 4.1.1**.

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

## Install & Quick Start

Use `honk` directly as a Goose package (zero submodules, zero vendoring):

```goose
import honk from "da-z/honk@v0.2.0";

fn main() {
    serve(Config { port: 8080, .. }) { cx =>
        cx.routes() { cx =>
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
```

## Build, Verify & Benchmark

```bash
# 1. Verify all 16 zero-axiom AnTT contracts with non-vacuity witnesses
./upstream/goose-antt/bin/goose-antt verify core --no-cache --core
./upstream/goose-antt/bin/goose-antt audit core

# 2. Run the Radix Trie router benchmark
GOOSE_CC=clang goose build --simd native bench/bench_radix.goose -o /tmp/honk_bench_radix
/tmp/honk_bench_radix

# 3. Run the FIPS 180-4 / RFC 8439 / RFC 8446 TLS 1.3 self-test
GOOSE_CC=clang goose build --simd native examples/test_tls13.goose -o /tmp/honk_test_tls13
/tmp/honk_test_tls13

# 4. Run the Express-style REST + Jinja Templates + AnTT-Safe Static server
GOOSE_CC=clang goose build --simd native examples/express_rest.goose -o /tmp/honk_express
/tmp/honk_express

# 5. Run the LIVE pure-Goose TLS 1.3 HTTPS server (Let's Encrypt fullchain.pem + privkey.pem)
GOOSE_CC=clang goose build --simd native examples/https_server.goose -o /tmp/honk_https
/tmp/honk_https /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem
```

## License

Apache-2.0
