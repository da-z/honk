# honk

> [!WARNING]
> **Experimental project:** `honk` is under active development. APIs, file layouts, CLI flags, and behavior may change without notice. It is not intended for production use.

An AnTT-verified HTTP/1.1 web framework, compressed Radix Trie router, and RFC 8446 TLS 1.3 server with post-quantum cryptography, written in pure [Goose](https://github.com/aardappel/goose). Its security-critical framing, routing, path-safety, escaping, and cryptographic invariants are proved in [AnTT](https://github.com/anthropics/rattle) with zero axioms.

## Quick start

Import `honk` directly as a Goose package with no submodules or vendoring:

```goose
import honk from "da-z/honk@v0.4.0";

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

For native pure-Goose TLS 1.3 HTTPS, swap `serve` for `serve_tls`:

```goose
serve_tls(Config { port: 443, .. }, fullchain_pem, privkey_pem) { cx =>
    cx.routes() { cx =>
        cx.get("/") { cx.text(200, "Hello over TLS 1.3"); };
    };
};
```

`serve_tls` auto-detects ML-DSA-87, ECDSA P-384, and Ed25519 keys from standard PEM files.

## Features

### Routing, middleware, and extractors

`honk.goose` uses Ring- and Compojure-inspired trailing-block middleware with zero generic-dispatch overhead:

- **Routing:** `serve`, `serve_tls`, `cx.routes()`, `cx.scope("/api")`, `cx.get`, `cx.post`, `cx.put`, `cx.delete`, `cx.patch`, `cx.any`, and `cx.not_found()`.
- **Middleware:** `cx.wrap_cors("*")`, `cx.wrap_logger()`, `cx.security_headers()`, `cx.wrap_bearer_hs384`, `cx.wrap_bearer_hs256`, and `cx.wrap_inertia(version)`.
- **Zero-allocation extractors and responses (CRLF-injection safe):** `cx.header`, `cx.cookie`, `cx.param`, `cx.param_i64`, `cx.query`, `cx.query_i64`, `cx.set_header`, `cx.set_cookie`, `cx.redirect`, `cx.created`, `cx.bad_request`, `cx.unauthorized`, `cx.text`, `cx.json`, `cx.html`, `cx.render`, `cx.send_static`, and chunked SSE (`cx.sse_start`, `cx.sse_data`, `cx.sse_done`).
- **Compressed Radix Trie (`radix.goose`):** Flat L1-resident node arena, contiguous edge pool, and 128-entry ASCII first-byte jump table supporting static segments, `:param`, and `*catchall` wildcards with zero heap allocations on lookup.

### Templates, static files, Inertia.js, JWT, and query filters

`minijinja.goose` implements a pure-Goose Jinja2 template engine (`MjEnv`, `MjCtx`) with `{% extends %}` and `{% block %}` inheritance, `{% include %}` guarded by AnTT path-traversal checks, `{% if / elif / else %}`, `{% for %}` (`loop.index`, `index0`, `first`, `last`, `length`), `{% set %}`, `{# comments #}`, and `{%- ... -%}` whitespace control. It supports chained filters (`upper`, `lower`, `trim`, `title`, `capitalize`, `length`, `reverse`, `default("...")`, `safe`, `escape`) and AnTT-verified HTML XSS auto-escaping (`honk_html_raw_safe`).

`static_fs.goose` serves static assets with automatic MIME types and two-layer path-traversal prevention. Requests pass an AnTT-proved byte allowlist and segment check before OS `realpath()` or `_fullpath` prefix jailing rejects symlinks and junctions.

`inertia.goose` adds optional Inertia.js v1/v2/v3 middleware (`cx.wrap_inertia`, `cx.inertia_render`, `cx.inertia_render_v3`, `cx.inertia_redirect`, `cx.inertia_location`, `cx.inertia_wants_prop`, `cx.inertia_wants_reset`, `cx.inertia_skip_once_prop`, `cx.inertia_scroll_prepend`, `cx.inertia_error_bag`, `cx.inertia_is_prefetch`) for React, Vue, and Svelte single-page apps. It handles first-visit MiniJinja HTML with v3 `<script data-page="app" type="application/json">` tags (`\u003c`/`\u003e`/`\u0026` XSS escaping) or legacy `data-page` attributes, `X-Inertia: true` JSON navigation, top-level `flash`, `clearHistory`, `encryptHistory`, `preserveFragment`, `deferredProps`, `mergeProps`, `prependProps`, `deepMergeProps`, `matchPropsOn`, `onceProps`, `scrollProps`, `X-Inertia-Partial-Data` and `X-Inertia-Partial-Except`, `X-Inertia-Reset`, `X-Inertia-Except-Once-Props`, `409 Conflict` asset-version reloads (with `//` open-redirect normalization), and `303` PUT/PATCH/DELETE redirects.

`crypto/jwt.goose` provides constant-time `HS384` and `HS256` JWT signing and verification with strict algorithm pinning. `filter.goose` adds Sluurp-inspired AnTT-verified identifier validation and parameterized filter compilation, turning expressions like `status = "open" && priority >= 2` into `status = ? AND priority >= ?` with bound parameters.

### Portable multi-core event loop

`honk.goose` and `honk_net.h` run shared-nothing `thread_fn` workers with zero locks and zero shared mutable globals over `epoll` (Linux), `kqueue` (macOS and FreeBSD), and `WSAPoll` (Windows) with `SO_REUSEPORT`. The event loop supports pipelined HTTP/1.1 keep-alive, RFC 9112 §6.3 smuggling guards, automatic `OPTIONS -> 204`, `404`, and `405` responses, and chunked SSE streaming. Per-worker scratch buffers require `0 B` per idle keep-alive connection, holding peak RSS to `3.15 MB` at `4,096` concurrent connections.

### Pure-Goose TLS 1.3 and post-quantum cryptography

The `crypto/` suite implements CNSA 2.0 and post-quantum TLS 1.3 entirely in Goose (`crypto/pem.goose` for PEM/PKCS#8 parsing and `crypto/tls13_srv.goose` for the RFC 8446 server handshake and record layer) with no OpenSSL, liboqs, or C crypto FFI. Key exchange is negotiated in preference order, verified live against OpenSSL 4.1.1, and stress-tested with more than 47,000 adversarial and randomized fuzz cases (`bench/fuzz_crypto.goose`).

| Layer | Supported algorithms and implementation details |
| --- | --- |
| Key exchange | `SecP384r1MLKEM1024` (`0x11ed`, CNSA 2.0 + P-384 hybrid), `MLKEM1024` (`0x0202`, FIPS 203 Category 5), `X25519MLKEM768` (`0x11ec`, ML-KEM-768 + X25519 hybrid), `secp384r1` (`0x0018`, CNSA 1.0 P-384 ECDHE in `crypto/p384.goose`), and `X25519` (`0x001d`, RFC 7748 fallback in `crypto/x25519.goose` with all-zero low-order point rejection). |
| ML-KEM internals | Implements FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256 in `crypto/mlkem768.goose`. Uses constant-time Barrett reduction and multiply-shift `Compress_d` (KyberSlash-safe), Fujisaki-Okamoto implicit rejection, and AnTT-guarded FIPS 203 §7.2 modulus checks. |
| AEAD and hashing | `TLS_AES_256_GCM_SHA384` (`0x1302`, preferred; FIPS 197 AES-256-GCM in `crypto/aes_gcm.goose` and FIPS 180-4 SHA-384 / HMAC-SHA384 / HKDF-SHA384 in `crypto/sha384.goose`), `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), and `TLS_AES_128_GCM_SHA256` (`0x1301`). |
| Certificate signatures | **ML-DSA-87 (`0x0906`)** FIPS 204 Category 5 / CNSA 2.0 (`crypto/mldsa87.goose`, PKCS#8 OID `2.16.840.1.101.3.4.3.19`), **ECDSA P-384 with SHA-384 (`0x0503`)** FIPS 186-5 / CNSA 1.0 NIST interim and Let's Encrypt P-384 (`crypto/p384.goose`, OID `1.3.132.0.34`), and **Ed25519 (`0x0807`)** RFC 8032 legacy fallback (`crypto/ed25519.goose`, OID `1.3.101.112`). |
| OS CSPRNG | `getrandom(2)` (Linux), `arc4random_buf` (macOS and FreeBSD), `BCryptGenRandom` (Windows). |

## Benchmarks

### Radix Trie router vs Go `httprouter`

Measured head-to-head on the exact same 73 GitHub REST API v3 routes (static, 1–3 `:param` segments, and `*catchall` wildcard) on an AMD Ryzen 7 9800X3D (Linux x86_64). All 73 routes compress into `163` nodes and `844` edge bytes (14 L1 cache lines).

| Benchmark | `httprouter` v1.3.0 (Go 1.27.5) | `honk` Radix Trie (Pure Goose) | Speedup |
| --- | ---: | ---: | ---: |
| Static (`/search/repositories`) | `12.48 ns/op` (`0 B`, `0` allocs) | **`9.34 ns/op`** (`107.1 M/s`, `0 B`, `0` allocs) | **`1.34×`** |
| 1-param (`/users/octocat/followers`) | `33.60 ns/op` (`64 B`, `1` alloc) | **`20.81 ns/op`** (`48.0 M/s`, `0 B`, `0` allocs) | **`1.61×`** |
| 2-param (`/repos/da-z/honk/issues`) | `37.35 ns/op` (`96 B`, `1` alloc) | **`17.13 ns/op`** (`58.4 M/s`, `0 B`, `0` allocs) | **`2.18×`** |
| 3-param (`/repos/da-z/honk/pulls/42/files`) | `45.09 ns/op` (`96 B`, `1` alloc) | **`27.64 ns/op`** (`36.2 M/s`, `0 B`, `0` allocs) | **`1.63×`** |
| Wildcard (`/files/css/app/main.css`) | `24.30 ns/op` (`32 B`, `1` alloc) | **`7.94 ns/op`** (`125.9 M/s`, `0 B`, `0` allocs) | **`3.06×`** |

### HTTP/1.1 server vs Go `net/http`

Measured on an AMD Ryzen 7 9800X3D with the server pinned to cores `0–3` and an 8-thread `epoll` load generator on cores `4–15`. Both full RFC 9112 §6.3 header validation and AnTT-verified framing were enabled, with zero errors across more than 170M requests.

| Workload | Go `net/http` (Go 1.27, 4 workers) | `honk` (4 `thread_fn` workers, `epoll`) | Speedup / savings |
| --- | ---: | ---: | ---: |
| Plaintext (`c=256`, `p=16`) | `0.81 M req/s` | **`18.52 M req/s`** | **`22.9×` faster** |
| Plaintext (`c=1,024`, `p=16`) | `0.87 M req/s` | **`17.38 M req/s`** | **`20.0×` faster** |
| Plaintext (`c=4,096`, `p=16`) | `0.82 M req/s` | **`16.86 M req/s`** | **`20.5×` faster** |
| JSON (`c=256`, `p=1`) | `655 K req/s` | **`1.71 M req/s`** | **`2.61×` faster** |
| JSON (`c=1,024`, `p=1`) | `688 K req/s` | **`1.75 M req/s`** | **`2.55×` faster** |
| `:param` route (`/users/42`, `c=256`, `p=1`) | `654 K req/s` | **`1.65 M req/s`** | **`2.53×` faster** |
| Peak RSS (`VmHWM`) at `4,096` conns | `150.1 MB` | **`3.15 MB`** | **`47.7×` less RAM** |

On pipelined `/plaintext` (`p=16`), Go `net/http` handles one request per goroutine and calls `write()` after every response (16 syscalls per batch), whereas `honk` drains all 16 pipelined requests from one `recv()` into a single coalesced `send()` syscall (similar to `gnet`, `fasthttp`, and `goose-http`). On unpipelined `/json` (`p=1`), both servers perform one `recv()` and one `send()` per request; `honk`'s `2.55–2.61×` speedup comes from zero heap allocations, no GC, 32-byte POD connection slots, and no per-connection goroutine stacks. Go `net/http` also emits a `Date:` header automatically (`115 B` plaintext response vs `78 B` in `honk`).

## Formal verification

[`core/honk_core.goose`](core/honk_core.goose) and [`core/proofs/Lib.antt`](core/proofs/Lib.antt) verify **22 zero-axiom AnTT contracts** in `antt-core` (`verify.seal proved`) with zero externs, zero spec warnings, and mechanical non-vacuity checks enabled (`"check-non-vacuity": true`).

<details>
<summary>All 22 verified AnTT contracts</summary>

| # | Contract | Proved property |
| ---: | --- | --- |
| 1 | `honk_http_frame_ok` | HTTP/1.1 framing and `Content-Length` bounds (zero OOB / request-smuggling guard) |
| 2 | `honk_cl_step_ok` | Overflow-safe line-anchored `Content-Length:` decimal digit guard |
| 3 | `honk_utf8_lead_need` | Exact UTF-8 codepoint byte length in `[1, 4]` (ASCII `< 128 -> 1`) |
| 4 | `honk_radix_lcp_ok` | Radix Trie longest-common-prefix edge-split bounds certificate |
| 5 | `honk_tls_record_ok` | RFC 8446 §5.1 TLS 1.3 record framing and `16,640 B` ciphertext limit |
| 6 | `honk_tls_state_step` | RFC 8446 §A.2 server state machine (no AppData before `CONNECTED`; Alert transitions to `CLOSED`) |
| 7 | `honk_tls_nonce_ok` | RFC 8446 §5.3 AEAD nonce sequence monotonicity and non-wrap |
| 8 | `honk_ct_eq_ok` | Constant-time 16/32-byte MAC and signature verification soundness |
| 9 | `honk_x25519_clamp_ok` | RFC 7748 §5 and RFC 8032 scalar clamping bounds certificate |
| 10 | `honk_hkdf_len_ok` | RFC 5869 §2.3 HKDF-Expand output length non-wrap guard (`1 <= out_len <= 8160`) |
| 11 | `honk_path_byte_safe` | Static file path allowlist `[0-9A-Za-z._/-]` (excludes NUL, `%`, `\`, control bytes) |
| 12 | `honk_path_seg_safe` | Path-traversal segment certificate (excludes empty, `.`, and `..` segments) |
| 13 | `honk_html_raw_safe` | MiniJinja HTML XSS auto-escaping certificate (excludes raw `&`, `<`, `>`, `"`, `'`) |
| 14 | `honk_mlkem_coeff_ok` | FIPS 203 §7.2 ML-KEM-768/1024 encapsulation key modulus (`0 <= c < 3329`) |
| 15 | `honk_pq_share_ok` | Exact TLS 1.3 group-to-length binding (`SecP384r1MLKEM1024` `1665 B`, `MLKEM1024` `1568 B`, `X25519MLKEM768` `1216 B`, `secp384r1` `97 B`, `X25519` `32 B`) |
| 16 | `honk_tls_hash_len` | RFC 8446 cipher-suite transcript digest length (`0x1302 -> 48 B` SHA-384, `0x1301/0x1303 -> 32 B` SHA-256) |
| 17 | `honk_mldsa_hint_ok` | FIPS 204 Algorithm 21 ML-DSA-87 `HintBitUnpack` monotonicity and `<= 75` (`omega`) bound |
| 18 | `honk_mldsa_z_ok` | FIPS 204 ML-DSA-87 signature infinity-norm bound (`0 <= |z| < 524168`) |
| 19 | `honk_p384_point_ok` | NIST P-384 uncompressed SEC1 point header (`tag == 0x04 && len == 97`) |
| 20 | `honk_tls_sig_alg_ok` | TLS 1.3 `CertificateVerify` signature allowlist (ML-DSA-87, ECDSA P-384-SHA384, Ed25519; excludes SHA-1, PKCS#1 v1.5, and P-256) |
| 21 | `honk_ident_first_safe` | Identifier first-byte allowlist `[a-z_]` (excludes NUL, quotes, `;`, `-`) |
| 22 | `honk_ident_byte_safe` | Identifier body-byte allowlist `[a-z0-9_]` (excludes NUL, quotes, `;`, `-`) |

</details>

## Tests, benchmarks, and examples

Formal verification commands require [da-z/goose-antt](https://github.com/da-z/goose-antt) cloned into `upstream/goose-antt/` (or pointed to via `GOOSE_ANTT=/path/to/goose-antt`). `./tests/run_tests.sh` runs the proof check automatically when `goose-antt` is present and skips it otherwise.

```bash
# 1. Run the full test suite (AnTT proofs, unit tests, crypto KATs, 47K+ fuzzer, live HTTP/1.1)
./tests/run_tests.sh

# 2. Verify all 22 zero-axiom AnTT contracts with non-vacuity witnesses
"${GOOSE_ANTT:-./upstream/goose-antt/bin/goose-antt}" verify core --no-cache --core
"${GOOSE_ANTT:-./upstream/goose-antt/bin/goose-antt}" audit core

# 3. Run the Radix Trie router benchmark and 47,000+ crypto/parser fuzzer
GOOSE_CC=clang goose build --simd native bench/bench_radix.goose -o /tmp/honk_bench_radix && /tmp/honk_bench_radix
GOOSE_CC=clang goose build --simd native bench/fuzz_crypto.goose -o /tmp/honk_fuzz_crypto && /tmp/honk_fuzz_crypto

# 4. Run the FIPS 180-4 / RFC 8439 / RFC 8446 TLS 1.3 self-test
GOOSE_CC=clang goose build --simd native examples/test_tls13.goose -o /tmp/honk_test_tls13
/tmp/honk_test_tls13

# 5. Run the REST + MiniJinja templates + AnTT-safe static server example
GOOSE_CC=clang goose build --simd native examples/express_rest.goose -o /tmp/honk_express
/tmp/honk_express

# 6. Run the Todo REST API + Inertia.js + Vue 3 single-binary example (http://127.0.0.1:8091/)
GOOSE_CC=clang goose build --simd native examples/todo_inertia.goose -o /tmp/honk_todo
/tmp/honk_todo

# 7. Run the live pure-Goose TLS 1.3 HTTPS server (Let's Encrypt fullchain.pem + privkey.pem)
GOOSE_CC=clang goose build --simd native examples/https_server.goose -o /tmp/honk_https
/tmp/honk_https /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem
```

## Ecosystem

- **[da-z/goose-antt](https://github.com/da-z/goose-antt):** Formal verification bridge and pure-Goose GPU shader compiler.
- **[da-z/goose-gpu](https://github.com/da-z/goose-gpu):** Headless Vulkan 1.4 and Apple Silicon Metal GPU compute runtime.
- **[da-z/goose-tensor](https://github.com/da-z/goose-tensor):** Dual-target Vulkan 1.4 and Apple Silicon Metal tensor and cooperative-matrix GEMM library.
- **[da-z/llama.goose](https://github.com/da-z/llama.goose):** AnTT-verified pure-Goose LLM inference engine (uses `honk` for its OpenAI-compatible HTTP/SSE server).
- **[da-z/goose-antt-examples](https://github.com/da-z/goose-antt-examples):** 51 verified scientific and ML examples and CPU/GPU benchmarks.

## License

Apache-2.0
