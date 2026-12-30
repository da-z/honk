# honk

An **AnTT-verified** HTTP/1.1, compressed Radix Trie router, TLS 1.3 record/crypto core, and stackless coroutine web framework written in pure [Goose](https://github.com/aardappel/goose).

## Highlights

- **Zero-axiom AnTT-verified core (`core/honk_core.goose` + `core/proofs/Lib.antt`):**
  8 formally verified contracts (`antt-core --kernel proved`, `axioms: 0`, `externs: 0`, `spec warnings: 0`, `"check-non-vacuity": true`):
  1. `honk_http_frame_ok` — HTTP/1.1 framing + `Content-Length` bounds (zero OOB / request-smuggling guard)
  2. `honk_cl_step_ok` — Overflow-safe line-anchored `Content-Length:` decimal digit guard
  3. `honk_utf8_lead_need` — Exact UTF-8 codepoint byte length in `[1, 4]` (ASCII `< 128 -> 1`)
  4. `honk_radix_lcp_ok` — Radix Trie longest-common-prefix edge-split bounds certificate
  5. `honk_tls_record_ok` — RFC 8446 §5.1 TLS 1.3 record framing & `16,640 B` ciphertext limit
  6. `honk_tls_state_step` — RFC 8446 §A.2 server state machine (proves **no AppData before `CONNECTED`** and **Alert -> `CLOSED`**)
  7. `honk_tls_nonce_ok` — RFC 8446 §5.3 AEAD nonce sequence monotonicity & non-wrap
  8. `honk_ct_eq_ok` — Constant-time 16-byte MAC tag verification soundness
- **Compressed Radix Trie Router (`src/radix.goose`):**
  Flat L1-resident node arena + contiguous edge pool + 128-entry ASCII first-byte jump table, supporting static segments, `:param`, and `*catchall` wildcards with **zero heap allocations on lookup**.
- **Stackless Coroutine Scheduler (`src/honk.goose` + `src/honk_net.h`):**
  Uses Goose `coro fn`, `yield`/`resume`, and `slot_pool` over non-blocking POSIX `poll()` to multiplex up to 64 concurrent connections on a single thread, with clean route registration (`gget`, `gpost`, `gput`, `gdelete`, `gpatch`), automatic `OPTIONS -> 204`, `404`, `405`, idle timeouts, and chunked SSE streaming with client-disconnect detection.
- **Pure-Goose TLS 1.3 Core (`src/tls13.goose`):**
  Zero OpenSSL / C crypto FFI: pure-Goose SHA-256 (FIPS 180-4), HMAC-SHA256, HKDF-Expand-Label (RFC 8446 §7.1), ChaCha20-Poly1305 AEAD (RFC 8439 §2.8.2 test-vector bit-exact), and AnTT-guarded TLS 1.3 record sealing/opening + handshake state machine.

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

## Build, Verify & Benchmark

```bash
# 1. Verify all 8 zero-axiom AnTT contracts with non-vacuity witnesses
./upstream/goose-antt/bin/goose-antt verify core --no-cache --core
./upstream/goose-antt/bin/goose-antt audit core

# 2. Run the Radix Trie router benchmark
GOOSE_CC=clang goose build --simd native bench/bench_radix.goose -o /tmp/honk_bench_radix
/tmp/honk_bench_radix

# 3. Run the FIPS 180-4 / RFC 8439 / RFC 8446 TLS 1.3 self-test
GOOSE_CC=clang goose build --simd native examples/test_tls13.goose -o /tmp/honk_test_tls13
/tmp/honk_test_tls13

# 4. Run the coroutine REST + SSE example server
GOOSE_CC=clang goose build --simd native --include src/honk_net.h examples/hello_rest.goose -o /tmp/honk_hello
/tmp/honk_hello
```

## License

Apache-2.0
