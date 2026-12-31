#!/usr/bin/env bash
# honk: Full Test Suite (AnTT formal proofs + unit tests + live HTTP/1.1 + live TLS 1.3 + fuzzer).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GOOSE="${GOOSE:-goose}"
GOOSE_ANTT="${GOOSE_ANTT:-}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/honk-tests.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$ROOT"

echo "=== [1/9] AnTT Formal Verification (22 zero-axiom contracts) ==="
if [ -n "$GOOSE_ANTT" ] && [ -x "$GOOSE_ANTT" ]; then
    "$GOOSE_ANTT" verify core --no-cache --core < /dev/null
    "$GOOSE_ANTT" audit core < /dev/null
elif [ -x "$ROOT/upstream/goose-antt/bin/goose-antt" ]; then
    "$ROOT/upstream/goose-antt/bin/goose-antt" verify core --no-cache --core < /dev/null
    "$ROOT/upstream/goose-antt/bin/goose-antt" audit core < /dev/null
else
    echo "skipping AnTT verification (set GOOSE_ANTT=/path/to/goose-antt to run)"
fi

echo "=== [2/9] Unit Tests: Radix Trie Router ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native tests/test_router.goose -o "$TMP_DIR/test_router" < /dev/null
"$TMP_DIR/test_router" < /dev/null

echo "=== [3/9] Unit Tests: MiniJinja Templates & XSS Auto-Escaping ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native tests/test_minijinja.goose -o "$TMP_DIR/test_minijinja" < /dev/null
"$TMP_DIR/test_minijinja" < /dev/null

echo "=== [4/9] Unit Tests: Static Path Jail, MIME & RFC 9112 §6.3 HTTP/1.1 Parser ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native tests/test_static_fs.goose -o "$TMP_DIR/test_static_fs" < /dev/null
"$TMP_DIR/test_static_fs" < /dev/null

echo "=== [5/9] Unit Tests: Ring & Compojure Middleware, Headers, Cookies & Extractors ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native tests/test_ring_compojure.goose -o "$TMP_DIR/test_ring_compojure" < /dev/null
"$TMP_DIR/test_ring_compojure" < /dev/null

echo "=== [6/9] Unit Tests: JWT (HS384/HS256), Bearer Auth & AnTT-Safe Filter Compiler ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native tests/test_jwt_filter.goose -o "$TMP_DIR/test_jwt_filter" < /dev/null
"$TMP_DIR/test_jwt_filter" < /dev/null

echo "=== [7/9] Unit Tests: Optional Inertia.js Middleware & Protocol ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native tests/test_inertia.goose -o "$TMP_DIR/test_inertia" < /dev/null
"$TMP_DIR/test_inertia" < /dev/null

echo "=== [8/9] Crypto KATs (27 FIPS/RFC/CNSA 2.0 checks) & 47,000+ Adversarial Fuzzer ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native examples/test_tls13.goose -o "$TMP_DIR/test_tls13" < /dev/null
"$TMP_DIR/test_tls13" < /dev/null | tee "$TMP_DIR/tls13.out"
grep -q "ALL 27 CHECKS PASSED" "$TMP_DIR/tls13.out"

GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native bench/fuzz_crypto.goose -o "$TMP_DIR/fuzz_crypto" < /dev/null
"$TMP_DIR/fuzz_crypto" < /dev/null | tee "$TMP_DIR/fuzz.out"
grep -q "0 FAILURES, 0 CRASHES" "$TMP_DIR/fuzz.out"

echo "=== [9/9] Live HTTP/1.1 Integration, Pipelining & Smuggling Rejection ==="
GOOSE_CC="${GOOSE_CC:-clang}" "$GOOSE" build --simd native bench/bench_http.goose -o "$TMP_DIR/honk_srv" < /dev/null
"$TMP_DIR/honk_srv" 2 > "$TMP_DIR/srv.log" 2>&1 < /dev/null &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; rm -rf "$TMP_DIR"' EXIT
sleep 0.3

python3 - <<'PY'
import socket

def req(raw):
    s = socket.create_connection(("127.0.0.1", 8088), timeout=3)
    s.sendall(raw)
    out = s.recv(4096).decode("latin1")
    s.close()
    return out

r_pt = req(b"GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r_pt.startswith("HTTP/1.1 200 OK") and r_pt.endswith("Hello, World!"), r_pt

r_js = req(b"GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r_js.startswith("HTTP/1.1 200 OK") and '{"message":"Hello, World!"}' in r_js, r_js

r_pm = req(b"GET /users/42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r_pm.startswith("HTTP/1.1 200 OK") and r_pm.endswith("42"), r_pm

r_404 = req(b"GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r_404.startswith("HTTP/1.1 404 Not Found"), r_404

r_405 = req(b"POST /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r_405.startswith("HTTP/1.1 405 Method Not Allowed"), r_405

r_te = req(b"POST /plaintext HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
assert r_te.startswith("HTTP/1.1 400 Bad Request"), r_te

r_dup = req(b"POST /plaintext HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n")
assert r_dup.startswith("HTTP/1.1 400 Bad Request"), r_dup

r_badv = req(b"GET /plaintext\r\n\r\n")
assert r_badv.startswith("HTTP/1.1 400 Bad Request"), r_badv

# Pipelined 4-deep keep-alive batch
s = socket.create_connection(("127.0.0.1", 8088), timeout=3)
batch = b"GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n" * 4
s.sendall(batch)
data = b""
while data.count(b"Hello, World!") < 4:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
s.close()
assert data.count(b"Hello, World!") == 4, data
print("test_http_live: ALL 9 LIVE HTTP/1.1 CHECKS PASSED!")
PY

echo "=== ALL HONK TESTS PASSED ==="
