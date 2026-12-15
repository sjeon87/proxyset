#!/usr/bin/env bash
set -euo pipefail

REPO_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PROXYSET="$REPO_DIR/proxyset.sh"
INSTALLER="$REPO_DIR/install.sh"

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [ "$expected" != "$actual" ]; then
    printf '[FAIL] %s: expected=%q actual=%q\n' "$msg" "$expected" "$actual" >&2
    exit 1
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if ! printf '%s' "$haystack" | grep -qF -- "$needle"; then
    printf '[FAIL] %s: missing %q\n' "$msg" "$needle" >&2
    exit 1
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if printf '%s' "$haystack" | grep -qF -- "$needle"; then
    printf '[FAIL] %s: unexpected %q\n' "$msg" "$needle" >&2
    exit 1
  fi
}

echo "=== [1/9] Syntax checks ==="
chmod +x "$PROXYSET" "$INSTALLER"
bash -n "$PROXYSET"
bash -n "$INSTALLER"
bash -n "$REPO_DIR/tests/test_unix.sh"
echo "[PASS] bash -n passed on all scripts"

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/proxyset-test-unix.XXXXXX")
PROXY_PID=""
cleanup() {
  if [ -n "$PROXY_PID" ]; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

export HOME="$TMP_ROOT/home"
export PROXYSET_HOME="$TMP_ROOT/proxyset"
mkdir -p "$HOME/.docker"

# Unset any inherited proxy/CA vars for clean test isolation
unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy \
  SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT NODE_EXTRA_CA_CERTS \
  AWS_CA_BUNDLE DENO_CERT CARGO_HTTP_CAINFO GIT_SSL_CAINFO UV_NATIVE_TLS

# Pre-populate existing user configs to verify preservation & exact rollback
cat > "$HOME/.gitconfig" <<'EOF'
[user]
	name = Sandbox User
	email = sandbox@example.local
EOF
cat > "$HOME/.curlrc" <<'EOF'
connect-timeout = 5
EOF
cat > "$HOME/.docker/config.json" <<'EOF'
{
  "auths": {
    "registry.example.local": {
      "auth": "dGVzdDp0b2tlbg=="
    }
  }
}
EOF
cat > "$HOME/.zshrc" <<'EOF'
# existing zshrc
EOF
cat > "$HOME/.bashrc" <<'EOF'
# existing bashrc
EOF

echo "=== [2/9] Generate temporary self-signed CA + leaf cert & start HTTPS + CONNECT proxy ==="
PKI_DIR="$TMP_ROOT/pki"
mkdir -p "$PKI_DIR"
cat > "$PKI_DIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Proxyset Test Corporate Root CA
O = Proxyset Test Corp
[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF

openssl req -x509 -new -nodes -newkey rsa:2048 -days 365 \
  -config "$PKI_DIR/ca.cnf" -keyout "$PKI_DIR/ca.key" -out "$PKI_DIR/ca.crt" 2>/dev/null

cat > "$PKI_DIR/srv.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = 127.0.0.1
[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,DNS:localhost
EOF

openssl req -new -nodes -newkey rsa:2048 -config "$PKI_DIR/srv.cnf" \
  -keyout "$PKI_DIR/srv.key" -out "$PKI_DIR/srv.csr" 2>/dev/null
openssl x509 -req -in "$PKI_DIR/srv.csr" -CA "$PKI_DIR/ca.crt" -CAkey "$PKI_DIR/ca.key" \
  -CAcreateserial -out "$PKI_DIR/srv.crt" -days 365 -extensions v3_req -extfile "$PKI_DIR/srv.cnf" 2>/dev/null
cat "$PKI_DIR/srv.crt" "$PKI_DIR/ca.crt" > "$PKI_DIR/srv-chain.pem"

READY_FILE="$TMP_ROOT/servers.ready"
python3 - "$PKI_DIR/srv-chain.pem" "$PKI_DIR/srv.key" "$READY_FILE" <<'PYEOF' &
import base64, http.server, select, socket, socketserver, ssl, sys, threading

cert_file, key_file, ready_file = sys.argv[1], sys.argv[2], sys.argv[3]

class OkHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"proxyset-https-ok\n")
    def log_message(self, *args):
        pass

class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

https_srv = ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
https_port = https_srv.server_address[1]

def make_proxy_handler(expected_auth=None):
    class ProxyHandler(socketserver.StreamRequestHandler):
        def handle(self):
            req_line = self.rfile.readline(4096).decode("latin1", errors="replace").strip()
            if not req_line:
                return
            headers = {}
            while True:
                line = self.rfile.readline(4096).decode("latin1", errors="replace")
                if not line or line == "\r\n":
                    break
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            parts = req_line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                self.wfile.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            if expected_auth:
                auth = headers.get("proxy-authorization", "")
                exp = "Basic " + base64.b64encode(expected_auth.encode()).decode()
                if auth != exp:
                    self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\n\r\n")
                    return
            host_port = parts[1]
            if host_port.startswith("["):
                h, p = host_port[1:].split("]:", 1)
            else:
                h, p = host_port.rsplit(":", 1)
            try:
                up = socket.create_connection((h, int(p)), timeout=5)
            except Exception:
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            cli = self.connection
            socks = [cli, up]
            try:
                while True:
                    r, _, _ = select.select(socks, [], [], 10)
                    if not r:
                        break
                    for s in r:
                        data = s.recv(8192)
                        if not data:
                            return
                        (up if s is cli else cli).sendall(data)
            finally:
                up.close()
    return ProxyHandler

class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

proxy_srv = ThreadingTCPServer(("127.0.0.1", 0), make_proxy_handler(None))
proxy_port = proxy_srv.server_address[1]

auth_proxy_srv = ThreadingTCPServer(("127.0.0.1", 0), make_proxy_handler("alice:s3cr3t"))
auth_proxy_port = auth_proxy_srv.server_address[1]

with open(ready_file, "w") as f:
    f.write(f"{https_port} {proxy_port} {auth_proxy_port}\n")

threading.Thread(target=https_srv.serve_forever, daemon=True).start()
threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()
auth_proxy_srv.serve_forever()
PYEOF
PROXY_PID=$!

for _ in $(seq 1 40); do
  [ -s "$READY_FILE" ] && break
  sleep 0.1
done
[ -s "$READY_FILE" ] || { echo "[FAIL] Test servers failed to start" >&2; exit 1; }
read -r HTTPS_PORT PROXY_PORT AUTH_PROXY_PORT < "$READY_FILE"
echo "[PASS] Servers listening: HTTPS=$HTTPS_PORT PROXY=$PROXY_PORT AUTH_PROXY=$AUTH_PROXY_PORT"

echo "=== [3/9] Verify baseline TLS fails before proxyset ==="
if curl -fsSL --proxy "http://127.0.0.1:$PROXY_PORT" "https://127.0.0.1:$HTTPS_PORT" >/dev/null 2>&1; then
  echo "[FAIL] curl unexpectedly trusted self-signed cert before proxyset!" >&2
  exit 1
fi
echo "[PASS] Direct curl through proxy rejected untrusted self-signed cert as expected"

echo "=== [4/9] Test cert extract (unauthenticated + authenticated proxy) ==="
"$PROXYSET" cert extract --proxy "http://127.0.0.1:$PROXY_PORT" --url "https://127.0.0.1:$HTTPS_PORT" --out "$TMP_ROOT/extracted.pem" --yes
EXP_SHA=$(openssl x509 -in "$PKI_DIR/ca.crt" -noout -fingerprint -sha256 | sed 's/^.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
ACT_SHA=$(openssl x509 -in "$TMP_ROOT/extracted.pem" -noout -fingerprint -sha256 | sed 's/^.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
assert_eq "$EXP_SHA" "$ACT_SHA" "Extracted CA SHA-256 matches test root CA"

AUTH_OUT=$("$PROXYSET" cert extract --proxy "http://alice:s3cr3t@127.0.0.1:$AUTH_PROXY_PORT" --url "https://127.0.0.1:$HTTPS_PORT" --out "$TMP_ROOT/extracted-auth.pem" --yes)
assert_not_contains "$AUTH_OUT" "s3cr3t" "Proxy password must be masked in cert extract output"
ACT_AUTH_SHA=$(openssl x509 -in "$TMP_ROOT/extracted-auth.pem" -noout -fingerprint -sha256 | sed 's/^.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
assert_eq "$EXP_SHA" "$ACT_AUTH_SHA" "Authenticated proxy tunnel extracted matching CA SHA-256"
echo "[PASS] cert extract passed (both open and Basic-auth proxy)"

echo "=== [5/9] Test profile save/list/show/delete & password masking ==="
"$PROXYSET" profile save temp-secret --http-proxy "http://alice:s3cr3t@127.0.0.1:$PROXY_PORT" >/dev/null
SHOW_OUT=$("$PROXYSET" profile show temp-secret)
assert_contains "$SHOW_OUT" "alice:****@127.0.0.1:$PROXY_PORT" "profile show masks password"
assert_not_contains "$SHOW_OUT" "s3cr3t" "profile show never prints raw password"
LIST_OUT=$("$PROXYSET" profile list)
assert_contains "$LIST_OUT" "temp-secret" "profile list shows temp-secret"
"$PROXYSET" profile delete temp-secret >/dev/null

"$PROXYSET" profile save corp \
  --http-proxy "http://127.0.0.1:$PROXY_PORT" \
  --https-proxy "http://127.0.0.1:$PROXY_PORT" \
  --no-proxy "localhost,.corp.local" \
  --cert "$TMP_ROOT/extracted.pem" \
  --targets "env,git,curl,docker,node,python" \
  --detect-reachable \
  --priority 10
echo "[PASS] Profile CRUD & masking passed"

echo "=== [6/9] Test --dry-run produces zero writes ==="
"$PROXYSET" --dry-run on corp >/dev/null
if [ -f "$PROXYSET_HOME/env.sh" ] || [ -f "$PROXYSET_HOME/state/active.conf" ]; then
  echo "[FAIL] --dry-run unexpectedly created state/env files" >&2
  exit 1
fi
echo "[PASS] --dry-run isolation passed"

echo "=== [7/9] Test 'on corp', CA bundles, tool preservation, live curl/python/node & doctor ==="
"$PROXYSET" on corp
EXTRA_CNT=$(grep -c "BEGIN CERTIFICATE" "$PROXYSET_HOME/certs/corp/extra-ca.pem")
BUNDLE_CNT=$(grep -c "BEGIN CERTIFICATE" "$PROXYSET_HOME/certs/corp/ca-bundle.pem")
assert_eq "1" "$EXTRA_CNT" "extra-ca.pem contains only the custom CA"
[ "$BUNDLE_CNT" -gt 1 ] || { echo "[FAIL] ca-bundle.pem should combine OS base CAs + extra CA (got $BUNDLE_CNT)" >&2; exit 1; }

assert_contains "$(cat "$HOME/.gitconfig")" "Sandbox User" "Existing git user preserved"
assert_eq "http://127.0.0.1:$PROXY_PORT" "$(git config --global --get http.proxy)" "git http.proxy applied"
assert_contains "$(cat "$HOME/.curlrc")" "connect-timeout = 5" "Existing .curlrc line preserved"
assert_contains "$(cat "$HOME/.curlrc")" "# >>> proxyset >>>" ".curlrc managed block added"
assert_contains "$(cat "$HOME/.docker/config.json")" "registry.example.local" "Existing docker auths preserved"
assert_contains "$(cat "$HOME/.docker/config.json")" "httpProxy" "Docker proxies.default added"

(
  # shellcheck disable=SC1091
  . "$PROXYSET_HOME/env.sh"
  CURL_BODY=$(curl -fsSL "https://127.0.0.1:$HTTPS_PORT")
  assert_eq "proxyset-https-ok" "$CURL_BODY" "Live curl HTTPS via proxy + ca-bundle.pem"

  PY_BODY=$(python3 -c "import urllib.request; print(urllib.request.urlopen('https://127.0.0.1:$HTTPS_PORT', timeout=5).read().decode().strip())")
  assert_eq "proxyset-https-ok" "$PY_BODY" "Live python3 urllib HTTPS via proxy + SSL_CERT_FILE"

  node -e "
    const http = require('http'), tls = require('tls');
    const req = http.request({host:'127.0.0.1', port:$PROXY_PORT, method:'CONNECT', path:'127.0.0.1:$HTTPS_PORT'});
    req.on('connect', (res, sock) => {
      if (res.statusCode !== 200) process.exit(1);
      const s = tls.connect({socket: sock, host:'127.0.0.1'}, () => { s.end(); process.exit(0); });
      s.on('error', (e) => { console.error(e); process.exit(1); });
    });
    req.on('error', (e) => { console.error(e); process.exit(1); });
    req.end();
  "
)
echo "[PASS] Live curl, python3, and node HTTPS verification succeeded"

"$PROXYSET" doctor --url "https://127.0.0.1:$HTTPS_PORT"
echo "[PASS] proxyset doctor passed with exit code 0"

echo "=== [8/9] Test auto switch ON/OFF, off & restore baseline ==="
"$PROXYSET" off
assert_not_contains "$(cat "$HOME/.curlrc")" "# >>> proxyset >>>" ".curlrc block removed on off"
assert_contains "$(cat "$HOME/.curlrc")" "connect-timeout = 5" "Original .curlrc line kept on off"
if git config --global --get http.proxy >/dev/null 2>&1; then
  echo "[FAIL] git http.proxy still set after off" >&2
  exit 1
fi
assert_contains "$(cat "$HOME/.gitconfig")" "Sandbox User" "Original .gitconfig user kept after off"
assert_not_contains "$(cat "$HOME/.docker/config.json")" "httpProxy" "Docker proxy removed on off"
assert_contains "$(cat "$HOME/.docker/config.json")" "registry.example.local" "Original docker auths kept after off"

# Auto should activate corp while proxy is running
"$PROXYSET" auto
STATUS_ON=$("$PROXYSET" status)
assert_contains "$STATUS_ON" "Active Profile : corp" "auto activated reachable corp profile"

# Stop proxy -> auto should turn OFF automatically
kill "$PROXY_PID" 2>/dev/null || true
wait "$PROXY_PID" 2>/dev/null || true
PROXY_PID=""
"$PROXYSET" auto
STATUS_OFF=$("$PROXYSET" status)
assert_contains "$STATUS_OFF" "Active Profile : OFF" "auto turned OFF when proxy unreachable"

"$PROXYSET" restore baseline
assert_contains "$(cat "$HOME/.curlrc")" "connect-timeout = 5" "restore baseline kept .curlrc"
echo "[PASS] auto switch & baseline rollback passed"

echo "=== [9/9] Test shell integration (zsh/bash) & installer ==="
"$PROXYSET" init-shell
assert_contains "$(cat "$HOME/.zshrc")" "# >>> proxyset >>>" "init-shell updated .zshrc"
assert_contains "$(cat "$HOME/.bashrc")" "# >>> proxyset >>>" "init-shell updated .bashrc"
if command -v zsh >/dev/null 2>&1; then
  zsh -n "$HOME/.zshrc"
  zsh -n "$PROXYSET_HOME/env.sh"
fi
"$PROXYSET" uninstall-shell
assert_not_contains "$(cat "$HOME/.zshrc")" "# >>> proxyset >>>" "uninstall-shell cleaned .zshrc"
assert_not_contains "$(cat "$HOME/.bashrc")" "# >>> proxyset >>>" "uninstall-shell cleaned .bashrc"

"$INSTALLER" --prefix "$TMP_ROOT/bin" --no-shell-init
[ -x "$TMP_ROOT/bin/proxyset" ] || { echo "[FAIL] install.sh did not install executable" >&2; exit 1; }
"$INSTALLER" --prefix "$TMP_ROOT/bin" --uninstall
[ ! -e "$TMP_ROOT/bin/proxyset" ] || { echo "[FAIL] install.sh --uninstall did not remove binary" >&2; exit 1; }
echo "[PASS] Shell integration & installer passed"

echo ""
echo "ALL UNIX TESTS PASSED!"
