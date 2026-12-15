#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ProxysetPs1 = Join-Path $RepoDir 'proxyset.ps1'
$InstallPs1 = Join-Path $RepoDir 'install.ps1'

function Assert-True {
  param([bool]$Cond, [string]$Msg)
  if (-not $Cond) { throw "ASSERTION FAILED: $Msg" }
}

Write-Host "=== [1/7] PowerShell AST & PS 5.1 Compatibility Checks ==="
foreach ($scriptPath in @($ProxysetPs1, $InstallPs1)) {
  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
  Assert-True ($errors.Count -eq 0) "AST parse errors in ${scriptPath}: $($errors | Out-String)"

  $forbiddenKinds = @('AndAnd', 'OrOr', 'QuestionQuestion', 'QuestionQuestionEquals')
  foreach ($tok in $tokens) {
    Assert-True (-not ($forbiddenKinds -contains $tok.Kind.ToString())) "PS 7-only operator $($tok.Kind) in $scriptPath at line $($tok.Extent.StartLineNumber)"
    if ($tok.Kind.ToString() -eq 'Parameter') {
      Assert-True ($tok.ParameterName -ne 'AsHashtable') "PS 7-only -AsHashtable in $scriptPath"
      Assert-True ($tok.ParameterName -ne 'SkipCertificateCheck') "PS 7-only -SkipCertificateCheck in $scriptPath"
    }
  }
}
Write-Host "[PASS] AST parse & PS 5.1 compatibility guard passed (0 errors)"

$TmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("proxyset-pwsh-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$ProxyProc = $null

try {
  New-Item -ItemType Directory -Path $TmpRoot -Force | Out-Null
  $FakeHome = Join-Path $TmpRoot 'home'
  $FakeProxysetHome = Join-Path $TmpRoot 'proxyset'
  New-Item -ItemType Directory -Path (Join-Path $FakeHome '.docker') -Force | Out-Null

  # Pre-populate files in FakeHome
  [System.IO.File]::WriteAllText((Join-Path $FakeHome '.gitconfig'), "[user]`n`tname = Win Sandbox`n", (New-Object System.Text.UTF8Encoding($false)))
  [System.IO.File]::WriteAllText((Join-Path $FakeHome '.curlrc'), "connect-timeout = 5`n", (New-Object System.Text.UTF8Encoding($false)))
  [System.IO.File]::WriteAllText((Join-Path (Join-Path $FakeHome '.docker') 'config.json'), "{`"auths`":{`"example.local`":{`"auth`":`"abc`"}}}`n", (New-Object System.Text.UTF8Encoding($false)))

  Write-Host "=== [2/7] Start temporary OpenSSL PKI + HTTPS + HTTP CONNECT proxy ==="
  $PkiDir = Join-Path $TmpRoot 'pki'
  New-Item -ItemType Directory -Path $PkiDir -Force | Out-Null
  @"
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Proxyset PWSH Test Root CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
"@ | Set-Content -Path (Join-Path $PkiDir 'ca.cnf')

  & openssl req -x509 -new -nodes -newkey rsa:2048 -days 365 -config (Join-Path $PkiDir 'ca.cnf') -keyout (Join-Path $PkiDir 'ca.key') -out (Join-Path $PkiDir 'ca.crt') 2>$null
  @"
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = 127.0.0.1
[v3_req]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,DNS:localhost
"@ | Set-Content -Path (Join-Path $PkiDir 'srv.cnf')

  & openssl req -new -nodes -newkey rsa:2048 -config (Join-Path $PkiDir 'srv.cnf') -keyout (Join-Path $PkiDir 'srv.key') -out (Join-Path $PkiDir 'srv.csr') 2>$null
  & openssl x509 -req -in (Join-Path $PkiDir 'srv.csr') -CA (Join-Path $PkiDir 'ca.crt') -CAkey (Join-Path $PkiDir 'ca.key') -CAcreateserial -out (Join-Path $PkiDir 'srv.crt') -days 365 -extensions v3_req -extfile (Join-Path $PkiDir 'srv.cnf') 2>$null
  $chainPem = ([System.IO.File]::ReadAllText((Join-Path $PkiDir 'srv.crt'))) + ([System.IO.File]::ReadAllText((Join-Path $PkiDir 'ca.crt')))
  [System.IO.File]::WriteAllText((Join-Path $PkiDir 'srv-chain.pem'), $chainPem)

  $ReadyFile = Join-Path $TmpRoot 'ready.txt'
  $PyServerScript = Join-Path $TmpRoot 'srv.py'
  @'
import http.server, select, socket, socketserver, ssl, sys, threading
cert_file, key_file, ready_file = sys.argv[1:4]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"pwsh-https-ok\n")
    def log_message(self, *a): pass
class THTTP(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True
hs = THTTP(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
hs.socket = ctx.wrap_socket(hs.socket, server_side=True)
class PH(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(4096).decode("latin1", errors="replace").strip()
        if not line: return
        while True:
            l = self.rfile.readline(4096).decode("latin1", errors="replace")
            if not l or l == "\r\n": break
        hp = line.split()[1]
        h, p = hp.rsplit(":", 1)
        up = socket.create_connection((h, int(p)), timeout=5)
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        cli = self.connection
        try:
            while True:
                r, _, _ = select.select([cli, up], [], [], 10)
                if not r: break
                for s in r:
                    d = s.recv(8192)
                    if not d: return
                    (up if s is cli else cli).sendall(d)
        finally:
            up.close()
class TTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
ps = TTCP(("127.0.0.1", 0), PH)
with open(ready_file, "w") as f:
    f.write(f"{hs.server_address[1]} {ps.server_address[1]}\n")
threading.Thread(target=hs.serve_forever, daemon=True).start()
ps.serve_forever()
'@ | Set-Content -Path $PyServerScript

  $ProxyProc = Start-Process -FilePath 'python3' -ArgumentList @($PyServerScript, (Join-Path $PkiDir 'srv-chain.pem'), (Join-Path $PkiDir 'srv.key'), $ReadyFile) -PassThru -NoNewWindow
  for ($w = 0; $w -lt 40; $w++) {
    if ((Test-Path $ReadyFile) -and ([System.IO.File]::ReadAllText($ReadyFile).Trim())) { break }
    Start-Sleep -Milliseconds 100
  }
  Assert-True (Test-Path $ReadyFile) "Python test server failed to start"
  $ports = ([System.IO.File]::ReadAllText($ReadyFile).Trim()).Split(' ')
  $HttpsPort = [int]$ports[0]
  $ProxyPort = [int]$ports[1]
  Write-Host "[PASS] Test servers listening: HTTPS=$HttpsPort PROXY=$ProxyPort"

  function Run-Proxyset {
    param([string[]]$PassArgs)
    $oldHome = $env:HOME
    $oldXdg = $env:XDG_CONFIG_HOME
    $oldPsHome = $env:PROXYSET_HOME
    $env:HOME = $FakeHome
    $env:XDG_CONFIG_HOME = Join-Path $FakeHome '.config'
    $env:PROXYSET_HOME = $FakeProxysetHome
    try {
      $out = & pwsh -NoProfile -File $ProxysetPs1 @PassArgs 2>&1
      $rc = $LASTEXITCODE
      return [PSCustomObject]@{ ExitCode = $rc; Output = ($out -join "`n") }
    } finally {
      $env:HOME = $oldHome
      $env:XDG_CONFIG_HOME = $oldXdg
      $env:PROXYSET_HOME = $oldPsHome
    }
  }

  Write-Host "=== [3/7] Test pure .NET cert extract (no OpenSSL) & UTF-8 without BOM ==="
  $ExtractedPem = Join-Path $TmpRoot 'extracted.pem'
  $res = Run-Proxyset @('cert', 'extract', '--proxy', "http://127.0.0.1:$ProxyPort", '--url', "https://127.0.0.1:$HttpsPort", '--out', $ExtractedPem, '--yes')
  Assert-True ($res.ExitCode -eq 0) "cert extract failed: $($res.Output)"
  Assert-True (Test-Path $ExtractedPem) "extracted.pem missing"
  $bytes = [System.IO.File]::ReadAllBytes($ExtractedPem)
  Assert-True (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) "extracted.pem must NOT have UTF-8 BOM"
  Write-Host "[PASS] Pure .NET cert extract succeeded without BOM"

  Write-Host "=== [4/7] Test profile CRUD, masking & --dry-run ==="
  $res = Run-Proxyset @('profile', 'save', 'sec', '--http-proxy', "http://bob:hiddensecret@127.0.0.1:$ProxyPort")
  Assert-True ($res.ExitCode -eq 0) "profile save sec failed"
  $show = Run-Proxyset @('profile', 'show', 'sec')
  Assert-True ($show.Output -match 'bob:\*\*\*\*@127\.0\.0\.1') "password should be masked in profile show"
  Assert-True ($show.Output -notmatch 'hiddensecret') "raw password leaked in profile show"
  $del = Run-Proxyset @('profile', 'delete', 'sec')
  Assert-True ($del.ExitCode -eq 0) "profile delete sec failed"

  $res = Run-Proxyset @('profile', 'save', 'corp', '--http-proxy', "http://127.0.0.1:$ProxyPort", '--cert', $ExtractedPem, '--targets', 'env,git,curl,docker', '--detect-reachable')
  Assert-True ($res.ExitCode -eq 0) "profile save corp failed: $($res.Output)"

  $dry = Run-Proxyset @('--dry-run', 'on', 'corp')
  Assert-True ($dry.ExitCode -eq 0) "--dry-run failed"
  Assert-True (-not (Test-Path (Join-Path $FakeProxysetHome 'env.ps1'))) "--dry-run must not write env.ps1"
  Write-Host "[PASS] Profile CRUD, masking & --dry-run passed"

  Write-Host "=== [5/7] Test 'on corp', bundles, file preservation & doctor ==="
  $on = Run-Proxyset @('on', 'corp')
  Assert-True ($on.ExitCode -eq 0) "on corp failed: $($on.Output)"
  $extraPath = Join-Path (Join-Path (Join-Path $FakeProxysetHome 'certs') 'corp') 'extra-ca.pem'
  $bundlePath = Join-Path (Join-Path (Join-Path $FakeProxysetHome 'certs') 'corp') 'ca-bundle.pem'
  Assert-True (Test-Path $extraPath) "extra-ca.pem missing"
  Assert-True (Test-Path $bundlePath) "ca-bundle.pem missing"
  $eb = [System.IO.File]::ReadAllBytes($bundlePath)
  Assert-True (-not ($eb.Length -ge 3 -and $eb[0] -eq 0xEF -and $eb[1] -eq 0xBB -and $eb[2] -eq 0xBF)) "ca-bundle.pem must NOT have UTF-8 BOM"

  $curlrc = [System.IO.File]::ReadAllText((Join-Path $FakeHome '.curlrc'))
  Assert-True ($curlrc -match 'connect-timeout = 5') ".curlrc existing entry lost"
  Assert-True ($curlrc -match '# >>> proxyset >>>') ".curlrc managed block missing"
  $dcfg = [System.IO.File]::ReadAllText((Join-Path (Join-Path $FakeHome '.docker') 'config.json'))
  Assert-True ($dcfg -match 'example\.local') "docker auths lost"
  Assert-True ($dcfg -match 'httpProxy') "docker httpProxy missing"

  $doc = Run-Proxyset @('doctor', '--url', "https://127.0.0.1:$HttpsPort")
  Assert-True ($doc.ExitCode -eq 0) "pwsh doctor failed: $($doc.Output)"
  Write-Host "[PASS] On/doctor/preservation passed"

  Write-Host "=== [6/7] Test auto ON/OFF, off & restore baseline ==="
  $off = Run-Proxyset @('off')
  Assert-True ($off.ExitCode -eq 0) "off failed"
  $curlOff = [System.IO.File]::ReadAllText((Join-Path $FakeHome '.curlrc'))
  Assert-True ($curlOff -match 'connect-timeout = 5') ".curlrc existing entry lost after off"
  Assert-True ($curlOff -notmatch '# >>> proxyset >>>') ".curlrc managed block still present after off"

  $autoOn = Run-Proxyset @('auto')
  Assert-True ($autoOn.ExitCode -eq 0) "auto ON failed"
  $stOn = Run-Proxyset @('status')
  Assert-True ($stOn.Output -match 'Active Profile : corp') "auto did not activate corp"

  Stop-Process -Id $ProxyProc.Id -Force
  $ProxyProc = $null
  $autoOff = Run-Proxyset @('auto')
  Assert-True ($autoOff.ExitCode -eq 0) "auto OFF failed"
  $stOff = Run-Proxyset @('status')
  Assert-True ($stOff.Output -match 'Active Profile : OFF') "auto did not switch OFF when proxy stopped"

  $rest = Run-Proxyset @('restore', 'baseline')
  Assert-True ($rest.ExitCode -eq 0) "restore baseline failed"
  Write-Host "[PASS] auto switch & baseline rollback passed"

  Write-Host "=== [7/7] Test init-shell, uninstall-shell & install.ps1 ==="
  $is = Run-Proxyset @('init-shell')
  Assert-True ($is.ExitCode -eq 0) "init-shell failed: $($is.Output)"
  $fakeProfilePath = Join-Path (Join-Path (Join-Path $FakeHome '.config') 'powershell') 'Microsoft.PowerShell_profile.ps1'
  Assert-True (Test-Path $fakeProfilePath) "init-shell did not write isolated fake profile at $fakeProfilePath"
  $us = Run-Proxyset @('uninstall-shell')
  Assert-True ($us.ExitCode -eq 0) "uninstall-shell failed: $($us.Output)"

  $instDir = Join-Path $TmpRoot 'inst'
  $savedHome = $env:HOME
  $env:HOME = $FakeHome
  try {
    & pwsh -NoProfile -File $InstallPs1 --dir $instDir --no-shell-init
    Assert-True ($LASTEXITCODE -eq 0) "install.ps1 failed"
    Assert-True (Test-Path (Join-Path $instDir 'proxyset.ps1')) "install.ps1 did not copy proxyset.ps1"
    Assert-True (Test-Path (Join-Path $instDir 'proxyset.cmd')) "install.ps1 did not write proxyset.cmd"
    & pwsh -NoProfile -File $InstallPs1 --dir $instDir --uninstall
    Assert-True ($LASTEXITCODE -eq 0) "install.ps1 --uninstall failed"
    Assert-True (-not (Test-Path $instDir)) "install.ps1 --uninstall did not remove dir"
  } finally {
    $env:HOME = $savedHome
  }
  Write-Host "[PASS] init-shell & installer passed"

  Write-Host "`nALL PWSH TESTS PASSED!" -ForegroundColor Green
} finally {
  if ($null -ne $ProxyProc -and (-not $ProxyProc.HasExited)) {
    Stop-Process -Id $ProxyProc.Id -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path $TmpRoot) {
    Remove-Item -LiteralPath $TmpRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
}
