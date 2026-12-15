<#
.SYNOPSIS
  proxyset - Cross-platform HTTP/HTTPS proxy and custom/self-signed CA certificate manager (Windows PowerShell 5.1+ & 7+).
.DESCRIPTION
  Manages proxy settings and custom/corporate/self-signed CA certificates across Windows OS (WinINET/WinHTTP),
  user environment variables, Certificate Store, and developer tools (git, npm/pnpm/yarn, pip/uv, curl, Java/Gradle, Go, Docker, WSL).
  Compatible with Windows PowerShell 5.1 and PowerShell 7+ (including `irm ... | iex` invocation).
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:ProxysetVersion = '0.1.0'
$Script:IsWinVar = Get-Variable -Name IsWindows -ErrorAction SilentlyContinue
$Script:IsWin = ($env:OS -eq 'Windows_NT') -or ($PSVersionTable.PSEdition -eq 'Desktop') -or ($null -ne $Script:IsWinVar -and [bool]$Script:IsWinVar.Value)

if ($env:PROXYSET_HOME) {
  $Script:ProxysetHome = $env:PROXYSET_HOME
} elseif ($env:USERPROFILE) {
  $Script:ProxysetHome = Join-Path (Join-Path $env:USERPROFILE '.config') 'proxyset'
} else {
  $Script:ProxysetHome = Join-Path (Join-Path $HOME '.config') 'proxyset'
}

$Script:HomeDir = $HOME
if ($Script:IsWin -and $env:USERPROFILE -and (-not $env:HOME)) {
  $Script:HomeDir = $env:USERPROFILE
} elseif ($env:HOME) {
  $Script:HomeDir = $env:HOME
}

# Runtime flags
$Script:DryRun = $false
$Script:AssumeYes = $false
$Script:Quiet = $false
$Script:VerboseFlag = $false
$Script:NoColor = $false
$Script:NoOsCert = $false
$Script:SystemWide = $false
$Script:JavaSystemCacerts = $false
$Script:RestartDocker = $false
$Script:PurgeCerts = $false
$Script:OfflineMode = $false
$Script:CertAll = $false
$Script:CertForce = $false

# ------------------------------------------------------------------------------
# Embedded C# Helpers (C# 5.0 compatible for Windows PowerShell 5.1 & PS 7+)
# ------------------------------------------------------------------------------
if (-not ([System.Management.Automation.PSTypeName]'ProxySetTlsProbe').Type) {
  Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public sealed class ProxySetCapturedCert
{
    public byte[] RawData;
    public bool IsCA;
    public bool ChainTrusted;
}

public static class ProxySetTlsProbe
{
    public static ProxySetCapturedCert[] FetchChain(
        string targetHost,
        int targetPort,
        string proxyHost,
        int proxyPort,
        string proxyUser,
        string proxyPass,
        int timeoutMs)
    {
        var results = new List<ProxySetCapturedCert>();
        using (var client = new TcpClient())
        {
            string connectHost = string.IsNullOrEmpty(proxyHost) ? targetHost : proxyHost;
            int connectPort = string.IsNullOrEmpty(proxyHost) ? targetPort : proxyPort;
            IAsyncResult ar = client.BeginConnect(connectHost, connectPort, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false))
            {
                throw new TimeoutException("TCP connect timed out to " + connectHost + ":" + connectPort);
            }
            client.EndConnect(ar);
            client.ReceiveTimeout = timeoutMs;
            client.SendTimeout = timeoutMs;

            NetworkStream netStream = client.GetStream();
            if (!string.IsNullOrEmpty(proxyHost))
            {
                string authority = targetHost.Contains(":")
                    ? ("[" + targetHost + "]:" + targetPort)
                    : (targetHost + ":" + targetPort);
                var sb = new StringBuilder();
                sb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
                sb.Append("Host: ").Append(authority).Append("\r\n");
                if (!string.IsNullOrEmpty(proxyUser) || !string.IsNullOrEmpty(proxyPass))
                {
                    string rawCred = (proxyUser ?? "") + ":" + (proxyPass ?? "");
                    string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawCred));
                    sb.Append("Proxy-Authorization: Basic ").Append(b64).Append("\r\n");
                }
                sb.Append("\r\n");
                byte[] reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
                netStream.Write(reqBytes, 0, reqBytes.Length);
                netStream.Flush();

                var respBuf = new MemoryStream();
                byte[] one = new byte[1];
                int tailState = 0;
                while (respBuf.Length < 65536)
                {
                    int n = netStream.Read(one, 0, 1);
                    if (n <= 0) throw new IOException("Proxy closed connection during CONNECT");
                    respBuf.WriteByte(one[0]);
                    byte b = one[0];
                    if ((tailState == 0 || tailState == 2) && b == 13) tailState++;
                    else if ((tailState == 1 || tailState == 3) && b == 10) tailState++;
                    else tailState = (b == 13) ? 1 : 0;
                    if (tailState == 4) break;
                }
                string headers = Encoding.ASCII.GetString(respBuf.ToArray());
                int crlf = headers.IndexOf("\r\n", StringComparison.Ordinal);
                string statusLine = crlf >= 0 ? headers.Substring(0, crlf) : headers;
                string[] parts = statusLine.Split(' ');
                if (parts.Length < 2 || !parts[1].StartsWith("2"))
                {
                    throw new IOException("Proxy CONNECT failed: " + statusLine);
                }
            }

            RemoteCertificateValidationCallback cb = delegate(
                object sender,
                X509Certificate certificate,
                X509Chain chain,
                SslPolicyErrors sslPolicyErrors)
            {
                if (chain != null && chain.ChainElements != null && chain.ChainElements.Count > 0)
                {
                    foreach (X509ChainElement el in chain.ChainElements)
                    {
                        bool isCa = false;
                        foreach (X509Extension ext in el.Certificate.Extensions)
                        {
                            var bc = ext as X509BasicConstraintsExtension;
                            if (bc != null && bc.CertificateAuthority)
                            {
                                isCa = true;
                                break;
                            }
                        }
                        bool untrusted = false;
                        if (el.ChainElementStatus != null)
                        {
                            foreach (X509ChainStatus st in el.ChainElementStatus)
                            {
                                if (st.Status == X509ChainStatusFlags.UntrustedRoot ||
                                    st.Status == X509ChainStatusFlags.PartialChain)
                                {
                                    untrusted = true;
                                    break;
                                }
                            }
                        }
                        if (sslPolicyErrors == SslPolicyErrors.None) untrusted = false;
                        var cap = new ProxySetCapturedCert();
                        cap.RawData = el.Certificate.Export(X509ContentType.Cert);
                        cap.IsCA = isCa;
                        cap.ChainTrusted = !untrusted && (sslPolicyErrors == SslPolicyErrors.None);
                        results.Add(cap);
                    }
                }
                else if (certificate != null)
                {
                    var x2 = new X509Certificate2(certificate);
                    var cap = new ProxySetCapturedCert();
                    cap.RawData = x2.Export(X509ContentType.Cert);
                    cap.IsCA = false;
                    cap.ChainTrusted = (sslPolicyErrors == SslPolicyErrors.None);
                    results.Add(cap);
                }
                return true;
            };

            using (var ssl = new SslStream(netStream, false, cb))
            {
                try
                {
                    ssl.AuthenticateAsClient(targetHost);
                }
                catch (Exception)
                {
                    ssl.AuthenticateAsClient(targetHost, null, (SslProtocols)3072, false);
                }
            }
        }
        return results.ToArray();
    }
}
'@
}

if ($Script:IsWin -and (-not ([System.Management.Automation.PSTypeName]'ProxySetNative').Type)) {
  Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class ProxySetNative
{
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(
        IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
        uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

    public static void RefreshEnvironmentAndProxy()
    {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH
        UIntPtr result;
        SendMessageTimeout((IntPtr)0xffff, 0x001A, UIntPtr.Zero, "Environment", 0x0002, 1000, out result);
    }
}
'@
}

# ------------------------------------------------------------------------------
# Logging & Prompt Helpers
# ------------------------------------------------------------------------------
function Write-LogInfo {
  param([string]$Message)
  if ($Script:Quiet) { return }
  Write-Host "[INFO] $Message" -ForegroundColor Cyan
}

function Write-LogOk {
  param([string]$Message)
  if ($Script:Quiet) { return }
  Write-Host "[OK] $Message" -ForegroundColor Green
}

function Write-LogWarn {
  param([string]$Message)
  Write-Warning $Message
}

function Write-LogErr {
  param([string]$Message)
  Write-Host "[ERR] $Message" -ForegroundColor Red
}

function Write-LogDry {
  param([string]$Message)
  Write-Host "[DRY-RUN] $Message" -ForegroundColor Magenta
}

function Stop-ProxySet {
  param([string]$Message)
  Write-LogErr $Message
  exit 1
}

function Confirm-Action {
  param([string]$Prompt, [bool]$DefaultYes = $false)
  if ($Script:AssumeYes) { return $true }
  $ans = Read-Host $Prompt
  if ([string]::IsNullOrWhiteSpace($ans)) { return $DefaultYes }
  return ($ans -match '^(y|yes)$')
}

# ------------------------------------------------------------------------------
# Encoding, Safe File & Managed Block Helpers (No UTF-8 BOM!)
# ------------------------------------------------------------------------------
function Write-Utf8NoBom {
  param([string]$Path, [string]$Content, [bool]$NormalizeLf = $true)
  if ($Script:DryRun) {
    Write-LogDry "Would write file: $Path"
    return
  }
  $parent = Split-Path -Parent $Path
  if ($parent -and (-not (Test-Path -LiteralPath $parent))) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
  }
  $text = $Content
  if ($NormalizeLf) {
    $text = $text -replace "`r`n", "`n"
  }
  $enc = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($Path, $text, $enc)
}

function Update-ManagedBlock {
  param([string]$Path, [string]$BlockContent)
  $beginMarker = '# >>> proxyset >>>'
  $endMarker = '# <<< proxyset <<<'
  if ($Script:DryRun) {
    if ($BlockContent) { Write-LogDry "Would update managed proxyset block in $Path" }
    else { Write-LogDry "Would remove managed proxyset block from $Path" }
    return
  }
  $lines = New-Object System.Collections.Generic.List[string]
  if (Test-Path -LiteralPath $Path) {
    $inBlock = $false
    foreach ($ln in [System.IO.File]::ReadAllLines($Path)) {
      if ($ln -eq $beginMarker) { $inBlock = $true; continue }
      if ($ln -eq $endMarker) { $inBlock = $false; continue }
      if (-not $inBlock) { $lines.Add($ln) }
    }
  }
  while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1])) {
    $lines.RemoveAt($lines.Count - 1)
  }
  if (-not [string]::IsNullOrEmpty($BlockContent)) {
    if ($lines.Count -gt 0) { $lines.Add('') }
    $lines.Add($beginMarker)
    foreach ($b in ($BlockContent -replace "`r`n", "`n").Split("`n")) {
      $lines.Add($b)
    }
    $lines.Add($endMarker)
  }
  $outText = ($lines -join "`n")
  if ($outText.Length -gt 0) { $outText += "`n" }
  Write-Utf8NoBom -Path $Path -Content $outText -NormalizeLf $true
}

function Ensure-ProxysetDirs {
  if ($Script:DryRun) { return }
  foreach ($sub in @('profiles', 'certs', 'backups', 'state')) {
    $p = Join-Path $Script:ProxysetHome $sub
    if (-not (Test-Path -LiteralPath $p)) {
      New-Item -ItemType Directory -Path $p -Force | Out-Null
    }
  }
  $base = Join-Path (Join-Path $Script:ProxysetHome 'backups') 'baseline'
  if (-not (Test-Path -LiteralPath $base)) {
    New-Item -ItemType Directory -Path $base -Force | Out-Null
  }
}

function Test-ProfileName {
  param([string]$Name)
  if ([string]::IsNullOrWhiteSpace($Name) -or ($Name -notmatch '^[A-Za-z0-9._-]+$') -or ($Name -eq '.') -or ($Name -eq '..')) {
    Stop-ProxySet "Invalid profile name '$Name'. Allowed: A-Z, a-z, 0-9, ., _, -"
  }
}

function Get-ProfilePath {
  param([string]$Name)
  $pdir = Join-Path $Script:ProxysetHome 'profiles'
  return (Join-Path $pdir "$Name.conf")
}

function Get-CertDirFor {
  param([string]$Name)
  $cdir = Join-Path $Script:ProxysetHome 'certs'
  return (Join-Path $cdir $Name)
}

function Get-BackupDirFor {
  param([string]$Id)
  $bdir = Join-Path $Script:ProxysetHome 'backups'
  return (Join-Path $bdir $Id)
}

function Get-StatePath {
  $sdir = Join-Path $Script:ProxysetHome 'state'
  return (Join-Path $sdir 'active.conf')
}

# ------------------------------------------------------------------------------
# Proxy URL Parsing, Normalization & Masking
# ------------------------------------------------------------------------------
function Normalize-ProxyUrl {
  param([string]$Raw)
  if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
  $s = $Raw.Trim().TrimEnd('/')
  if ($s -notmatch '^[A-Za-z][A-Za-z0-9+.-]*://') {
    $s = "http://$s"
  }
  return $s
}

function Parse-ProxyUrl {
  param([string]$Raw)
  $norm = Normalize-ProxyUrl $Raw
  if ([string]::IsNullOrEmpty($norm)) { return $null }
  $u = [System.Uri]$norm
  $user = ''
  $pass = ''
  if (-not [string]::IsNullOrEmpty($u.UserInfo)) {
    $idx = $u.UserInfo.IndexOf(':')
    if ($idx -ge 0) {
      $user = [System.Uri]::UnescapeDataString($u.UserInfo.Substring(0, $idx))
      $pass = [System.Uri]::UnescapeDataString($u.UserInfo.Substring($idx + 1))
    } else {
      $user = [System.Uri]::UnescapeDataString($u.UserInfo)
    }
  }
  $hostRaw = $u.Host
  $hostTrim = $hostRaw.Trim('[', ']')
  $port = $u.Port
  if ($port -le 0) {
    if ($u.Scheme -eq 'https') { $port = 443 }
    elseif ($u.Scheme -like 'socks*') { $port = 1080 }
    else { $port = 8080 }
  }
  return [PSCustomObject]@{
    Normalized = $norm
    Scheme     = $u.Scheme
    User       = $user
    Pass       = $pass
    Host       = $hostTrim
    HostUri    = $hostRaw
    Port       = $port
  }
}

function Mask-ProxyUrl {
  param([string]$Raw)
  if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
  try {
    $p = Parse-ProxyUrl $Raw
    if ($null -eq $p) { return $Raw }
    if ($p.Pass) {
      return "$($p.Scheme)://$($p.User):****@$($p.HostUri):$($p.Port)"
    }
    if ($p.User) {
      return "$($p.Scheme)://$($p.User)@$($p.HostUri):$($p.Port)"
    }
    return $p.Normalized
  } catch {
    return $Raw
  }
}

function Format-WinInetProxyServer {
  param([string]$HttpProxy, [string]$HttpsProxy)
  $hp = if ($HttpProxy) { Parse-ProxyUrl $HttpProxy } else { $null }
  $hsp = if ($HttpsProxy) { Parse-ProxyUrl $HttpsProxy } else { $null }
  if ($hp -and $hsp -and ($hp.HostUri -eq $hsp.HostUri) -and ($hp.Port -eq $hsp.Port)) {
    return "$($hp.HostUri):$($hp.Port)"
  }
  $parts = New-Object System.Collections.Generic.List[string]
  if ($hp) { $parts.Add("http=$($hp.HostUri):$($hp.Port)") }
  if ($hsp) { $parts.Add("https=$($hsp.HostUri):$($hsp.Port)") }
  return ($parts -join ';')
}

function Format-WinInetBypass {
  param([string]$NoProxyCsv)
  if ([string]::IsNullOrWhiteSpace($NoProxyCsv)) { return '<local>' }
  $items = New-Object System.Collections.Generic.List[string]
  foreach ($raw in $NoProxyCsv.Split(',')) {
    $t = $raw.Trim()
    if ([string]::IsNullOrEmpty($t)) { continue }
    if ($t.StartsWith('.')) { $t = "*$t" }
    $items.Add($t)
  }
  if (-not ($items -contains '<local>')) { $items.Add('<local>') }
  return ($items -join ';')
}

# ------------------------------------------------------------------------------
# Safe INI-style Conf Reader & Writer
# ------------------------------------------------------------------------------
function Escape-ConfValue {
  param([string]$Value)
  if ($null -eq $Value) { return '' }
  $v = $Value -replace '\\', '\\'
  $v = $v -replace '"', '\"'
  $v = $v -replace "`r", ''
  $v = $v -replace "`n", ' '
  return $v
}

function Unescape-ConfValue {
  param([string]$Raw)
  $v = $Raw.Trim()
  if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) {
    $v = $v.Substring(1, $v.Length - 2)
    $v = $v -replace '\\"', '"'
    $v = $v -replace '\\\\', '\'
  } elseif ($v.Length -ge 2 -and $v.StartsWith("'") -and $v.EndsWith("'")) {
    $v = $v.Substring(1, $v.Length - 2)
  }
  return $v
}

function Read-ConfHashtable {
  param([string]$Path)
  $ht = @{}
  if (-not (Test-Path -LiteralPath $Path)) { return $ht }
  foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
    $t = $line.Trim()
    if ([string]::IsNullOrEmpty($t) -or $t.StartsWith('#')) { continue }
    $eq = $t.IndexOf('=')
    if ($eq -gt 0) {
      $k = $t.Substring(0, $eq).Trim()
      $v = Unescape-ConfValue ($t.Substring($eq + 1))
      $ht[$k] = $v
    }
  }
  return $ht
}

function Write-ConfHashtable {
  param([string]$Path, [hashtable]$Data, [string[]]$KeyOrder, [string]$Header = '')
  $sb = New-Object System.Text.StringBuilder
  if ($Header) { [void]$sb.Append("# $Header`n") }
  $seen = @{}
  foreach ($k in $KeyOrder) {
    $seen[$k] = $true
    $val = if ($Data.ContainsKey($k)) { $Data[$k] } else { '' }
    [void]$sb.Append("$k=`"$(Escape-ConfValue $val)`"`n")
  }
  foreach ($k in $Data.Keys) {
    if (-not $seen.ContainsKey($k)) {
      [void]$sb.Append("$k=`"$(Escape-ConfValue $Data[$k])`"`n")
    }
  }
  Write-Utf8NoBom -Path $Path -Content $sb.ToString() -NormalizeLf $true
}

$Script:ProfileKeys = @(
  'PROFILE_NAME', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
  'CERT_FILES', 'CERT_EXTRACT_URL', 'CERT_EXTRACT_PROXY', 'TARGETS',
  'NETWORK_SERVICE', 'DETECT_SSIDS', 'DETECT_GATEWAYS', 'DETECT_DNS_SUFFIXES',
  'DETECT_PROXY_REACHABLE', 'DETECT_PRIORITY', 'GOPROXY', 'GOPRIVATE'
)

function New-DefaultProfileData {
  param([string]$Name)
  return @{
    PROFILE_NAME           = $Name
    HTTP_PROXY             = ''
    HTTPS_PROXY            = ''
    ALL_PROXY              = ''
    NO_PROXY               = 'localhost,127.0.0.1,::1'
    CERT_FILES             = ''
    CERT_EXTRACT_URL       = ''
    CERT_EXTRACT_PROXY     = ''
    TARGETS                = 'all'
    NETWORK_SERVICE        = 'auto'
    DETECT_SSIDS           = ''
    DETECT_GATEWAYS        = ''
    DETECT_DNS_SUFFIXES    = ''
    DETECT_PROXY_REACHABLE = 'false'
    DETECT_PRIORITY        = '50'
    GOPROXY                = ''
    GOPRIVATE              = ''
  }
}

function Load-Profile {
  param([string]$Name)
  Test-ProfileName $Name
  $pfile = Get-ProfilePath $Name
  if (-not (Test-Path -LiteralPath $pfile)) {
    Stop-ProxySet "Profile '$Name' not found at $pfile"
  }
  $raw = Read-ConfHashtable $pfile
  $prof = New-DefaultProfileData $Name
  foreach ($k in $Script:ProfileKeys) {
    if ($raw.ContainsKey($k)) {
      $val = $raw[$k]
      if ($k -in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'CERT_EXTRACT_PROXY')) {
        $val = Normalize-ProxyUrl $val
      }
      $prof[$k] = $val
    }
  }
  if (-not $prof['TARGETS']) { $prof['TARGETS'] = 'all' }
  if (-not $prof['DETECT_PRIORITY']) { $prof['DETECT_PRIORITY'] = '50' }
  return $prof
}

function Save-Profile {
  param([string]$Name, [hashtable]$Prof)
  Test-ProfileName $Name
  Ensure-ProxysetDirs
  $pfile = Get-ProfilePath $Name
  Write-ConfHashtable -Path $pfile -Data $Prof -KeyOrder $Script:ProfileKeys -Header "proxyset profile: $Name"
}

function Get-ProfileNames {
  $dir = Join-Path $Script:ProxysetHome 'profiles'
  if (-not (Test-Path -LiteralPath $dir)) { return @() }
  $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.conf' -File -ErrorAction SilentlyContinue)
  $names = New-Object System.Collections.Generic.List[string]
  foreach ($f in $files) {
    $names.Add([System.IO.Path]::GetFileNameWithoutExtension($f.Name))
  }
  return $names.ToArray()
}

function Resolve-DefaultProfileName {
  $defPath = Get-ProfilePath 'default'
  if (Test-Path -LiteralPath $defPath) { return 'default' }
  $all = @(Get-ProfileNames)
  if ($all.Count -eq 1) { return $all[0] }
  return $null
}

# ------------------------------------------------------------------------------
# State Management
# ------------------------------------------------------------------------------
$Script:StateKeys = @(
  'ACTIVE_PROFILE', 'APPLIED_AT', 'APPLIED_TARGETS',
  'OS_CERT_THUMBPRINTS', 'OS_CERT_STORE'
)

function Load-State {
  $s = @{
    ACTIVE_PROFILE      = ''
    APPLIED_AT          = ''
    APPLIED_TARGETS     = ''
    OS_CERT_THUMBPRINTS = ''
    OS_CERT_STORE       = ''
  }
  $raw = Read-ConfHashtable (Get-StatePath)
  foreach ($k in $Script:StateKeys) {
    if ($raw.ContainsKey($k)) { $s[$k] = $raw[$k] }
  }
  return $s
}

function Save-State {
  param([hashtable]$State)
  Ensure-ProxysetDirs
  Write-ConfHashtable -Path (Get-StatePath) -Data $State -KeyOrder $Script:StateKeys -Header 'proxyset active state'
}

# ------------------------------------------------------------------------------
# Pure .NET Certificate Engine (PS 5.1 & 7+ compatible)
# ------------------------------------------------------------------------------
function Get-CertSha256 {
  param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $hash = $sha.ComputeHash($Cert.RawData)
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $hash) {
      [void]$sb.Append($b.ToString('x2'))
    }
    return $sb.ToString()
  } finally {
    $sha.Dispose()
  }
}

function Convert-CertToPem {
  param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
  $b64 = [Convert]::ToBase64String($Cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
  $b64 = ($b64 -replace "`r`n", "`n").TrimEnd("`n")
  return "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n"
}

function Test-CertIsCa {
  param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
  foreach ($ext in $Cert.Extensions) {
    if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
      if ($ext.CertificateAuthority) { return $true }
    }
  }
  return $false
}

function Import-CertPathToProfile {
  param([string]$Profile, [string]$InputPath)
  $srcDir = Join-Path (Get-CertDirFor $Profile) 'source'
  if (-not $Script:DryRun -and (-not (Test-Path -LiteralPath $srcDir))) {
    New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
  }

  if (Test-Path -LiteralPath $InputPath -PathType Container) {
    $files = Get-ChildItem -LiteralPath $InputPath -File | Where-Object { $_.Extension -match '^\.(pem|crt|cer|der)$' }
    $cnt = 0
    foreach ($f in $files) {
      Import-CertPathToProfile -Profile $Profile -InputPath $f.FullName
      $cnt++
    }
    if ($cnt -eq 0) { Write-LogWarn "No certificate files found in directory: $InputPath" }
    return
  }

  if (-not (Test-Path -LiteralPath $InputPath -PathType Leaf)) {
    Stop-ProxySet "Certificate file not found: $InputPath"
  }

  $rawBytes = [System.IO.File]::ReadAllBytes($InputPath)
  $rawText = [System.Text.Encoding]::UTF8.GetString($rawBytes)
  $certs = New-Object System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]

  if ($rawText -match '-----BEGIN CERTIFICATE-----') {
    $matches = [regex]::Matches($rawText, '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
    foreach ($m in $matches) {
      $b64 = ($m.Groups[1].Value -replace '\s+', '')
      $der = [Convert]::FromBase64String($b64)
      $x2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
      $certs.Add($x2)
    }
  } else {
    $x2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $rawBytes)
    $certs.Add($x2)
  }

  if ($certs.Count -eq 0) {
    Stop-ProxySet "No valid X.509 certificates found in $InputPath"
  }

  foreach ($c in $certs) {
    $sha = Get-CertSha256 $c
    $dest = Join-Path $srcDir "$sha.pem"
    if ($Script:DryRun) {
      Write-LogDry "Would import cert $($c.Subject) ($sha) -> $dest"
    } else {
      $pem = Convert-CertToPem $c
      Write-Utf8NoBom -Path $dest -Content $pem -NormalizeLf $true
      Write-LogOk "Imported cert $($c.Subject) [sha256:$($sha.Substring(0, 12))...]"
    }
  }
}

function Find-SystemJavaCacerts {
  $jh = $env:JAVA_HOME
  if (-not $jh) {
    $javaCmd = Get-Command java -ErrorAction SilentlyContinue
    if ($javaCmd) {
      $props = & java -XshowSettings:properties -version 2>&1
      foreach ($line in $props) {
        if ($line -match '^\s*java\.home\s*=\s*(.+)$') {
          $jh = $Matches[1].Trim()
          break
        }
      }
    }
  }
  if (-not $jh) { return $null }
  foreach ($rel in @('lib\security\cacerts', 'jre\lib\security\cacerts', 'lib/security/cacerts', 'jre/lib/security/cacerts')) {
    $cand = Join-Path $jh $rel
    if (Test-Path -LiteralPath $cand) { return $cand }
  }
  return $null
}

function Rebuild-ProfileCerts {
  param([string]$Profile)
  Test-ProfileName $Profile
  $cdir = Get-CertDirFor $Profile
  $srcDir = Join-Path $cdir 'source'
  $extraPath = Join-Path $cdir 'extra-ca.pem'
  $bundlePath = Join-Path $cdir 'ca-bundle.pem'
  $jksPath = Join-Path $cdir 'cacerts.jks'

  if ($Script:DryRun) {
    Write-LogDry "Would rebuild certificate bundles in $cdir"
    return
  }

  if (-not (Test-Path -LiteralPath $srcDir)) {
    New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
  }

  $pemFiles = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue | Sort-Object Name)
  if ($pemFiles.Count -eq 0) {
    foreach ($rm in @($extraPath, $bundlePath, $jksPath)) {
      if (Test-Path -LiteralPath $rm) { Remove-Item -LiteralPath $rm -Force }
    }
    return
  }

  $extraSb = New-Object System.Text.StringBuilder
  foreach ($pf in $pemFiles) {
    $txt = [System.IO.File]::ReadAllText($pf.FullName)
    [void]$extraSb.Append(($txt -replace "`r`n", "`n").TrimEnd("`n"))
    [void]$extraSb.Append("`n")
  }
  Write-Utf8NoBom -Path $extraPath -Content $extraSb.ToString() -NormalizeLf $true

  # Build full ca-bundle.pem = OS root certs + extra-ca.pem
  $bundleSb = New-Object System.Text.StringBuilder
  if ($Script:IsWin) {
    $seen = @{}
    $now = Get-Date
    foreach ($storeLoc in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
      $storeCerts = Get-ChildItem -Path $storeLoc -ErrorAction SilentlyContinue
      foreach ($sc in $storeCerts) {
        if ($sc.NotAfter -lt $now) { continue }
        $tp = $sc.Thumbprint
        if ($seen.ContainsKey($tp)) { continue }
        $seen[$tp] = $true
        [void]$bundleSb.Append((Convert-CertToPem $sc))
      }
    }
  } else {
    foreach ($unixBase in @('/etc/ssl/cert.pem', '/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt')) {
      if (Test-Path -LiteralPath $unixBase) {
        [void]$bundleSb.Append(([System.IO.File]::ReadAllText($unixBase) -replace "`r`n", "`n"))
        [void]$bundleSb.Append("`n")
        break
      }
    }
  }
  [void]$bundleSb.Append($extraSb.ToString())
  Write-Utf8NoBom -Path $bundlePath -Content $bundleSb.ToString() -NormalizeLf $true
  Write-LogOk "Rebuilt certs: $extraPath and $bundlePath"

  # Java cacerts.jks
  $keytool = Get-Command keytool -ErrorAction SilentlyContinue
  if ($keytool) {
    $sysCacerts = Find-SystemJavaCacerts
    if ($sysCacerts -and (Test-Path -LiteralPath $sysCacerts)) {
      $tmpJks = "$jksPath.tmp"
      Copy-Item -LiteralPath $sysCacerts -Destination $tmpJks -Force
      $idx = 0
      foreach ($pf in $pemFiles) {
        $idx++
        $alias = "proxyset-$Profile-$idx"
        & keytool -delete -alias $alias -keystore $tmpJks -storepass changeit 2>$null | Out-Null
        & keytool -importcert -noprompt -trustcacerts -alias $alias -file $pf.FullName -keystore $tmpJks -storepass changeit 2>$null | Out-Null
      }
      Move-Item -LiteralPath $tmpJks -Destination $jksPath -Force
      Write-LogOk "Rebuilt Java truststore copy: $jksPath"
    }
  }
}

function Invoke-CertExtract {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $proxyUrl = ''
  $targetUrl = ''
  $outFile = ''
  $profile = ''

  $i = 0
  while ($i -lt $SubArgs.Count) {
    $a = $SubArgs[$i]
    switch ($a) {
      { $_ -in @('--proxy', '-Proxy') }         { $proxyUrl = Normalize-ProxyUrl $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--url', '-Url') }             { $targetUrl = $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--out', '-Out') }             { $outFile = $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--profile', '-Profile') }     { $profile = $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--all', '-All') }             { $Script:CertAll = $true; $i++; continue }
      { $_ -in @('--force', '-Force') }         { $Script:CertForce = $true; $i++; continue }
      { $_ -in @('--yes', '-y', '-Yes') }       { $Script:AssumeYes = $true; $i++; continue }
      default { Stop-ProxySet "Unknown option for cert extract: $a" }
    }
  }

  if ($profile) {
    Test-ProfileName $profile
    $pfile = Get-ProfilePath $profile
    if (Test-Path -LiteralPath $pfile) {
      $prof = Load-Profile $profile
      if (-not $targetUrl) { $targetUrl = $prof['CERT_EXTRACT_URL'] }
      if (-not $proxyUrl) {
        if ($prof['CERT_EXTRACT_PROXY']) { $proxyUrl = $prof['CERT_EXTRACT_PROXY'] }
        elseif ($prof['HTTPS_PROXY']) { $proxyUrl = $prof['HTTPS_PROXY'] }
        else { $proxyUrl = $prof['HTTP_PROXY'] }
      }
    }
  }

  if (-not $targetUrl) {
    if ($proxyUrl) { $targetUrl = 'https://example.com' }
    else { Stop-ProxySet "Specify --url <https-url> (or --profile with CERT_EXTRACT_URL)" }
  }
  if ($targetUrl -notmatch '^https?://') { $targetUrl = "https://$targetUrl" }

  $tu = [System.Uri]$targetUrl
  $tHost = $tu.Host.Trim('[', ']')
  $tPort = if ($tu.Port -gt 0) { $tu.Port } else { 443 }

  $pHost = ''; $pPort = 0; $pUser = ''; $pPass = ''
  if ($proxyUrl) {
    $pu = Parse-ProxyUrl $proxyUrl
    $pHost = $pu.Host
    $pPort = $pu.Port
    $pUser = $pu.User
    $pPass = $pu.Pass
  }

  Write-LogInfo ("Extracting TLS certificate chain from $targetUrl" + $(if ($proxyUrl) { " via $(Mask-ProxyUrl $proxyUrl)" } else { '' }) + "...")
  $captured = [ProxySetTlsProbe]::FetchChain($tHost, $tPort, $pHost, $pPort, $pUser, $pPass, 12000)

  $anyCa = $false
  foreach ($item in $captured) {
    if ($item.IsCA) { $anyCa = $true; break }
  }

  $selected = New-Object System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]
  $seenSha = @{}
  foreach ($item in $captured) {
    $x2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $item.RawData)
    $sha = Get-CertSha256 $x2
    if ($seenSha.ContainsKey($sha)) { continue }

    $include = $false
    if ($Script:CertAll) {
      if ($anyCa) { $include = $item.IsCA } else { $include = $true }
    } elseif ($anyCa) {
      if ($item.IsCA -and (-not $item.ChainTrusted)) { $include = $true }
    } else {
      $isSelfSigned = ($x2.Subject -eq $x2.Issuer)
      if ($isSelfSigned -or $Script:CertForce -or (-not $item.ChainTrusted)) { $include = $true }
    }

    if ($include) {
      $seenSha[$sha] = $true
      $selected.Add($x2)
    }
  }

  if ($selected.Count -eq 0) {
    Write-LogOk "Target TLS chain already appears trusted by system roots (use --all or --force to extract anyway)."
    return
  }

  Write-Host "`nDiscovered certificate(s) to trust:"
  $idx = 0
  foreach ($c in $selected) {
    $idx++
    $flag = if (Test-CertIsCa $c) { 'CA:TRUE' } else { 'Leaf' }
    Write-Host ("  [{0}] Subject : {1}" -f $idx, $c.Subject)
    Write-Host ("      Issuer  : {0}" -f $c.Issuer)
    Write-Host ("      Expires : {0} ({1})" -f $c.NotAfter.ToString('u'), $flag)
    Write-Host ("      SHA-256 : {0}" -f (Get-CertSha256 $c))
  }

  if (-not (Confirm-Action "Trust and save these certificate(s)? [y/N]")) {
    Write-LogWarn "Certificate extraction cancelled by user."
    exit 1
  }

  if ($outFile) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in $selected) { [void]$sb.Append((Convert-CertToPem $c)) }
    Write-Utf8NoBom -Path $outFile -Content $sb.ToString() -NormalizeLf $true
    if (-not $Script:DryRun) { Write-LogOk "Saved extracted certificates to $outFile" }
  }

  if ($profile) {
    $srcDir = Join-Path (Get-CertDirFor $profile) 'source'
    if (-not $Script:DryRun -and (-not (Test-Path -LiteralPath $srcDir))) {
      New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
    }
    foreach ($c in $selected) {
      $sha = Get-CertSha256 $c
      $dest = Join-Path $srcDir "$sha.pem"
      Write-Utf8NoBom -Path $dest -Content (Convert-CertToPem $c) -NormalizeLf $true
      if (-not $Script:DryRun) { Write-LogOk "Imported cert $($c.Subject) into profile '$profile'" }
    }
    Rebuild-ProfileCerts $profile
  }
}

function Invoke-CertExportOs {
  param([string]$Profile, [string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  Test-ProfileName $Profile
  $pattern = ''
  $i = 0
  while ($i -lt $SubArgs.Count) {
    if ($SubArgs[$i] -in @('--match', '-Match')) {
      $pattern = $SubArgs[$i + 1]; $i += 2
    } else {
      Stop-ProxySet "Unknown option for cert export-os: $($SubArgs[$i])"
    }
  }
  if (-not $pattern) { Stop-ProxySet "Specify --match <pattern> to filter OS certificates" }
  if (-not $Script:IsWin) { Stop-ProxySet "cert export-os in proxyset.ps1 requires Windows Certificate Store" }

  $srcDir = Join-Path (Get-CertDirFor $Profile) 'source'
  if (-not $Script:DryRun -and (-not (Test-Path -LiteralPath $srcDir))) {
    New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
  }

  $matched = 0
  foreach ($storeLoc in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
    $certs = Get-ChildItem -Path $storeLoc -ErrorAction SilentlyContinue
    foreach ($c in $certs) {
      if (($c.Subject -match $pattern) -or ($c.Issuer -match $pattern)) {
        $sha = Get-CertSha256 $c
        $dest = Join-Path $srcDir "$sha.pem"
        Write-Utf8NoBom -Path $dest -Content (Convert-CertToPem $c) -NormalizeLf $true
        $matched++
      }
    }
  }
  if ($matched -eq 0) { Stop-ProxySet "No OS certificates matched pattern '$pattern'" }
  Rebuild-ProfileCerts $Profile
  Write-LogOk "Exported $matched matching certificate(s) into profile '$Profile'"
}

function Invoke-CertList {
  param([string]$Profile)
  if (-not $Profile) {
    $st = Load-State
    $Profile = $st['ACTIVE_PROFILE']
    if (-not $Profile) { $Profile = Resolve-DefaultProfileName }
  }
  if (-not $Profile) { Stop-ProxySet "Specify a profile: proxyset cert list <profile>" }
  Test-ProfileName $Profile
  $srcDir = Join-Path (Get-CertDirFor $Profile) 'source'
  if (-not (Test-Path -LiteralPath $srcDir)) {
    Write-LogInfo "No certificates stored for profile '$Profile'."
    return
  }
  $files = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)
  if ($files.Count -eq 0) {
    Write-LogInfo "No certificates stored for profile '$Profile'."
    return
  }
  $idx = 0
  $now = Get-Date
  foreach ($f in $files) {
    $idx++
    $raw = [System.IO.File]::ReadAllText($f.FullName)
    $m = [regex]::Match($raw, '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
    if (-not $m.Success) { continue }
    $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s+', ''))
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
    $days = [int]($c.NotAfter - $now).TotalDays
    Write-Host "[$idx] $($f.Name)"
    Write-Host "    Subject : $($c.Subject)"
    Write-Host "    Issuer  : $($c.Issuer)"
    Write-Host "    Expires : $($c.NotAfter.ToString('u')) ($days days remaining)"
    Write-Host "    SHA-256 : $(Get-CertSha256 $c)"
  }
}

# ------------------------------------------------------------------------------
# Windows OS Trust Store Install / Uninstall
# ------------------------------------------------------------------------------
function Test-IsElevated {
  if (-not $Script:IsWin) { return $false }
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Install-OsCertsForProfile {
  param([string]$Profile, [hashtable]$State)
  if (-not $Script:IsWin) { return }
  $srcDir = Join-Path (Get-CertDirFor $Profile) 'source'
  if (-not (Test-Path -LiteralPath $srcDir)) { return }
  $files = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)
  if ($files.Count -eq 0) { return }

  $storeLoc = [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  $storeName = 'CurrentUser\Root'
  if ($Script:SystemWide -or (Test-IsElevated)) {
    $storeLoc = [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    $storeName = 'LocalMachine\Root'
  }
  $State['OS_CERT_STORE'] = $storeName

  $tps = New-Object System.Collections.Generic.List[string]
  if ($State['OS_CERT_THUMBPRINTS']) {
    foreach ($t in $State['OS_CERT_THUMBPRINTS'].Split(',')) {
      if ($t) { $tps.Add($t) }
    }
  }

  $store = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, $storeLoc)
  try {
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($f in $files) {
      $raw = [System.IO.File]::ReadAllText($f.FullName)
      $m = [regex]::Match($raw, '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
      if (-not $m.Success) { continue }
      $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s+', ''))
      $x2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
      $existing = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $x2.Thumbprint, $false)
      if ($existing.Count -eq 0) {
        if ($Script:DryRun) {
          Write-LogDry "Would add certificate $($x2.Thumbprint) to $storeName"
        } else {
          $store.Add($x2)
          Write-LogOk "Trusted certificate in $storeName`: $($x2.Subject)"
        }
      }
      if (-not ($tps -contains $x2.Thumbprint)) { $tps.Add($x2.Thumbprint) }
    }
  } finally {
    $store.Close()
  }
  $State['OS_CERT_THUMBPRINTS'] = ($tps -join ',')
}

function Uninstall-OsCerts {
  param([string]$TargetProfile = '')
  if (-not $Script:IsWin) { return }
  $st = Load-State
  $storeName = if ($st['OS_CERT_STORE']) { $st['OS_CERT_STORE'] } else { 'CurrentUser\Root' }
  $storeLoc = if ($storeName -eq 'LocalMachine\Root' -or $Script:SystemWide) {
    [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
  } else {
    [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  }

  $tps = New-Object System.Collections.Generic.List[string]
  if ($TargetProfile) {
    $srcDir = Join-Path (Get-CertDirFor $TargetProfile) 'source'
    foreach ($f in @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)) {
      $raw = [System.IO.File]::ReadAllText($f.FullName)
      $m = [regex]::Match($raw, '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
      if ($m.Success) {
        $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s+', ''))
        $x2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
        $tps.Add($x2.Thumbprint)
      }
    }
  } elseif ($st['OS_CERT_THUMBPRINTS']) {
    foreach ($t in $st['OS_CERT_THUMBPRINTS'].Split(',')) { if ($t) { $tps.Add($t) } }
  }
  if ($tps.Count -eq 0) { return }

  $store = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, $storeLoc)
  try {
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($tp in $tps) {
      $found = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $tp, $false)
      foreach ($fc in $found) {
        if ($Script:DryRun) { Write-LogDry "Would remove certificate $tp from $storeName" }
        else { $store.Remove($fc); Write-LogOk "Removed certificate $tp from $storeName" }
      }
    }
  } finally {
    $store.Close()
  }
  if (-not $TargetProfile -and (-not $Script:DryRun)) {
    $st['OS_CERT_THUMBPRINTS'] = ''
    Save-State $st
  }
}

# ------------------------------------------------------------------------------
# Backup & Target Helpers
# ------------------------------------------------------------------------------
$Script:EnvVarNames = @(
  'HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy',
  'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy',
  'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'PIP_CERT',
  'NODE_EXTRA_CA_CERTS', 'AWS_CA_BUNDLE', 'DENO_CERT', 'CARGO_HTTP_CAINFO',
  'GIT_SSL_CAINFO', 'UV_NATIVE_TLS', 'GOPROXY', 'GOPRIVATE'
)

function Test-TargetEnabled {
  param([string]$Want, [string]$TargetsCsv)
  $t = if ($TargetsCsv) { $TargetsCsv.ToLowerInvariant() } else { 'all' }
  $parts = $t.Split(',') | ForEach-Object { $_.Trim() }
  return (($parts -contains 'all') -or ($parts -contains $Want.ToLowerInvariant()))
}

function Backup-TargetsToDir {
  param([string]$Bdir, [string]$EffTargets = 'all')
  if ($Script:DryRun) { return }
  if (-not (Test-Path -LiteralPath $Bdir)) {
    New-Item -ItemType Directory -Path $Bdir -Force | Out-Null
  }

  # 1. Env snapshot (User env on Windows, process env otherwise)
  $envSnap = @{}
  foreach ($v in $Script:EnvVarNames) {
    $val = $null
    if ($Script:IsWin) {
      $val = [Environment]::GetEnvironmentVariable($v, 'User')
    } else {
      $val = [Environment]::GetEnvironmentVariable($v)
    }
    if ($null -eq $val -or $val -eq '') { $envSnap[$v] = '__UNSET__' }
    else { $envSnap[$v] = $val }
  }
  Write-ConfHashtable -Path (Join-Path $Bdir 'env.snapshot') -Data $envSnap -KeyOrder $Script:EnvVarNames

  # 2. WinINET snapshot (only when os-proxy target is enabled)
  if ($Script:IsWin -and (Test-TargetEnabled 'os-proxy' $EffTargets)) {
    $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $inet = @{}
    if (Test-Path $regPath) {
      $props = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
      $inet['ProxyEnable'] = if ($null -ne $props.ProxyEnable) { [string]$props.ProxyEnable } else { '0' }
      $inet['ProxyServer'] = if ($props.ProxyServer) { [string]$props.ProxyServer } else { '__UNSET__' }
      $inet['ProxyOverride'] = if ($props.ProxyOverride) { [string]$props.ProxyOverride } else { '__UNSET__' }
    }
    Write-ConfHashtable -Path (Join-Path $Bdir 'wininet.snapshot') -Data $inet -KeyOrder @('ProxyEnable', 'ProxyServer', 'ProxyOverride')
  }

  # 3. Git snapshot
  if (Get-Command git -ErrorAction SilentlyContinue) {
    $gitSnap = @{}
    foreach ($gk in @('http.proxy', 'https.proxy', 'http.sslcainfo')) {
      $gv = & git config --global --get $gk 2>$null
      if ($LASTEXITCODE -eq 0 -and $gv) { $gitSnap[$gk] = [string]$gv }
      else { $gitSnap[$gk] = '__UNSET__' }
    }
    Write-ConfHashtable -Path (Join-Path $Bdir 'git.snapshot') -Data $gitSnap -KeyOrder @('http.proxy', 'https.proxy', 'http.sslcainfo')
  }

  # 4. NPM snapshot
  if (Get-Command npm -ErrorAction SilentlyContinue) {
    $npmSnap = @{}
    foreach ($nk in @('proxy', 'https-proxy', 'noproxy', 'cafile')) {
      $nv = (& npm config get $nk 2>$null)
      if ([string]::IsNullOrWhiteSpace($nv) -or $nv -eq 'null' -or $nv -eq 'undefined') {
        $npmSnap[$nk] = '__UNSET__'
      } else {
        $npmSnap[$nk] = [string]$nv
      }
    }
    Write-ConfHashtable -Path (Join-Path $Bdir 'npm.snapshot') -Data $npmSnap -KeyOrder @('proxy', 'https-proxy', 'noproxy', 'cafile')
  }

  # 5. PIP snapshot
  $pipCmd = Get-Command pip3 -ErrorAction SilentlyContinue
  if (-not $pipCmd) { $pipCmd = Get-Command pip -ErrorAction SilentlyContinue }
  if ($pipCmd) {
    $pipSnap = @{}
    foreach ($pk in @('global.proxy', 'global.cert')) {
      $pv = & $pipCmd.Source config get $pk 2>$null
      if ($LASTEXITCODE -eq 0 -and $pv) { $pipSnap[$pk] = [string]$pv }
      else { $pipSnap[$pk] = '__UNSET__' }
    }
    Write-ConfHashtable -Path (Join-Path $Bdir 'pip.snapshot') -Data $pipSnap -KeyOrder @('global.proxy', 'global.cert')
  }

  # 6. Curlrc, Gradle, Docker
  $curlPath = Join-Path $Script:HomeDir '.curlrc'
  if (Test-Path -LiteralPath $curlPath) {
    Write-ConfHashtable -Path (Join-Path $Bdir 'curlrc.meta') -Data @{ EXISTED = '1' } -KeyOrder @('EXISTED')
    Copy-Item -LiteralPath $curlPath -Destination (Join-Path $Bdir 'curlrc.bak') -Force
  } else {
    Write-ConfHashtable -Path (Join-Path $Bdir 'curlrc.meta') -Data @{ EXISTED = '0' } -KeyOrder @('EXISTED')
  }

  $gradlePath = Join-Path (Join-Path $Script:HomeDir '.gradle') 'gradle.properties'
  if (Test-Path -LiteralPath $gradlePath) {
    Write-ConfHashtable -Path (Join-Path $Bdir 'gradle.meta') -Data @{ EXISTED = '1' } -KeyOrder @('EXISTED')
    Copy-Item -LiteralPath $gradlePath -Destination (Join-Path $Bdir 'gradle.properties.bak') -Force
  } else {
    Write-ConfHashtable -Path (Join-Path $Bdir 'gradle.meta') -Data @{ EXISTED = '0' } -KeyOrder @('EXISTED')
  }

  $dockerPath = Join-Path (Join-Path $Script:HomeDir '.docker') 'config.json'
  if (Test-Path -LiteralPath $dockerPath) {
    Write-ConfHashtable -Path (Join-Path $Bdir 'docker.meta') -Data @{ EXISTED = '1' } -KeyOrder @('EXISTED')
    Copy-Item -LiteralPath $dockerPath -Destination (Join-Path $Bdir 'docker.config.json.bak') -Force
  } else {
    Write-ConfHashtable -Path (Join-Path $Bdir 'docker.meta') -Data @{ EXISTED = '0' } -KeyOrder @('EXISTED')
  }

  # 7. Go env
  if (Get-Command go -ErrorAction SilentlyContinue) {
    $goSnap = @{}
    foreach ($gk in @('GOPROXY', 'GOPRIVATE')) {
      $gv = & go env $gk 2>$null
      $goSnap[$gk] = if ($gv) { [string]$gv } else { '' }
    }
    Write-ConfHashtable -Path (Join-Path $Bdir 'go.snapshot') -Data $goSnap -KeyOrder @('GOPROXY', 'GOPRIVATE')
  }
}

# ------------------------------------------------------------------------------
# Target Handlers: Apply & Restore
# ------------------------------------------------------------------------------
function Apply-TargetEnv {
  param([string]$Profile, [hashtable]$Prof)
  $cdir = Get-CertDirFor $Profile
  $extraPem = Join-Path $cdir 'extra-ca.pem'
  $bundlePem = Join-Path $cdir 'ca-bundle.pem'
  $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'

  $vars = @{}
  $vars['PROXYSET_ACTIVE_PROFILE'] = $Profile
  $vars['HTTP_PROXY'] = $Prof['HTTP_PROXY']
  $vars['http_proxy'] = $Prof['HTTP_PROXY']
  $vars['HTTPS_PROXY'] = $Prof['HTTPS_PROXY']
  $vars['https_proxy'] = $Prof['HTTPS_PROXY']
  $vars['ALL_PROXY'] = $Prof['ALL_PROXY']
  $vars['all_proxy'] = $Prof['ALL_PROXY']
  $vars['NO_PROXY'] = $Prof['NO_PROXY']
  $vars['no_proxy'] = $Prof['NO_PROXY']

  if ((Test-Path -LiteralPath $extraPem) -and (Test-Path -LiteralPath $bundlePem)) {
    $vars['NODE_EXTRA_CA_CERTS'] = $extraPem
    $vars['SSL_CERT_FILE'] = $bundlePem
    $vars['REQUESTS_CA_BUNDLE'] = $bundlePem
    $vars['CURL_CA_BUNDLE'] = $bundlePem
    $vars['PIP_CERT'] = $bundlePem
    $vars['AWS_CA_BUNDLE'] = $bundlePem
    $vars['DENO_CERT'] = $bundlePem
    $vars['CARGO_HTTP_CAINFO'] = $bundlePem
    $vars['GIT_SSL_CAINFO'] = $bundlePem
    $vars['UV_NATIVE_TLS'] = 'true'
  } else {
    foreach ($ck in @('NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'PIP_CERT', 'AWS_CA_BUNDLE', 'DENO_CERT', 'CARGO_HTTP_CAINFO', 'GIT_SSL_CAINFO', 'UV_NATIVE_TLS')) {
      $vars[$ck] = ''
    }
  }
  if ($Prof['GOPROXY']) { $vars['GOPROXY'] = $Prof['GOPROXY'] }
  if ($Prof['GOPRIVATE']) { $vars['GOPRIVATE'] = $Prof['GOPRIVATE'] }

  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("# Generated by proxyset (profile: $Profile)`n")
  foreach ($k in $vars.Keys) {
    $val = $vars[$k]
    if ([string]::IsNullOrEmpty($val)) {
      [void]$sb.Append("Remove-Item -Path `"Env:$k`" -ErrorAction SilentlyContinue`n")
      if ($Script:IsWin -and (-not $Script:DryRun) -and $k -ne 'PROXYSET_ACTIVE_PROFILE') {
        [Environment]::SetEnvironmentVariable($k, $null, 'User')
      }
    } else {
      $escaped = $val -replace "'", "''"
      [void]$sb.Append("`$env:$k = '$escaped'`n")
      if ($Script:IsWin -and (-not $Script:DryRun) -and $k -ne 'PROXYSET_ACTIVE_PROFILE') {
        [Environment]::SetEnvironmentVariable($k, $val, 'User')
      }
    }
  }

  Write-Utf8NoBom -Path $envPs1 -Content $sb.ToString() -NormalizeLf $true
  if ($Script:IsWin -and (-not $Script:DryRun)) {
    [ProxySetNative]::RefreshEnvironmentAndProxy()
  }
  if (-not $Script:DryRun) { Write-LogOk "Updated env script: $envPs1" }
}

function Restore-TargetEnv {
  param([string]$Bdir)
  $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
  $snap = Read-ConfHashtable (Join-Path $Bdir 'env.snapshot')
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("# Generated by proxyset (inactive)`n")
  [void]$sb.Append("Remove-Item -Path 'Env:PROXYSET_ACTIVE_PROFILE' -ErrorAction SilentlyContinue`n")

  foreach ($v in $Script:EnvVarNames) {
    $val = if ($snap.ContainsKey($v)) { $snap[$v] } else { '__UNSET__' }
    if ($val -eq '__UNSET__' -or [string]::IsNullOrEmpty($val)) {
      [void]$sb.Append("Remove-Item -Path `"Env:$v`" -ErrorAction SilentlyContinue`n")
      if ($Script:IsWin -and (-not $Script:DryRun)) {
        [Environment]::SetEnvironmentVariable($v, $null, 'User')
      }
    } else {
      $escaped = $val -replace "'", "''"
      [void]$sb.Append("`$env:$v = '$escaped'`n")
      if ($Script:IsWin -and (-not $Script:DryRun)) {
        [Environment]::SetEnvironmentVariable($v, $val, 'User')
      }
    }
  }
  Write-Utf8NoBom -Path $envPs1 -Content $sb.ToString() -NormalizeLf $true
  if ($Script:IsWin -and (-not $Script:DryRun)) {
    [ProxySetNative]::RefreshEnvironmentAndProxy()
  }
  if (-not $Script:DryRun) { Write-LogOk "Reset env script: $envPs1" }
}

function Apply-TargetOsProxy {
  param([hashtable]$Prof)
  if (-not $Script:IsWin) { return }
  $proxySrv = Format-WinInetProxyServer $Prof['HTTP_PROXY'] $Prof['HTTPS_PROXY']
  $bypass = Format-WinInetBypass $Prof['NO_PROXY']
  $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  if ($Script:DryRun) {
    Write-LogDry "Would set WinINET ProxyEnable=1, ProxyServer='$proxySrv', ProxyOverride='$bypass'"
    return
  }
  if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
  if ($proxySrv) {
    Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -Path $regPath -Name 'ProxyServer' -Value $proxySrv -Type String
    Set-ItemProperty -Path $regPath -Name 'ProxyOverride' -Value $bypass -Type String
  } else {
    Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Value 0 -Type DWord
  }
  if ($Script:SystemWide -and (Test-IsElevated) -and $proxySrv) {
    & netsh winhttp set proxy "proxy-server=$proxySrv" "bypass-list=$bypass" | Out-Null
  }
  [ProxySetNative]::RefreshEnvironmentAndProxy()
  Write-LogOk "Configured Windows WinINET proxy ($proxySrv)"
}

function Restore-TargetOsProxy {
  param([string]$Bdir)
  if (-not $Script:IsWin) { return }
  $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  if ($Script:DryRun) {
    Write-LogDry "Would restore Windows WinINET proxy settings"
    return
  }
  $snap = Read-ConfHashtable (Join-Path $Bdir 'wininet.snapshot')
  $enable = if ($snap.ContainsKey('ProxyEnable')) { [int]$snap['ProxyEnable'] } else { 0 }
  Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Value $enable -Type DWord
  if ($snap.ContainsKey('ProxyServer') -and $snap['ProxyServer'] -ne '__UNSET__') {
    Set-ItemProperty -Path $regPath -Name 'ProxyServer' -Value $snap['ProxyServer'] -Type String
  } else {
    Remove-ItemProperty -Path $regPath -Name 'ProxyServer' -ErrorAction SilentlyContinue
  }
  if ($snap.ContainsKey('ProxyOverride') -and $snap['ProxyOverride'] -ne '__UNSET__') {
    Set-ItemProperty -Path $regPath -Name 'ProxyOverride' -Value $snap['ProxyOverride'] -Type String
  } else {
    Remove-ItemProperty -Path $regPath -Name 'ProxyOverride' -ErrorAction SilentlyContinue
  }
  if ($Script:SystemWide -and (Test-IsElevated)) {
    & netsh winhttp reset proxy | Out-Null
  }
  [ProxySetNative]::RefreshEnvironmentAndProxy()
  Write-LogOk "Restored Windows WinINET proxy settings"
}

function Apply-TargetGit {
  param([string]$Profile, [hashtable]$Prof)
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return }
  $bundlePem = Join-Path (Get-CertDirFor $Profile) 'ca-bundle.pem'
  if ($Script:DryRun) {
    Write-LogDry "Would configure git global proxy/sslCAInfo"
    return
  }
  if ($Prof['HTTP_PROXY']) { & git config --global http.proxy $Prof['HTTP_PROXY'] }
  else { & git config --global --unset-all http.proxy 2>$null | Out-Null }

  if ($Prof['HTTPS_PROXY']) { & git config --global https.proxy $Prof['HTTPS_PROXY'] }
  else { & git config --global --unset-all https.proxy 2>$null | Out-Null }

  if (Test-Path -LiteralPath $bundlePem) {
    $gitCa = $bundlePem -replace '\\', '/'
    & git config --global http.sslCAInfo $gitCa
  } else {
    & git config --global --unset-all http.sslCAInfo 2>$null | Out-Null
  }
  Write-LogOk "Configured git global proxy/CA"
}

function Restore-TargetGit {
  param([string]$Bdir)
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return }
  if ($Script:DryRun) { Write-LogDry "Would restore git global config"; return }
  $snap = Read-ConfHashtable (Join-Path $Bdir 'git.snapshot')
  foreach ($gk in @('http.proxy', 'https.proxy', 'http.sslcainfo')) {
    $val = if ($snap.ContainsKey($gk)) { $snap[$gk] } else { '__UNSET__' }
    if ($val -eq '__UNSET__' -or [string]::IsNullOrEmpty($val)) {
      & git config --global --unset-all $gk 2>$null | Out-Null
    } else {
      & git config --global $gk $val
    }
  }
  Write-LogOk "Restored git global config"
}

function Apply-TargetNode {
  param([string]$Profile, [hashtable]$Prof)
  $bundlePem = Join-Path (Get-CertDirFor $Profile) 'ca-bundle.pem'
  if (Get-Command npm -ErrorAction SilentlyContinue) {
    if ($Script:DryRun) { Write-LogDry "Would configure npm proxy/cafile" }
    else {
      if ($Prof['HTTP_PROXY']) { & npm config set proxy $Prof['HTTP_PROXY'] 2>$null | Out-Null }
      if ($Prof['HTTPS_PROXY']) { & npm config set https-proxy $Prof['HTTPS_PROXY'] 2>$null | Out-Null }
      if ($Prof['NO_PROXY']) { & npm config set noproxy $Prof['NO_PROXY'] 2>$null | Out-Null }
      if (Test-Path -LiteralPath $bundlePem) { & npm config set cafile $bundlePem 2>$null | Out-Null }
      Write-LogOk "Configured npm proxy/CA"
    }
  }
  if ((Get-Command pnpm -ErrorAction SilentlyContinue) -and (-not $Script:DryRun)) {
    if ($Prof['HTTP_PROXY']) { & pnpm config set proxy $Prof['HTTP_PROXY'] 2>$null | Out-Null }
    if ($Prof['HTTPS_PROXY']) { & pnpm config set https-proxy $Prof['HTTPS_PROXY'] 2>$null | Out-Null }
    if (Test-Path -LiteralPath $bundlePem) { & pnpm config set cafile $bundlePem 2>$null | Out-Null }
  }
}

function Restore-TargetNode {
  param([string]$Bdir)
  if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { return }
  if ($Script:DryRun) { Write-LogDry "Would restore npm config"; return }
  $snap = Read-ConfHashtable (Join-Path $Bdir 'npm.snapshot')
  foreach ($nk in @('proxy', 'https-proxy', 'noproxy', 'cafile')) {
    $val = if ($snap.ContainsKey($nk)) { $snap[$nk] } else { '__UNSET__' }
    if ($val -eq '__UNSET__' -or [string]::IsNullOrEmpty($val)) {
      & npm config delete $nk 2>$null | Out-Null
    } else {
      & npm config set $nk $val 2>$null | Out-Null
    }
  }
  Write-LogOk "Restored npm config"
}

function Apply-TargetPython {
  param([string]$Profile, [hashtable]$Prof)
  $pipCmd = Get-Command pip3 -ErrorAction SilentlyContinue
  if (-not $pipCmd) { $pipCmd = Get-Command pip -ErrorAction SilentlyContinue }
  if (-not $pipCmd) { return }
  $bundlePem = Join-Path (Get-CertDirFor $Profile) 'ca-bundle.pem'
  if ($Script:DryRun) { Write-LogDry "Would configure pip global.proxy/global.cert"; return }
  $pproxy = if ($Prof['HTTPS_PROXY']) { $Prof['HTTPS_PROXY'] } else { $Prof['HTTP_PROXY'] }
  if ($pproxy) { & $pipCmd.Source config set global.proxy $pproxy 2>$null | Out-Null }
  if (Test-Path -LiteralPath $bundlePem) { & $pipCmd.Source config set global.cert $bundlePem 2>$null | Out-Null }
  Write-LogOk "Configured pip proxy/CA"
}

function Restore-TargetPython {
  param([string]$Bdir)
  $pipCmd = Get-Command pip3 -ErrorAction SilentlyContinue
  if (-not $pipCmd) { $pipCmd = Get-Command pip -ErrorAction SilentlyContinue }
  if (-not $pipCmd) { return }
  if ($Script:DryRun) { Write-LogDry "Would restore pip config"; return }
  $snap = Read-ConfHashtable (Join-Path $Bdir 'pip.snapshot')
  foreach ($pk in @('global.proxy', 'global.cert')) {
    $val = if ($snap.ContainsKey($pk)) { $snap[$pk] } else { '__UNSET__' }
    if ($val -eq '__UNSET__' -or [string]::IsNullOrEmpty($val)) {
      & $pipCmd.Source config unset $pk 2>$null | Out-Null
    } else {
      & $pipCmd.Source config set $pk $val 2>$null | Out-Null
    }
  }
  Write-LogOk "Restored pip config"
}

function Apply-TargetCurl {
  param([string]$Profile, [hashtable]$Prof)
  $curlPath = Join-Path $Script:HomeDir '.curlrc'
  $bundlePem = Join-Path (Get-CertDirFor $Profile) 'ca-bundle.pem'
  $pproxy = if ($Prof['HTTPS_PROXY']) { $Prof['HTTPS_PROXY'] } else { $Prof['HTTP_PROXY'] }
  $lines = New-Object System.Collections.Generic.List[string]
  if ($pproxy) { $lines.Add("proxy = `"$pproxy`"") }
  if ($Prof['NO_PROXY']) { $lines.Add("noproxy = `"$($Prof['NO_PROXY'])`"") }
  if (Test-Path -LiteralPath $bundlePem) {
    $caUnix = $bundlePem -replace '\\', '/'
    $lines.Add("cacert = `"$caUnix`"")
  }
  Update-ManagedBlock -Path $curlPath -BlockContent ($lines -join "`n")
  if (-not $Script:DryRun) { Write-LogOk "Configured $curlPath" }
}

function Restore-TargetCurl {
  param([string]$Bdir)
  $curlPath = Join-Path $Script:HomeDir '.curlrc'
  $meta = Read-ConfHashtable (Join-Path $Bdir 'curlrc.meta')
  Update-ManagedBlock -Path $curlPath -BlockContent ''
  if ((-not $Script:DryRun) -and ($meta['EXISTED'] -eq '0') -and (Test-Path -LiteralPath $curlPath)) {
    if ([string]::IsNullOrWhiteSpace([System.IO.File]::ReadAllText($curlPath))) {
      Remove-Item -LiteralPath $curlPath -Force
    }
  }
  if (-not $Script:DryRun) { Write-LogOk "Restored $curlPath" }
}

function Apply-TargetJava {
  param([string]$Profile, [hashtable]$Prof)
  $cdir = Get-CertDirFor $Profile
  $srcDir = Join-Path $cdir 'source'
  $jksPath = Join-Path $cdir 'cacerts.jks'
  if ((Get-Command keytool -ErrorAction SilentlyContinue) -and (-not $Script:NoOsCert) -and (Test-Path -LiteralPath $srcDir)) {
    $sysCacerts = Find-SystemJavaCacerts
    if ($sysCacerts -and $Script:JavaSystemCacerts) {
      $idx = 0
      foreach ($f in @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)) {
        $idx++
        $alias = "proxyset-$Profile-$idx"
        if ($Script:DryRun) { Write-LogDry "Would import $alias into $sysCacerts" }
        else {
          & keytool -delete -alias $alias -keystore $sysCacerts -storepass changeit 2>$null | Out-Null
          & keytool -importcert -noprompt -trustcacerts -alias $alias -file $f.FullName -keystore $sysCacerts -storepass changeit 2>$null | Out-Null
        }
      }
    }
  }
  $gradleDir = Join-Path $Script:HomeDir '.gradle'
  if ((Test-Path -LiteralPath $gradleDir) -or (Get-Command gradle -ErrorAction SilentlyContinue)) {
    $lines = New-Object System.Collections.Generic.List[string]
    if ($Prof['HTTP_PROXY']) {
      $hp = Parse-ProxyUrl $Prof['HTTP_PROXY']
      $lines.Add("systemProp.http.proxyHost=$($hp.Host)")
      $lines.Add("systemProp.http.proxyPort=$($hp.Port)")
      if ($hp.User) {
        $lines.Add("systemProp.http.proxyUser=$($hp.User)")
        $lines.Add("systemProp.http.proxyPassword=$($hp.Pass)")
      }
    }
    if ($Prof['HTTPS_PROXY']) {
      $hsp = Parse-ProxyUrl $Prof['HTTPS_PROXY']
      $lines.Add("systemProp.https.proxyHost=$($hsp.Host)")
      $lines.Add("systemProp.https.proxyPort=$($hsp.Port)")
      if ($hsp.User) {
        $lines.Add("systemProp.https.proxyUser=$($hsp.User)")
        $lines.Add("systemProp.https.proxyPassword=$($hsp.Pass)")
      }
    }
    if ($Prof['NO_PROXY']) {
      $npList = ($Prof['NO_PROXY'].Split(',') | ForEach-Object {
        $t = $_.Trim()
        if ($t.StartsWith('.')) { "*$t" } else { $t }
      } | Where-Object { $_ }) -join '|'
      if ($npList) {
        $lines.Add("systemProp.http.nonProxyHosts=$npList")
        $lines.Add("systemProp.https.nonProxyHosts=$npList")
      }
    }
    if (Test-Path -LiteralPath $jksPath) {
      $jksUnix = $jksPath -replace '\\', '/'
      $lines.Add("systemProp.javax.net.ssl.trustStore=$jksUnix")
      $lines.Add("systemProp.javax.net.ssl.trustStorePassword=changeit")
    }
    $gradleProp = Join-Path $gradleDir 'gradle.properties'
    Update-ManagedBlock -Path $gradleProp -BlockContent ($lines -join "`n")
  }
}

function Restore-TargetJava {
  param([string]$Bdir)
  $gradleProp = Join-Path (Join-Path $Script:HomeDir '.gradle') 'gradle.properties'
  if (Test-Path -LiteralPath $gradleProp) {
    $meta = Read-ConfHashtable (Join-Path $Bdir 'gradle.meta')
    Update-ManagedBlock -Path $gradleProp -BlockContent ''
    if ((-not $Script:DryRun) -and ($meta['EXISTED'] -eq '0') -and (Test-Path -LiteralPath $gradleProp)) {
      if ([string]::IsNullOrWhiteSpace([System.IO.File]::ReadAllText($gradleProp))) {
        Remove-Item -LiteralPath $gradleProp -Force
      }
    }
  }
}

function Apply-TargetGo {
  param([hashtable]$Prof)
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { return }
  if ($Prof['GOPROXY']) {
    if ($Script:DryRun) { Write-LogDry "Would set go env -w GOPROXY=$($Prof['GOPROXY'])" }
    else { & go env -w "GOPROXY=$($Prof['GOPROXY'])" 2>$null | Out-Null }
  }
  if ($Prof['GOPRIVATE']) {
    if ($Script:DryRun) { Write-LogDry "Would set go env -w GOPRIVATE=$($Prof['GOPRIVATE'])" }
    else { & go env -w "GOPRIVATE=$($Prof['GOPRIVATE'])" 2>$null | Out-Null }
  }
}

function Restore-TargetGo {
  param([string]$Bdir)
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { return }
  $snap = Read-ConfHashtable (Join-Path $Bdir 'go.snapshot')
  if ($snap.Count -eq 0) { return }
  if ($Script:DryRun) { Write-LogDry "Would restore Go env"; return }
  foreach ($gk in @('GOPROXY', 'GOPRIVATE')) {
    $val = if ($snap.ContainsKey($gk)) { $snap[$gk] } else { '' }
    if ($val) { & go env -w "$gk=$val" 2>$null | Out-Null }
    else { & go env -u $gk 2>$null | Out-Null }
  }
}

function Convert-PsObjectToHashtable {
  param([object]$InputObject)
  if ($null -eq $InputObject) { return @{} }
  if ($InputObject -is [hashtable]) { return $InputObject }
  $ht = @{}
  foreach ($p in $InputObject.PSObject.Properties) {
    if ($p.Value -is [PSCustomObject]) {
      $ht[$p.Name] = Convert-PsObjectToHashtable $p.Value
    } else {
      $ht[$p.Name] = $p.Value
    }
  }
  return $ht
}

function Apply-TargetDocker {
  param([hashtable]$Prof)
  $dockerDir = Join-Path $Script:HomeDir '.docker'
  $dcfg = Join-Path $dockerDir 'config.json'
  if (-not ((Test-Path -LiteralPath $dockerDir) -or (Get-Command docker -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $dcfg))) {
    return
  }
  if ($Script:DryRun) {
    Write-LogDry "Would update $dcfg proxies.default"
    return
  }
  $data = @{}
  if (Test-Path -LiteralPath $dcfg) {
    $raw = [System.IO.File]::ReadAllText($dcfg).Trim()
    if ($raw) {
      $parsed = ConvertFrom-Json $raw
      $data = Convert-PsObjectToHashtable $parsed
    }
  }
  if (-not ($data.ContainsKey('proxies')) -or (-not ($data['proxies'] -is [hashtable]))) {
    $data['proxies'] = @{}
  }
  if (-not ($data['proxies'].ContainsKey('default')) -or (-not ($data['proxies']['default'] -is [hashtable]))) {
    $data['proxies']['default'] = @{}
  }
  $def = $data['proxies']['default']
  if ($Prof['HTTP_PROXY']) { $def['httpProxy'] = $Prof['HTTP_PROXY'] } else { $def.Remove('httpProxy') }
  if ($Prof['HTTPS_PROXY']) { $def['httpsProxy'] = $Prof['HTTPS_PROXY'] } else { $def.Remove('httpsProxy') }
  if ($Prof['NO_PROXY']) { $def['noProxy'] = $Prof['NO_PROXY'] } else { $def.Remove('noProxy') }

  $json = ($data | ConvertTo-Json -Depth 10) + "`n"
  Write-Utf8NoBom -Path $dcfg -Content $json -NormalizeLf $true
  Write-LogOk "Configured Docker client proxy in $dcfg"
}

function Restore-TargetDocker {
  param([string]$Bdir)
  $dcfg = Join-Path (Join-Path $Script:HomeDir '.docker') 'config.json'
  if (-not (Test-Path -LiteralPath $dcfg)) { return }
  $meta = Read-ConfHashtable (Join-Path $Bdir 'docker.meta')
  if ($Script:DryRun) { Write-LogDry "Would restore $dcfg"; return }
  if ($meta['EXISTED'] -eq '0') {
    Remove-Item -LiteralPath $dcfg -Force
    Write-LogOk "Removed $dcfg (did not exist before proxyset)"
    return
  }
  $raw = [System.IO.File]::ReadAllText($dcfg).Trim()
  if (-not $raw) { return }
  $data = Convert-PsObjectToHashtable (ConvertFrom-Json $raw)
  if ($data.ContainsKey('proxies') -and ($data['proxies'] -is [hashtable])) {
    $data['proxies'].Remove('default')
    if ($data['proxies'].Count -eq 0) { $data.Remove('proxies') }
    $json = ($data | ConvertTo-Json -Depth 10) + "`n"
    Write-Utf8NoBom -Path $dcfg -Content $json -NormalizeLf $true
    Write-LogOk "Restored Docker client config $dcfg"
  }
}

function Apply-TargetWsl {
  param([string]$Profile)
  if (-not $Script:IsWin) { return }
  $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
  if (-not $wslCmd) { return }
  $extraPem = Join-Path (Get-CertDirFor $Profile) 'extra-ca.pem'
  if (-not (Test-Path -LiteralPath $extraPem)) { return }
  if ($Script:DryRun) { Write-LogDry "Would sync CA cert into default WSL distribution"; return }
  try {
    $b64 = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($extraPem))
    & wsl.exe -e sh -c "mkdir -p ~/.config/proxyset/certs/wsl-sync && echo '$b64' | base64 -d > ~/.config/proxyset/certs/wsl-sync/extra-ca.pem" 2>$null | Out-Null
    Write-LogOk "Synced extra-ca.pem into default WSL distribution (~/.config/proxyset/certs/wsl-sync/extra-ca.pem)"
  } catch {
    Write-LogWarn "Could not sync cert to WSL: $_"
  }
}

# ------------------------------------------------------------------------------
# Lifecycle Commands: on, off, restore, backups, profile, cert, init
# ------------------------------------------------------------------------------
function Invoke-On {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $profile = ''
  $cliHttp = ''; $cliHttps = ''; $cliAll = ''; $cliNo = ''; $cliTargets = ''; $cliExtract = ''
  $cliCerts = New-Object System.Collections.Generic.List[string]
  $hasInline = $false

  $i = 0
  while ($i -lt $SubArgs.Count) {
    $a = $SubArgs[$i]
    switch ($a) {
      { $_ -in @('--http-proxy', '-HttpProxy') }   { $cliHttp = Normalize-ProxyUrl $SubArgs[$i + 1]; $hasInline = $true; $i += 2; continue }
      { $_ -in @('--https-proxy', '-HttpsProxy') } { $cliHttps = Normalize-ProxyUrl $SubArgs[$i + 1]; $hasInline = $true; $i += 2; continue }
      { $_ -in @('--all-proxy', '-AllProxy') }     { $cliAll = Normalize-ProxyUrl $SubArgs[$i + 1]; $hasInline = $true; $i += 2; continue }
      { $_ -in @('--no-proxy', '-NoProxy') }       { $cliNo = $SubArgs[$i + 1]; $hasInline = $true; $i += 2; continue }
      { $_ -in @('--cert', '-Cert') }              { $cliCerts.Add($SubArgs[$i + 1]); $hasInline = $true; $i += 2; continue }
      { $_ -in @('--extract-from', '-ExtractFrom') } { $cliExtract = $SubArgs[$i + 1]; $hasInline = $true; $i += 2; continue }
      { $_ -in @('--targets', '-Targets') }        { $cliTargets = $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--no-os-cert', '-NoOsCert') }    { $Script:NoOsCert = $true; $i++; continue }
      { $_ -in @('--system', '-System') }          { $Script:SystemWide = $true; $i++; continue }
      { $_ -in @('--java-system-cacerts', '-JavaSystemCacerts') } { $Script:JavaSystemCacerts = $true; $i++; continue }
      { $_ -in @('--restart-docker', '-RestartDocker') } { $Script:RestartDocker = $true; $i++; continue }
      { $_ -in @('--yes', '-y', '-Yes') }          { $Script:AssumeYes = $true; $i++; continue }
      { $_ -in @('--dry-run', '-DryRun') }         { $Script:DryRun = $true; $i++; continue }
      default {
        if ($a.StartsWith('-')) { Stop-ProxySet "Unknown option for on: $a" }
        if (-not $profile) { $profile = $a; $i++ }
        else { Stop-ProxySet "Unexpected positional argument: $a" }
      }
    }
  }

  if (-not $profile) {
    if ($hasInline) { $profile = 'default' }
    else {
      $profile = Resolve-DefaultProfileName
      if (-not $profile) { Stop-ProxySet "Specify a profile name (or run 'proxyset init' to create one)" }
    }
  }
  Test-ProfileName $profile

  $pfile = Get-ProfilePath $profile
  if (Test-Path -LiteralPath $pfile) {
    $prof = Load-Profile $profile
  } else {
    if (-not $hasInline) { Stop-ProxySet "Profile '$profile' does not exist" }
    $prof = New-DefaultProfileData $profile
  }

  if ($cliHttp) { $prof['HTTP_PROXY'] = $cliHttp }
  if ($cliHttps) { $prof['HTTPS_PROXY'] = $cliHttps }
  if ($cliHttp -and (-not $cliHttps) -and (-not $prof['HTTPS_PROXY'])) { $prof['HTTPS_PROXY'] = $cliHttp }
  if ($cliAll) { $prof['ALL_PROXY'] = $cliAll }
  if ($cliNo) { $prof['NO_PROXY'] = $cliNo }
  if ($cliTargets) { $prof['TARGETS'] = $cliTargets }
  if ($cliExtract) { $prof['CERT_EXTRACT_URL'] = $cliExtract }
  if ($cliCerts.Count -gt 0) { $prof['CERT_FILES'] = ($cliCerts -join ',') }

  if ($hasInline -and (-not $Script:DryRun)) {
    Save-Profile -Name $profile -Prof $prof
  }

  if ($prof['CERT_FILES']) {
    foreach ($cp in $prof['CERT_FILES'].Split(',')) {
      $t = $cp.Trim()
      if ($t) { Import-CertPathToProfile -Profile $profile -InputPath $t }
    }
  }

  $srcDir = Join-Path (Get-CertDirFor $profile) 'source'
  $existingSrc = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)
  if ($existingSrc.Count -eq 0 -and $prof['CERT_EXTRACT_URL']) {
    $extProxy = if ($prof['CERT_EXTRACT_PROXY']) { $prof['CERT_EXTRACT_PROXY'] } elseif ($prof['HTTPS_PROXY']) { $prof['HTTPS_PROXY'] } else { $prof['HTTP_PROXY'] }
    $extArgs = @('--url', $prof['CERT_EXTRACT_URL'], '--profile', $profile)
    if ($extProxy) { $extArgs += @('--proxy', $extProxy) }
    if ($Script:AssumeYes) { $extArgs += '--yes' }
    try { Invoke-CertExtract $extArgs } catch { Write-LogWarn "Auto certificate extraction skipped: $_" }
  }

  Rebuild-ProfileCerts $profile

  $effTargets = if ($cliTargets) { $cliTargets } else { $prof['TARGETS'] }
  Write-LogInfo "Applying profile '$profile' (targets: $effTargets)..."

  $st = Load-State
  $baseDir = Get-BackupDirFor 'baseline'
  if ((-not $st['ACTIVE_PROFILE']) -and (-not (Test-Path -LiteralPath (Join-Path $baseDir 'env.snapshot')))) {
    Write-LogInfo "Taking baseline backup before applying proxy settings..."
    Backup-TargetsToDir $baseDir $effTargets
  }
  $tsId = (Get-Date -Format 'yyyyMMdd-HHmmss') + "-$profile"
  Backup-TargetsToDir (Get-BackupDirFor $tsId) $effTargets

  if (Test-TargetEnabled 'env' $effTargets)      { Apply-TargetEnv -Profile $profile -Prof $prof }
  if (Test-TargetEnabled 'os-proxy' $effTargets) { Apply-TargetOsProxy -Prof $prof }
  if ((-not $Script:NoOsCert) -and (Test-TargetEnabled 'os-cert' $effTargets)) {
    Install-OsCertsForProfile -Profile $profile -State $st
  }
  if (Test-TargetEnabled 'git' $effTargets)      { Apply-TargetGit -Profile $profile -Prof $prof }
  if (Test-TargetEnabled 'node' $effTargets)     { Apply-TargetNode -Profile $profile -Prof $prof }
  if (Test-TargetEnabled 'python' $effTargets)   { Apply-TargetPython -Profile $profile -Prof $prof }
  if (Test-TargetEnabled 'curl' $effTargets)     { Apply-TargetCurl -Profile $profile -Prof $prof }
  if (Test-TargetEnabled 'java' $effTargets)     { Apply-TargetJava -Profile $profile -Prof $prof }
  if (Test-TargetEnabled 'go' $effTargets)       { Apply-TargetGo -Prof $prof }
  if (Test-TargetEnabled 'docker' $effTargets)   { Apply-TargetDocker -Prof $prof }
  if (Test-TargetEnabled 'wsl' $effTargets)      { Apply-TargetWsl -Profile $profile }

  if (-not $Script:DryRun) {
    $st['ACTIVE_PROFILE'] = $profile
    $st['APPLIED_AT'] = (Get-Date).ToString('o')
    $st['APPLIED_TARGETS'] = $effTargets
    Save-State $st
    Write-LogOk "Profile '$profile' is now ACTIVE."
    $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
    if (Test-Path -LiteralPath $envPs1) {
      . $envPs1
    }
  }
}

function Invoke-Off {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $cliTargets = ''
  $i = 0
  while ($i -lt $SubArgs.Count) {
    switch ($SubArgs[$i]) {
      { $_ -in @('--targets', '-Targets') }     { $cliTargets = $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--purge-certs', '-PurgeCerts') } { $Script:PurgeCerts = $true; $i++; continue }
      { $_ -in @('--system', '-System') }       { $Script:SystemWide = $true; $i++; continue }
      { $_ -in @('--dry-run', '-DryRun') }      { $Script:DryRun = $true; $i++; continue }
      default { Stop-ProxySet "Unknown option for off: $($SubArgs[$i])" }
    }
  }

  $st = Load-State
  $baseDir = Get-BackupDirFor 'baseline'
  $effTargets = if ($cliTargets) { $cliTargets } elseif ($st['APPLIED_TARGETS']) { $st['APPLIED_TARGETS'] } else { 'all' }

  Write-LogInfo "Turning OFF proxyset (targets: $effTargets)..."
  if (Test-TargetEnabled 'env' $effTargets)      { Restore-TargetEnv $baseDir }
  if (Test-TargetEnabled 'os-proxy' $effTargets) { Restore-TargetOsProxy $baseDir }
  if (Test-TargetEnabled 'git' $effTargets)      { Restore-TargetGit $baseDir }
  if (Test-TargetEnabled 'node' $effTargets)     { Restore-TargetNode $baseDir }
  if (Test-TargetEnabled 'python' $effTargets)   { Restore-TargetPython $baseDir }
  if (Test-TargetEnabled 'curl' $effTargets)     { Restore-TargetCurl $baseDir }
  if (Test-TargetEnabled 'java' $effTargets)     { Restore-TargetJava $baseDir }
  if (Test-TargetEnabled 'go' $effTargets)       { Restore-TargetGo $baseDir }
  if (Test-TargetEnabled 'docker' $effTargets)   { Restore-TargetDocker $baseDir }

  if ($Script:PurgeCerts) { Uninstall-OsCerts '' }

  if (-not $Script:DryRun) {
    $st['ACTIVE_PROFILE'] = ''
    $st['APPLIED_AT'] = ''
    $st['APPLIED_TARGETS'] = ''
    Save-State $st
    $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
    if (Test-Path -LiteralPath $envPs1) { . $envPs1 }
    Write-LogOk "proxyset is now OFF."
  }
}

function Invoke-Restore {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $id = if ($SubArgs.Count -gt 0) { $SubArgs[0] } else { 'baseline' }
  $bdir = Get-BackupDirFor $id
  if (-not (Test-Path -LiteralPath $bdir)) { Stop-ProxySet "Backup '$id' not found at $bdir" }

  Write-LogInfo "Restoring configuration from backup '$id'..."
  Restore-TargetEnv $bdir
  if (Test-Path -LiteralPath (Join-Path $bdir 'wininet.snapshot')) {
    Restore-TargetOsProxy $bdir
  }
  Restore-TargetGit $bdir
  Restore-TargetNode $bdir
  Restore-TargetPython $bdir
  Restore-TargetGo $bdir

  if (-not $Script:DryRun) {
    foreach ($pair in @(
      @('curlrc.meta', 'curlrc.bak', (Join-Path $Script:HomeDir '.curlrc')),
      @('gradle.meta', 'gradle.properties.bak', (Join-Path (Join-Path $Script:HomeDir '.gradle') 'gradle.properties')),
      @('docker.meta', 'docker.config.json.bak', (Join-Path (Join-Path $Script:HomeDir '.docker') 'config.json'))
    )) {
      $meta = Read-ConfHashtable (Join-Path $bdir $pair[0])
      $bak = Join-Path $bdir $pair[1]
      $dest = $pair[2]
      if ($meta['EXISTED'] -eq '1' -and (Test-Path -LiteralPath $bak)) {
        $parent = Split-Path -Parent $dest
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Copy-Item -LiteralPath $bak -Destination $dest -Force
      } elseif ($meta['EXISTED'] -eq '0' -and (Test-Path -LiteralPath $dest)) {
        Remove-Item -LiteralPath $dest -Force
      }
    }
    if ($id -eq 'baseline') {
      $st = Load-State
      $st['ACTIVE_PROFILE'] = ''
      $st['APPLIED_AT'] = ''
      $st['APPLIED_TARGETS'] = ''
      Save-State $st
    }
    $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
    if (Test-Path -LiteralPath $envPs1) { . $envPs1 }
  }
  Write-LogOk "Restored backup '$id'."
}

function Invoke-ProfileCmd {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $sub = if ($SubArgs.Count -gt 0) { $SubArgs[0] } else { 'list' }
  if ($SubArgs.Count -gt 1) {
    [string[]]$rest = $SubArgs[1..($SubArgs.Count - 1)]
  } else {
    [string[]]$rest = New-Object 'string[]' 0
  }

  switch ($sub) {
    'save' {
      if ($rest.Count -lt 1) { Stop-ProxySet "Usage: proxyset profile save <name> [options]" }
      $name = $rest[0]
      Test-ProfileName $name
      $pfile = Get-ProfilePath $name
      $prof = if (Test-Path -LiteralPath $pfile) { Load-Profile $name } else { New-DefaultProfileData $name }
      $certs = New-Object System.Collections.Generic.List[string]
      $ssids = New-Object System.Collections.Generic.List[string]
      $gws = New-Object System.Collections.Generic.List[string]
      $dnss = New-Object System.Collections.Generic.List[string]
      $i = 1
      while ($i -lt $rest.Count) {
        $a = $rest[$i]
        switch ($a) {
          { $_ -in @('--http-proxy', '-HttpProxy') }   { $prof['HTTP_PROXY'] = Normalize-ProxyUrl $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--https-proxy', '-HttpsProxy') } { $prof['HTTPS_PROXY'] = Normalize-ProxyUrl $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--all-proxy', '-AllProxy') }     { $prof['ALL_PROXY'] = Normalize-ProxyUrl $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--no-proxy', '-NoProxy') }       { $prof['NO_PROXY'] = $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--cert', '-Cert') }              { $certs.Add($rest[$i + 1]); $i += 2; continue }
          { $_ -in @('--extract-from', '-ExtractFrom') } { $prof['CERT_EXTRACT_URL'] = $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--extract-proxy', '-ExtractProxy') } { $prof['CERT_EXTRACT_PROXY'] = Normalize-ProxyUrl $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--targets', '-Targets') }        { $prof['TARGETS'] = $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--detect-ssid', '-DetectSsid') } { $ssids.Add($rest[$i + 1]); $i += 2; continue }
          { $_ -in @('--detect-gateway', '-DetectGateway') } { $gws.Add($rest[$i + 1]); $i += 2; continue }
          { $_ -in @('--detect-dns', '-DetectDns') }   { $dnss.Add($rest[$i + 1]); $i += 2; continue }
          { $_ -in @('--detect-reachable', '-DetectReachable') } { $prof['DETECT_PROXY_REACHABLE'] = 'true'; $i++; continue }
          { $_ -in @('--no-detect-reachable', '-NoDetectReachable') } { $prof['DETECT_PROXY_REACHABLE'] = 'false'; $i++; continue }
          { $_ -in @('--priority', '-Priority') }      { $prof['DETECT_PRIORITY'] = $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--goproxy', '-GoProxy') }        { $prof['GOPROXY'] = $rest[$i + 1]; $i += 2; continue }
          { $_ -in @('--goprivate', '-GoPrivate') }    { $prof['GOPRIVATE'] = $rest[$i + 1]; $i += 2; continue }
          default { Stop-ProxySet "Unknown option for profile save: $a" }
        }
      }
      if ($prof['HTTP_PROXY'] -and (-not $prof['HTTPS_PROXY'])) { $prof['HTTPS_PROXY'] = $prof['HTTP_PROXY'] }
      if ($certs.Count -gt 0) { $prof['CERT_FILES'] = ($certs -join ',') }
      if ($ssids.Count -gt 0) { $prof['DETECT_SSIDS'] = ($ssids -join ',') }
      if ($gws.Count -gt 0) { $prof['DETECT_GATEWAYS'] = ($gws -join ',') }
      if ($dnss.Count -gt 0) { $prof['DETECT_DNS_SUFFIXES'] = ($dnss -join ',') }

      Save-Profile -Name $name -Prof $prof
      if ($prof['CERT_FILES']) {
        foreach ($cp in $prof['CERT_FILES'].Split(',')) {
          $t = $cp.Trim()
          if ($t) { Import-CertPathToProfile -Profile $name -InputPath $t }
        }
        Rebuild-ProfileCerts $name
      }
      Write-LogOk "Saved profile '$name' -> $pfile"
    }
    'list' {
      $st = Load-State
      $names = @(Get-ProfileNames)
      if ($names.Count -eq 0) {
        Write-LogInfo "No profiles found. Run 'proxyset init' or 'proxyset profile save <name> ...'"
        return
      }
      foreach ($p in $names) {
        $prof = Load-Profile $p
        $mark = if ($st['ACTIVE_PROFILE'] -eq $p) { '*' } else { ' ' }
        $ep = if ($prof['HTTPS_PROXY']) { $prof['HTTPS_PROXY'] } else { $prof['HTTP_PROXY'] }
        Write-Host (" {0} {1,-16} proxy={2}" -f $mark, $p, (Mask-ProxyUrl $ep))
      }
    }
    'show' {
      if ($rest.Count -lt 1) { Stop-ProxySet "Usage: proxyset profile show <name>" }
      $prof = Load-Profile $rest[0]
      Write-Host "Profile        : $($prof['PROFILE_NAME'])"
      Write-Host "HTTP_PROXY     : $(Mask-ProxyUrl $prof['HTTP_PROXY'])"
      Write-Host "HTTPS_PROXY    : $(Mask-ProxyUrl $prof['HTTPS_PROXY'])"
      Write-Host "ALL_PROXY      : $(Mask-ProxyUrl $prof['ALL_PROXY'])"
      Write-Host "NO_PROXY       : $($prof['NO_PROXY'])"
      Write-Host "CERT_FILES     : $($prof['CERT_FILES'])"
      Write-Host "EXTRACT_URL    : $($prof['CERT_EXTRACT_URL'])"
      Write-Host "TARGETS        : $($prof['TARGETS'])"
      Write-Host "DETECT_SSIDS   : $($prof['DETECT_SSIDS'])"
      Write-Host "DETECT_GATEWAYS: $($prof['DETECT_GATEWAYS'])"
      Write-Host "DETECT_DNS     : $($prof['DETECT_DNS_SUFFIXES'])"
      Write-Host "DETECT_REACH   : $($prof['DETECT_PROXY_REACHABLE'])"
      Write-Host "PRIORITY       : $($prof['DETECT_PRIORITY'])"
    }
    'delete' {
      if ($rest.Count -lt 1) { Stop-ProxySet "Usage: proxyset profile delete <name>" }
      $name = $rest[0]
      Test-ProfileName $name
      $pfile = Get-ProfilePath $name
      if (-not (Test-Path -LiteralPath $pfile)) { Stop-ProxySet "Profile '$name' not found" }
      if ($Script:DryRun) { Write-LogDry "Would delete $pfile"; return }
      Remove-Item -LiteralPath $pfile -Force
      $cdir = Get-CertDirFor $name
      if (Test-Path -LiteralPath $cdir) { Remove-Item -LiteralPath $cdir -Recurse -Force }
      Write-LogOk "Deleted profile '$name'"
    }
    default { Stop-ProxySet "Unknown profile subcommand: $sub" }
  }
}

function Invoke-CertCmd {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $sub = if ($SubArgs.Count -gt 0) { $SubArgs[0] } else { 'list' }
  if ($SubArgs.Count -gt 1) {
    [string[]]$rest = $SubArgs[1..($SubArgs.Count - 1)]
  } else {
    [string[]]$rest = New-Object 'string[]' 0
  }
  switch ($sub) {
    'extract'   { Invoke-CertExtract $rest }
    'import' {
      if ($rest.Count -lt 2) { Stop-ProxySet "Usage: proxyset cert import <profile> <file-or-dir>..." }
      $p = $rest[0]
      Test-ProfileName $p
      for ($idx = 1; $idx -lt $rest.Count; $idx++) {
        Import-CertPathToProfile -Profile $p -InputPath $rest[$idx]
      }
      Rebuild-ProfileCerts $p
    }
    'export-os' {
      if ($rest.Count -lt 1) { Stop-ProxySet "Usage: proxyset cert export-os <profile> --match <pattern>" }
      $p = $rest[0]
      if ($rest.Count -gt 1) {
        [string[]]$r2 = $rest[1..($rest.Count - 1)]
      } else {
        [string[]]$r2 = New-Object 'string[]' 0
      }
      Invoke-CertExportOs -Profile $p -SubArgs $r2
    }
    'rebuild' {
      $p = if ($rest.Count -gt 0) { $rest[0] } else { Resolve-DefaultProfileName }
      if (-not $p) { Stop-ProxySet "Usage: proxyset cert rebuild <profile>" }
      Rebuild-ProfileCerts $p
    }
    'list' {
      $p = if ($rest.Count -gt 0) { $rest[0] } else { '' }
      Invoke-CertList $p
    }
    'uninstall' {
      $p = if ($rest.Count -gt 0) { $rest[0] } else { '' }
      Uninstall-OsCerts $p
    }
    default { Stop-ProxySet "Unknown cert subcommand: $sub" }
  }
}

function Invoke-InitWizard {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $profile = if ($SubArgs.Count -gt 0) { $SubArgs[0] } else { 'default' }
  Test-ProfileName $profile
  $prof = New-DefaultProfileData $profile
  Write-Host "=== proxyset interactive setup (profile: $profile) ==="
  $hp = Read-Host 'HTTP proxy URL (e.g. http://proxy.corp.local:8080, blank for none)'
  $prof['HTTP_PROXY'] = Normalize-ProxyUrl $hp
  $hsp = Read-Host "HTTPS proxy URL [default: $($prof['HTTP_PROXY'])]"
  $prof['HTTPS_PROXY'] = if ($hsp) { Normalize-ProxyUrl $hsp } else { $prof['HTTP_PROXY'] }
  $np = Read-Host 'NO_PROXY bypass list [default: localhost,127.0.0.1,::1]'
  if ($np) { $prof['NO_PROXY'] = $np }
  $cf = Read-Host 'Local CA cert file(s) or directory (comma-separated, blank if none)'
  $prof['CERT_FILES'] = $cf
  $eu = Read-Host 'Auto-extract MITM/self-signed CA from HTTPS URL (blank to skip)'
  $prof['CERT_EXTRACT_URL'] = $eu
  $tg = Read-Host 'Targets [default: all]'
  if ($tg) { $prof['TARGETS'] = $tg }
  $ar = Read-Host 'Enable auto-switch when proxy TCP endpoint is reachable? [y/N]'
  if ($ar -match '^(y|yes)$') { $prof['DETECT_PROXY_REACHABLE'] = 'true' }

  Save-Profile -Name $profile -Prof $prof
  if ($prof['CERT_FILES']) {
    foreach ($cp in $prof['CERT_FILES'].Split(',')) {
      $t = $cp.Trim()
      if ($t) { Import-CertPathToProfile -Profile $profile -InputPath $t }
    }
    Rebuild-ProfileCerts $profile
  }
  Write-LogOk "Profile '$profile' saved."
  if (Confirm-Action "Apply profile '$profile' now? [Y/n]" $true) {
    Invoke-On @($profile)
  }
}

# ------------------------------------------------------------------------------
# Auto-Detection, Scheduled Task Hook, Shell Integration, Status & Doctor
# ------------------------------------------------------------------------------
function Get-CurrentSsid {
  if (-not $Script:IsWin) { return '' }
  try {
    $out = & netsh wlan show interfaces 2>$null
    foreach ($ln in $out) {
      if ($ln -match '^\s*SSID\s*:\s*(.+)$') { return $Matches[1].Trim() }
    }
  } catch { }
  return ''
}

function Get-CurrentGateway {
  if (-not $Script:IsWin) { return '' }
  try {
    $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
    if ($r) { return [string]$r.NextHop }
  } catch { }
  return ''
}

function Get-CurrentDnsSuffixes {
  if (-not $Script:IsWin) { return @() }
  try {
    $list = Get-DnsClient -ErrorAction SilentlyContinue | Where-Object { $_.ConnectionSpecificSuffix } | ForEach-Object { $_.ConnectionSpecificSuffix }
    return @($list)
  } catch { }
  return @()
}

function Test-TcpReachable {
  param([string]$TargetHost, [int]$Port)
  if (-not $TargetHost -or $Port -le 0) { return $false }
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $ar = $client.BeginConnect($TargetHost, $Port, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne(1500, $false)) {
      $client.EndConnect($ar)
      return $true
    }
    return $false
  } catch {
    return $false
  } finally {
    $client.Close()
  }
}

function Test-CsvContainsCi {
  param([string]$Csv, [string]$Needle)
  if ([string]::IsNullOrWhiteSpace($Csv) -or [string]::IsNullOrWhiteSpace($Needle)) { return $false }
  $nLow = $Needle.ToLowerInvariant()
  foreach ($part in $Csv.Split(',')) {
    if ($part.Trim().ToLowerInvariant() -eq $nLow) { return $true }
  }
  return $false
}

function Invoke-Auto {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  foreach ($a in $SubArgs) {
    if ($a -in @('--dry-run', '-DryRun')) { $Script:DryRun = $true }
    elseif ($a -in @('--quiet', '-Quiet')) { $Script:Quiet = $true }
    else { Stop-ProxySet "Unknown option for auto: $a" }
  }

  $curSsid = Get-CurrentSsid
  $curGw = Get-CurrentGateway
  $curDns = @(Get-CurrentDnsSuffixes)

  $profiles = New-Object System.Collections.Generic.List[hashtable]
  foreach ($name in (Get-ProfileNames)) {
    $p = Load-Profile $name
    $p['_NAME'] = $name
    $p['_PRIO'] = [int]$p['DETECT_PRIORITY']
    $profiles.Add($p)
  }
  $sorted = @($profiles | Sort-Object { $_['_PRIO'] })

  $matched = ''
  foreach ($p in $sorted) {
    $hasRule = $false
    $ok = $true
    if ($p['DETECT_SSIDS']) {
      $hasRule = $true
      if (-not (Test-CsvContainsCi $p['DETECT_SSIDS'] $curSsid)) { $ok = $false }
    }
    if ($ok -and $p['DETECT_GATEWAYS']) {
      $hasRule = $true
      if (-not (Test-CsvContainsCi $p['DETECT_GATEWAYS'] $curGw)) { $ok = $false }
    }
    if ($ok -and $p['DETECT_DNS_SUFFIXES']) {
      $hasRule = $true
      $dnsHit = $false
      foreach ($d in $curDns) {
        if (Test-CsvContainsCi $p['DETECT_DNS_SUFFIXES'] $d) { $dnsHit = $true; break }
      }
      if (-not $dnsHit) { $ok = $false }
    }
    if ($ok -and ($p['DETECT_PROXY_REACHABLE'] -eq 'true')) {
      $hasRule = $true
      $ep = if ($p['HTTPS_PROXY']) { $p['HTTPS_PROXY'] } else { $p['HTTP_PROXY'] }
      $pu = if ($ep) { Parse-ProxyUrl $ep } else { $null }
      if ($null -eq $pu -or (-not (Test-TcpReachable $pu.Host $pu.Port))) { $ok = $false }
    }
    if ($hasRule -and $ok) {
      $matched = $p['_NAME']
      break
    }
  }

  $st = Load-State
  if ($matched) {
    if ($st['ACTIVE_PROFILE'] -eq $matched) {
      Write-LogOk "Auto-detect: profile '$matched' already active."
    } else {
      Write-LogInfo "Auto-detect matched profile '$matched'."
      $Script:AssumeYes = $true
      Invoke-On @($matched)
    }
  } else {
    if ($st['ACTIVE_PROFILE']) {
      Write-LogInfo "Auto-detect: no profile matched current network; switching OFF."
      Invoke-Off @()
    } else {
      Write-LogOk "Auto-detect: no profile matched; staying OFF."
    }
  }
}

function Invoke-AutoHook {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  if (-not $Script:IsWin) { Stop-ProxySet "Windows auto-hook requires Windows Task Scheduler" }
  $sub = if ($SubArgs.Count -gt 0) { $SubArgs[0] } else { 'status' }
  $taskName = 'ProxysetAutoSwitch'
  $selfPath = $MyInvocation.ScriptName
  if (-not $selfPath) { $selfPath = $PSCommandPath }

  switch ($sub) {
    'install' {
      $pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
      $exe = if ($pwshCmd) { $pwshCmd.Source } else { 'powershell.exe' }
      $arg = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$selfPath`" auto --quiet"
      if ($Script:DryRun) { Write-LogDry "Would register Scheduled Task '$taskName' -> $exe $arg"; return }
      $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000 or EventID=10001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>$exe</Command>
      <Arguments>$arg</Arguments>
    </Exec>
  </Actions>
</Task>
"@
      $tmpXml = Join-Path $env:TEMP 'proxyset-task.xml'
      [System.IO.File]::WriteAllText($tmpXml, $xml, [System.Text.Encoding]::Unicode)
      & schtasks.exe /Create /TN $taskName /XML $tmpXml /F | Out-Null
      Remove-Item -LiteralPath $tmpXml -Force -ErrorAction SilentlyContinue
      Write-LogOk "Installed Windows Scheduled Task '$taskName'"
    }
    'uninstall' {
      if ($Script:DryRun) { Write-LogDry "Would delete Scheduled Task '$taskName'"; return }
      & schtasks.exe /Delete /TN $taskName /F 2>$null | Out-Null
      Write-LogOk "Uninstalled Windows Scheduled Task '$taskName'"
    }
    'status' {
      $q = & schtasks.exe /Query /TN $taskName 2>$null
      if ($LASTEXITCODE -eq 0) { Write-LogOk "Installed: $taskName" }
      else { Write-LogInfo "Not installed ($taskName)" }
    }
    default { Stop-ProxySet "Usage: proxyset auto-hook [install|uninstall|status]" }
  }
}

function Invoke-InitShell {
  $profPath = $PROFILE
  if (-not $profPath) { Stop-ProxySet "`$PROFILE path is empty" }
  $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
  $selfBin = $PSCommandPath
  if (-not $selfBin) { $selfBin = $MyInvocation.ScriptName }
  $escapedHome = $Script:ProxysetHome -replace "'", "''"
  $escapedEnv = $envPs1 -replace "'", "''"
  $escapedBin = $selfBin -replace "'", "''"
  $block = @"
if (-not `$env:PROXYSET_HOME) { `$env:PROXYSET_HOME = '$escapedHome' }
if (Test-Path -LiteralPath '$escapedEnv') { . '$escapedEnv' }
function proxyset {
  `$sync = `$false
  if (`$args.Count -gt 0 -and (`$args[0] -in @('on', 'off', 'auto', 'restore'))) { `$sync = `$true }
  foreach (`$a in `$args) {
    if (`$a -in @('--dry-run', '-DryRun', '-h', '--help', '-Help', '--version', '-Version')) { `$sync = `$false }
  }
  `$pwshExe = Get-Command pwsh -ErrorAction SilentlyContinue
  if (`$pwshExe) {
    & `$pwshExe.Source -NoProfile -ExecutionPolicy Bypass -File '$escapedBin' @args
  } else {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File '$escapedBin' @args
  }
  `$rc = `$LASTEXITCODE
  if ((`$rc -eq 0) -and `$sync -and (Test-Path -LiteralPath '$escapedEnv')) {
    . '$escapedEnv'
  }
  `$global:LASTEXITCODE = `$rc
}
"@
  Update-ManagedBlock -Path $profPath -BlockContent $block
  if (-not $Script:DryRun) { Write-LogOk "Updated PowerShell profile: $profPath" }
}

function Invoke-UninstallShell {
  if ($PROFILE -and (Test-Path -LiteralPath $PROFILE)) {
    Update-ManagedBlock -Path $PROFILE -BlockContent ''
    if (-not $Script:DryRun) { Write-LogOk "Removed proxyset block from $PROFILE" }
  }
}

function Invoke-EnvCmd {
  $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
  if (Test-Path -LiteralPath $envPs1) {
    Write-Output ([System.IO.File]::ReadAllText($envPs1))
  } else {
    foreach ($v in $Script:EnvVarNames) {
      Write-Output "Remove-Item -Path `"Env:$v`" -ErrorAction SilentlyContinue"
    }
  }
}

function Invoke-Status {
  $st = Load-State
  $ssid = Get-CurrentSsid
  $gw = Get-CurrentGateway
  $osLabel = if ($Script:IsWin) { 'Windows' } else { 'PowerShell-Unix' }

  Write-Host "proxyset v$($Script:ProxysetVersion) ($osLabel, PS $($PSVersionTable.PSVersion))"
  Write-Host "Home           : $($Script:ProxysetHome)"
  Write-Host ("Network        : SSID={0}, Gateway={1}" -f $(if ($ssid) { $ssid } else { 'none' }), $(if ($gw) { $gw } else { 'none' }))

  if (-not $st['ACTIVE_PROFILE']) {
    Write-Host "Active Profile : OFF"
    Write-Host "Shell Env      : HTTP_PROXY=$($env:HTTP_PROXY) HTTPS_PROXY=$($env:HTTPS_PROXY)"
    return
  }

  $prof = Load-Profile $st['ACTIVE_PROFILE']
  Write-Host "Active Profile : $($st['ACTIVE_PROFILE']) (applied $($st['APPLIED_AT']))"
  Write-Host "Targets        : $($st['APPLIED_TARGETS'])"
  Write-Host "HTTP Proxy     : $(Mask-ProxyUrl $prof['HTTP_PROXY'])"
  Write-Host "HTTPS Proxy    : $(Mask-ProxyUrl $prof['HTTPS_PROXY'])"
  Write-Host "NO_PROXY       : $($prof['NO_PROXY'])"
  Write-Host "Shell Sync     : HTTP_PROXY=$(Mask-ProxyUrl $env:HTTP_PROXY)"

  $srcDir = Join-Path (Get-CertDirFor $st['ACTIVE_PROFILE']) 'source'
  $files = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)
  if ($files.Count -gt 0) {
    $minDays = 99999
    $now = Get-Date
    foreach ($f in $files) {
      $m = [regex]::Match([System.IO.File]::ReadAllText($f.FullName), '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
      if ($m.Success) {
        $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s+', ''))
        $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
        $d = [int]($c.NotAfter - $now).TotalDays
        if ($d -lt $minDays) { $minDays = $d }
      }
    }
    Write-Host "Certificates   : $($files.Count) cert(s), min $minDays days remaining"
  } else {
    Write-Host "Certificates   : none"
  }
}

function Invoke-Doctor {
  param([string[]]$SubArgs = @())
  if ($null -eq $SubArgs) { $SubArgs = New-Object 'string[]' 0 }
  $testUrl = 'https://example.com'
  $i = 0
  while ($i -lt $SubArgs.Count) {
    switch ($SubArgs[$i]) {
      { $_ -in @('--url', '-Url') }         { $testUrl = $SubArgs[$i + 1]; $i += 2; continue }
      { $_ -in @('--offline', '-Offline') } { $Script:OfflineMode = $true; $i++; continue }
      default { Stop-ProxySet "Unknown option for doctor: $($SubArgs[$i])" }
    }
  }

  $Script:DocFails = 0
  $Script:DocWarns = 0
  function Doc-Pass { param([string]$M) Write-Host "  [PASS] $M" -ForegroundColor Green }
  function Doc-Warn { param([string]$M) $Script:DocWarns++; Write-Host "  [WARN] $M" -ForegroundColor Yellow }
  function Doc-Fail { param([string]$M) $Script:DocFails++; Write-Host "  [FAIL] $M" -ForegroundColor Red }

  $st = Load-State
  $stateStr = if ($st['ACTIVE_PROFILE']) { $st['ACTIVE_PROFILE'] } else { 'OFF' }
  Write-Host "Running proxyset doctor (state: $stateStr)..."

  if ($st['ACTIVE_PROFILE']) {
    $prof = Load-Profile $st['ACTIVE_PROFILE']
    if (($env:HTTP_PROXY -eq $prof['HTTP_PROXY']) -and ($env:HTTPS_PROXY -eq $prof['HTTPS_PROXY'])) {
      Doc-Pass "Shell env vars match active profile '$($st['ACTIVE_PROFILE'])'"
    } else {
      Doc-Warn "Shell env vars differ from active profile (dot-source env.ps1)"
    }
    $cdir = Get-CertDirFor $st['ACTIVE_PROFILE']
    $srcDir = Join-Path $cdir 'source'
    $now = Get-Date
    foreach ($f in @(Get-ChildItem -LiteralPath $srcDir -Filter '*.pem' -File -ErrorAction SilentlyContinue)) {
      $m = [regex]::Match([System.IO.File]::ReadAllText($f.FullName), '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
      if ($m.Success) {
        $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s+', ''))
        $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
        $days = [int]($c.NotAfter - $now).TotalDays
        if ($days -lt 0) { Doc-Fail "Certificate expired ($days days): $($c.Subject)" }
        elseif ($days -lt 30) { Doc-Warn "Certificate expires soon ($days days): $($c.Subject)" }
        else { Doc-Pass "Certificate valid ($days days remaining): $($c.Subject)" }
      }
    }
    $ep = if ($prof['HTTPS_PROXY']) { $prof['HTTPS_PROXY'] } else { $prof['HTTP_PROXY'] }
    if ($ep) {
      $pu = Parse-ProxyUrl $ep
      if (Test-TcpReachable $pu.Host $pu.Port) { Doc-Pass "Proxy TCP reachable: $($pu.HostUri):$($pu.Port)" }
      else { Doc-Fail "Proxy TCP unreachable: $($pu.HostUri):$($pu.Port)" }
    }
  } else {
    Doc-Pass "proxyset is currently OFF (no active profile)"
  }

  if (-not $Script:OfflineMode) {
    $envPs1 = Join-Path $Script:ProxysetHome 'env.ps1'
    if ($st['ACTIVE_PROFILE'] -and (Test-Path -LiteralPath $envPs1)) {
      . $envPs1
    }
    $curlExe = Get-Command curl.exe -ErrorAction SilentlyContinue
    if (-not $curlExe) { $curlExe = Get-Command curl -ErrorAction SilentlyContinue }
    if ($curlExe -and ($curlExe.CommandType -eq 'Application')) {
      $nullSink = if ($Script:IsWin) { 'NUL' } else { '/dev/null' }
      & $curlExe.Source -fsSL --max-time 8 -o $nullSink $testUrl 2>$null
      if ($LASTEXITCODE -eq 0) { Doc-Pass "curl HTTPS OK ($testUrl)" }
      else { Doc-Fail "curl HTTPS failed ($testUrl)" }
    }
    $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $pyCmd) { $pyCmd = Get-Command python -ErrorAction SilentlyContinue }
    if ($pyCmd) {
      & $pyCmd.Source -c "import urllib.request,sys; urllib.request.urlopen(sys.argv[1], timeout=8).read(128)" $testUrl 2>$null
      if ($LASTEXITCODE -eq 0) { Doc-Pass "python urllib HTTPS OK ($testUrl)" }
      else { Doc-Fail "python urllib HTTPS failed ($testUrl)" }
    }
    if (Get-Command git -ErrorAction SilentlyContinue) {
      $gp = & git config --global --get http.proxy 2>$null
      Doc-Pass ("git configured (http.proxy={0})" -f $(if ($gp) { Mask-ProxyUrl $gp } else { 'unset' }))
    }
  }

  Write-Host "Summary: $($Script:DocWarns) warning(s), $($Script:DocFails) failure(s)"
  if ($Script:DocFails -gt 0) { exit 1 }
}

function Show-Help {
  Write-Host @"
proxyset v$($Script:ProxysetVersion) - Cross-platform HTTP/HTTPS proxy & custom CA setup tool (PowerShell)

Usage:
  proxyset <command> [options]

Commands:
  init [profile]                    Interactive setup wizard
  on [profile] [options]            Enable proxy & certificate config
  off [options]                     Disable proxy & restore baseline settings
  status                            Show current proxy, cert, and network status
  doctor [--url <url>] [--offline]  Diagnose proxy, CA chain, and live HTTPS tools
  auto [--dry-run] [--quiet]        Auto-detect network & switch profile
  auto-hook <install|uninstall|status>  Manage Windows Task Scheduler network hook

  profile save <name> [options]     Save a reusable profile
  profile list                      List saved profiles
  profile show <name>               Show profile details (passwords masked)
  profile delete <name>             Delete profile and its stored certs

  cert extract [options]            Extract untrusted CA/self-signed chain from HTTPS endpoint
  cert import <profile> <path...>   Import local .pem/.crt/.cer/.der certs or directory
  cert export-os <profile> --match <regex>  Export matching Windows Root certs
  cert rebuild <profile>            Rebuild extra-ca.pem, ca-bundle.pem, and Java cacerts.jks
  cert list [profile]               List certificates in profile
  cert uninstall [profile]          Remove proxyset-installed certs from Windows Root Store

  env                               Print PowerShell env script
  init-shell                        Add auto-load block to `$PROFILE
  uninstall-shell                   Remove block from `$PROFILE
  restore [baseline|<id>]           Restore configuration snapshot
  backups                           List available configuration backups
"@
}

# ------------------------------------------------------------------------------
# Main Dispatcher
# ------------------------------------------------------------------------------
$filteredArgs = New-Object System.Collections.Generic.List[string]
foreach ($arg in $args) {
  switch ($arg) {
    { $_ -in @('--dry-run', '-DryRun') }   { $Script:DryRun = $true; continue }
    { $_ -in @('--yes', '-y', '-Yes') }     { $Script:AssumeYes = $true; continue }
    { $_ -in @('--quiet', '-Quiet') }       { $Script:Quiet = $true; continue }
    { $_ -in @('--verbose', '-Verbose') }   { $Script:VerboseFlag = $true; continue }
    { $_ -in @('--no-color', '-NoColor') }  { $Script:NoColor = $true; continue }
    { $_ -in @('--version', '-Version') }   { Write-Output "proxyset $($Script:ProxysetVersion)"; return }
    { $_ -in @('--help', '-h', '-Help') } {
      if ($filteredArgs.Count -eq 0) { Show-Help; return }
      $filteredArgs.Add($arg)
      continue
    }
    default { $filteredArgs.Add([string]$arg) }
  }
}

if ($filteredArgs.Count -eq 0) {
  Show-Help
  return
}

$cmd = $filteredArgs[0]
if ($filteredArgs.Count -gt 1) {
  [string[]]$restArgs = $filteredArgs.GetRange(1, $filteredArgs.Count - 1).ToArray()
} else {
  [string[]]$restArgs = New-Object 'string[]' 0
}

switch ($cmd) {
  'init'            { Invoke-InitWizard $restArgs }
  'on'              { Invoke-On $restArgs }
  'off'             { Invoke-Off $restArgs }
  'status'          { Invoke-Status }
  'doctor'          { Invoke-Doctor $restArgs }
  'auto'            { Invoke-Auto $restArgs }
  'auto-hook'       { Invoke-AutoHook $restArgs }
  'profile'         { Invoke-ProfileCmd $restArgs }
  'cert'            { Invoke-CertCmd $restArgs }
  'env'             { Invoke-EnvCmd }
  'init-shell'      { Invoke-InitShell }
  'uninstall-shell' { Invoke-UninstallShell }
  'restore'         { Invoke-Restore $restArgs }
  'backups'         {
    $broot = Join-Path $Script:ProxysetHome 'backups'
    if (Test-Path -LiteralPath $broot) {
      Get-ChildItem -LiteralPath $broot -Directory | ForEach-Object { Write-Host "  - $($_.Name)" }
    } else { Write-LogInfo "No backups found." }
  }
  'help'            { Show-Help }
  default           { Stop-ProxySet "Unknown command '$cmd'. Run 'proxyset --help' for usage." }
}
$global:LASTEXITCODE = 0
