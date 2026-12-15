# proxyset

**English** | [한국어](README.ko.md)

A zero-dependency, script-based toolkit that automatically configures, switches, and restores **HTTP proxy, HTTPS proxy, and corporate/self-signed CA certificates** across **Windows (PowerShell 5.1+ / 7+), macOS, Linux, and WSL** without installing extra binaries or runtimes.

---

## Key Features

- **Cross-platform zero-dependency native scripts**
  - Unix (`proxyset.sh`): Supports macOS (`Bash 3.2+`), Linux, and WSL
  - Windows (`proxyset.ps1`): Supports Windows PowerShell 5.1 and PowerShell 7+ (pure .NET TLS/X.509 implementation; no OpenSSL required)
- **One-stop configuration**
  - Shell environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `UV_NATIVE_TLS`, etc.)
  - OS system proxy (Windows WinINET/WinHTTP, macOS `networksetup`, Linux GNOME `gsettings` / `apt`)
  - OS trusted root CA store (Windows Cert Store, macOS Keychain, Linux `update-ca-certificates` / `update-ca-trust`)
  - Developer tools and runtimes in one go (`git`, `npm`/`pnpm`/`yarn`, `pip`/`uv`, `curl`, `Java`/`keytool`/`Gradle`, `Go`, `Docker`, `WSL`)
- **3 ways to obtain corporate MITM / self-signed certificates**
  1. Import local `.pem` / `.crt` / `.cer` / `.der` files or directories (`--cert` / `cert import`)
  2. Auto-extract untrusted CA chains from proxy/HTTPS connections (`--extract-from` / `cert extract`) — supports proxy Basic authentication and intermediate CAs
  3. Filter and export corporate certificates from the OS trust store (Windows Root Store / macOS Keychain) (`cert export-os`)
- **Safe backups & clean restoration (`off` / `restore baseline`)**
  - Saves an initial `baseline` snapshot once on the first OFF → ON transition so your existing user settings (`~/.gitconfig`, `~/.curlrc`, `~/.docker/config.json`, OS proxy settings, etc.) are preserved and can be restored cleanly at any time.
  - By default, `off` keeps OS root CAs installed for fast corporate/external network toggling; use `--purge-certs` or `cert uninstall` to remove them completely.
- **Automatic network detection & OS event hooks (`auto` / `auto-hook`)**
  - Automatically switches profiles or turns proxy settings OFF based on Wi-Fi SSID, default gateway, DNS suffix, and proxy TCP reachability.
- **Live diagnostics (`doctor`)**
  - Checks shell sync status, certificate expiration dates, proxy TCP reachability, and live HTTPS connectivity across `curl`, `python`, `node`, `git`, and more in a single command.

---

## Quick Install & Run

### macOS / Linux / WSL

Local install:

```bash
chmod +x install.sh proxyset.sh
./install.sh
```

One-liner install:

```bash
curl -fsSL https://raw.githubusercontent.com/sourjest/proxyset/main/install.sh | bash
```

Run directly without installing (interactive wizard):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sourjest/proxyset/main/proxyset.sh) init
```

### Windows (PowerShell)

Local install:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1
```

One-liner install:

```powershell
irm https://raw.githubusercontent.com/sourjest/proxyset/main/install.ps1 | iex
```

---

## Quick Start Examples

### 1) Interactive initial setup

```bash
proxyset init corp
```

### 2) When you already have a corporate CA file

```bash
proxyset profile save corp \
  --http-proxy http://proxy.corp.local:8080 \
  --no-proxy "localhost,127.0.0.1,::1,.corp.local,10.0.0.0/8" \
  --cert ~/Downloads/corp-root-ca.cer

proxyset on corp
```

### 3) Auto-extract certificates from a corporate MITM proxy

```bash
# Step 1: Inspect and extract untrusted CA chain from an HTTPS endpoint via the proxy
proxyset cert extract --proxy http://proxy.corp.local:8080 --url https://registry.npmjs.org --profile corp

# Step 2: Apply the profile
proxyset on corp --http-proxy http://proxy.corp.local:8080 --no-proxy "localhost,127.0.0.1,.corp.local"
```

### 4) Reuse IT corporate certificates already installed in Windows/macOS

```bash
proxyset cert export-os corp --match "Corp|Zscaler|Netskope|Internal"
proxyset on corp
```

### 5) Switch to an external network (off) & run diagnostics

```bash
proxyset status
proxyset doctor
proxyset off               # Disable proxy and tool settings (keeps OS CA)
proxyset off --purge-certs # Also remove certificates added to the OS root store
proxyset restore baseline  # Restore everything to its pre-proxyset initial state
```

---

## Certificate Bundle Architecture (`extra-ca.pem` vs `ca-bundle.pem`)

Many CLI tools trust **only the specified file** instead of the default system root certificates when variables like `SSL_CERT_FILE` are set. To prevent broken TLS trust, `proxyset` automatically builds certificates in multiple formats.

| File | Contents | Used By |
| --- | --- | --- |
| `extra-ca.pem` | Custom CAs added/extracted by the user only | OS Trust Store, Java `keytool`, `NODE_EXTRA_CA_CERTS` |
| `ca-bundle.pem` | OS default trusted root CAs + `extra-ca.pem` combined | `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `git`, `npm`, `pip`, `~/.curlrc` |
| `cacerts.jks` | Copy of system Java `cacerts` + custom CAs appended | `~/.gradle/gradle.properties` (`javax.net.ssl.trustStore`) |

> **Security Principle**: `proxyset` never disables TLS verification (never uses `NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`, `curl -k`, etc.). Proxy passwords are always masked (`user:****@host:port`) in status and profile output.

---

## Supported Targets Matrix

Select targets as a comma-separated list using `--targets` (default: `all`).

| Target Key | Unix (`proxyset.sh`) | Windows (`proxyset.ps1`) |
| --- | --- | --- |
| `env` | `~/.config/proxyset/env.sh`, `/etc/environment` with `--system` | `env.ps1` + User env vars + `WM_SETTINGCHANGE` |
| `os-proxy` | macOS `networksetup`, Linux GNOME `gsettings` / `apt` | WinINET registry + `InternetSetOption` + (WinHTTP with `--system`) |
| `os-cert` | macOS Keychain, Linux `update-ca-certificates`, etc. | Windows `CurrentUser\Root` / `LocalMachine\Root` |
| `git` | `git config --global` (`http.proxy`, `https.proxy`, `http.sslCAInfo`) | Same |
| `node` | `npm`, `pnpm`, `yarn` + `NODE_EXTRA_CA_CERTS` | Same |
| `python` | `pip`/`pip3` (`global.proxy`, `global.cert`) + `REQUESTS_CA_BUNDLE`/`PIP_CERT`/`UV_NATIVE_TLS` | Same |
| `curl` | `~/.curlrc` marker block (`proxy`, `noproxy`, `cacert`) + `CURL_CA_BUNDLE` | Same (path `/` normalized) |
| `java` | `cacerts.jks`, system `cacerts` with `--java-system-cacerts`, `~/.gradle/gradle.properties` | Same |
| `go` | `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` + optional `GOPROXY`/`GOPRIVATE` | Same |
| `docker` | `~/.docker/config.json` (`proxies.default`), Linux systemd drop-in | `~/.docker/config.json` (`proxies.default`) |
| `wsl` | Import Windows host proxy via `proxyset import-windows` | Auto-sync certificates from Windows → default WSL distro |

---

## Automatic Network Detection (`auto` & `auto-hook`)

You can configure detection rules when saving a profile.

```bash
proxyset profile save corp \
  --http-proxy http://proxy.corp.local:8080 \
  --detect-ssid "CorpWiFi" \
  --detect-reachable \
  --priority 10

# Manual test run
proxyset auto --dry-run
proxyset auto

# Install OS network-change event hook (macOS LaunchAgent / Windows Task Scheduler / Linux systemd user timer)
proxyset auto-hook install
proxyset auto-hook status
```

---

## Command Reference

| Command | Description |
| --- | --- |
| `proxyset init [profile]` | Interactive profile setup wizard |
| `proxyset on [profile] [options]` | Activate a profile (supports inline option overrides) |
| `proxyset off [--purge-certs]` | Deactivate proxy and tool settings (restores originals) |
| `proxyset status` | Show active profile, masked proxy URLs, and certificate expiration dates |
| `proxyset doctor [--url <url>] [--offline]` | Comprehensive diagnostics for proxy reachability, certificates, and live HTTPS checks |
| `proxyset auto` / `auto-hook` | Automatic network-based switching and OS hook management |
| `proxyset profile save\|list\|show\|delete` | Manage saved profiles |
| `proxyset cert extract\|import\|export-os\|rebuild\|list\|uninstall` | Extract, import, export, rebuild, list, and uninstall certificates |
| `proxyset env` / `init-shell` / `uninstall-shell` | Immediate shell environment synchronization setup |
| `proxyset restore [baseline\|<id>]` / `backups` | Restore snapshots and list available backups |
| `proxyset import-windows [profile]` | Import Windows host proxy settings from inside WSL |

---

## License

[MIT](LICENSE)

---

## Support

If you find `proxyset` useful, consider buying me a coffee!

<a href="https://buymeacoffee.com/lungo" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50"></a>
