# proxyset

[English](README.md) | **한국어**

**HTTP proxy, HTTPS proxy, 사내/자체 서명(Self-Signed) CA 인증서**를 **Windows(PowerShell 5.1+ / 7+), macOS, Linux, WSL** 환경에서 별도 바이너리나 런타임 설치 없이 자동 설정·전환·복원하는 스크립트 기반 도구입니다.

---

## 주요 기능

- **크로스 플랫폼 제로 의존성 네이티브 스크립트**
  - Unix (`proxyset.sh`): macOS (`Bash 3.2+`), Linux, WSL 지원
  - Windows (`proxyset.ps1`): Windows PowerShell 5.1 및 PowerShell 7+ 지원 (순수 .NET TLS/X.509 구현, OpenSSL 불필요)
- **원스톱 설정 적용**
  - 셸 환경변수 (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `UV_NATIVE_TLS` 등)
  - OS 시스템 프록시 (Windows WinINET/WinHTTP, macOS `networksetup`, Linux GNOME `gsettings` / `apt`)
  - OS 신뢰 루트 CA 저장소 (Windows Cert Store, macOS Keychain, Linux `update-ca-certificates` / `update-ca-trust`)
  - 개발 도구·런타임 일괄 설정 (`git`, `npm`/`pnpm`/`yarn`, `pip`/`uv`, `curl`, `Java`/`keytool`/`Gradle`, `Go`, `Docker`, `WSL`)
- **사내 MITM / Self-Signed 인증서 3가지 획득 방식**
  1. 로컬 `.pem` / `.crt` / `.cer` / `.der` 파일 또는 디렉터리 가져오기 (`--cert` / `cert import`)
  2. 프록시·HTTPS 연결에서 신뢰되지 않은 CA 체인 자동 추출 (`--extract-from` / `cert extract`) — 프록시 Basic 인증 및 중간 CA 포함
  3. OS 신뢰 저장소(Windows Root Store / macOS Keychain)에서 사내 인증서 필터 추출 (`cert export-os`)
- **안전한 백업 & 깔끔한 원복 (`off` / `restore baseline`)**
  - OFF → ON 전환 시 최초 `baseline` 스냅샷을 1회만 저장해 기존 사용자 설정(`~/.gitconfig`, `~/.curlrc`, `~/.docker/config.json`, OS 프록시 등)을 보존하면서 언제든 원상 복구합니다.
  - 기본 `off`는 빠른 사내/외부망 토글을 위해 OS 루트 CA를 유지하며, `--purge-certs` 또는 `cert uninstall`로 완전 제거할 수 있습니다.
- **네트워크 자동 감지 및 OS 이벤트 후크 (`auto` / `auto-hook`)**
  - Wi-Fi SSID, 기본 게이트웨이, DNS 접미사, 프록시 TCP 연결 가능 여부를 기반으로 프로필을 자동 전환하거나 OFF 합니다.
- **실시간 진단 (`doctor`)**
  - 셸 동기화 상태, 인증서 만료일, 프록시 TCP 도달성, `curl`·`python`·`node`·`git` 등 실제 HTTPS 통신을 한 번에 점검합니다.

---

## 빠른 설치 및 실행

### macOS / Linux / WSL

로컬 설치:

```bash
chmod +x install.sh proxyset.sh
./install.sh
```

원라이너 설치:

```bash
curl -fsSL https://raw.githubusercontent.com/sourjest/proxyset/main/install.sh | bash
```

설치 없이 바로 실행 (대화형 마법사):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sourjest/proxyset/main/proxyset.sh) init
```

### Windows (PowerShell)

로컬 설치:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1
```

원라이너 설치:

```powershell
irm https://raw.githubusercontent.com/sourjest/proxyset/main/install.ps1 | iex
```

---

## 빠른 시작 예시

### 1) 대화형 초기 설정

```bash
proxyset init corp
```

### 2) 사내 CA 파일이 이미 있는 경우

```bash
proxyset profile save corp \
  --http-proxy http://proxy.corp.local:8080 \
  --no-proxy "localhost,127.0.0.1,::1,.corp.local,10.0.0.0/8" \
  --cert ~/Downloads/corp-root-ca.cer

proxyset on corp
```

### 3) 사내 MITM 프록시에서 인증서를 자동 추출하려는 경우

```bash
# 1단계: 프록시를 거쳐 HTTPS 엔드포인트에서 신뢰되지 않은 CA 체인 확인 및 추출
proxyset cert extract --proxy http://proxy.corp.local:8080 --url https://registry.npmjs.org --profile corp

# 2단계: 프로필 적용
proxyset on corp --http-proxy http://proxy.corp.local:8080 --no-proxy "localhost,127.0.0.1,.corp.local"
```

### 4) 이미 Windows/macOS OS에 설치된 IT 사내 인증서 재활용

```bash
proxyset cert export-os corp --match "Corp|Zscaler|Netskope|Internal"
proxyset on corp
```

### 5) 외부망 전환(끄기) 및 진단

```bash
proxyset status
proxyset doctor
proxyset off              # 프록시 및 도구 설정 해제 (OS CA는 유지)
proxyset off --purge-certs # OS 루트 저장소에 등록한 인증서까지 제거
proxyset restore baseline # 적용 직전 초기 상태로 전체 복원
```

---

## 인증서 번들 구조 (`extra-ca.pem` vs `ca-bundle.pem`)

많은 CLI 도구는 `SSL_CERT_FILE` 등을 지정하면 기본 시스템 루트 인증서 대신 **지정된 파일만** 신뢰합니다. `proxyset`은 이 문제를 방지하기 위해 인증서를 두 가지 형태로 자동 빌드합니다.

| 파일 | 구성 내용 | 사용 대상 |
| --- | --- | --- |
| `extra-ca.pem` | 사용자가 추가/추출한 커스텀 CA만 포함 | OS Trust Store, Java `keytool`, `NODE_EXTRA_CA_CERTS` |
| `ca-bundle.pem` | OS 기본 신뢰 루트 CA + `extra-ca.pem` 결합 | `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `git`, `npm`, `pip`, `~/.curlrc` |
| `cacerts.jks` | 시스템 Java `cacerts` 사본 + 커스텀 CA 추가 | `~/.gradle/gradle.properties` (`javax.net.ssl.trustStore`) |

> **보안 원칙**: `proxyset`은 절대 TLS 검증을 끄지 않습니다(`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`, `curl -k` 등 사용 안 함). 상태/프로필 출력 시 프록시 비밀번호는 항상 마스킹(`user:****@host:port`)됩니다.

---

## 지원 대상 매트릭스

`--targets` 옵션(기본값 `all`)으로 적용 대상을 쉼표로 선택할 수 있습니다.

| 타깃 키 | Unix (`proxyset.sh`) | Windows (`proxyset.ps1`) |
| --- | --- | --- |
| `env` | `~/.config/proxyset/env.sh`, `--system` 시 `/etc/environment` | `env.ps1` + User 환경변수 + `WM_SETTINGCHANGE` |
| `os-proxy` | macOS `networksetup`, Linux GNOME `gsettings` / `apt` | WinINET 레지스트리 + `InternetSetOption` + (`--system` 시 WinHTTP) |
| `os-cert` | macOS Keychain, Linux `update-ca-certificates` 등 | Windows `CurrentUser\Root` / `LocalMachine\Root` |
| `git` | `git config --global` (`http.proxy`, `https.proxy`, `http.sslCAInfo`) | 동일 |
| `node` | `npm`, `pnpm`, `yarn` + `NODE_EXTRA_CA_CERTS` | 동일 |
| `python` | `pip`/`pip3` (`global.proxy`, `global.cert`) + `REQUESTS_CA_BUNDLE`/`PIP_CERT`/`UV_NATIVE_TLS` | 동일 |
| `curl` | `~/.curlrc` 마커 블록 (`proxy`, `noproxy`, `cacert`) + `CURL_CA_BUNDLE` | 동일 (경로 `/` 정규화) |
| `java` | `cacerts.jks`, `--java-system-cacerts` 시 시스템 `cacerts`, `~/.gradle/gradle.properties` | 동일 |
| `go` | `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` + 선택적 `GOPROXY`/`GOPRIVATE` | 동일 |
| `docker` | `~/.docker/config.json` (`proxies.default`), Linux systemd drop-in | `~/.docker/config.json` (`proxies.default`) |
| `wsl` | `proxyset import-windows`로 Windows 호스트 프록시 가져오기 | Windows → 기본 WSL 배포판 인증서 자동 동기화 |

---

## 네트워크 자동 감지 (`auto` & `auto-hook`)

프로필 저장 시 감지 조건을 지정할 수 있습니다.

```bash
proxyset profile save corp \
  --http-proxy http://proxy.corp.local:8080 \
  --detect-ssid "CorpWiFi" \
  --detect-reachable \
  --priority 10

# 수동 실행 테스트
proxyset auto --dry-run
proxyset auto

# OS 네트워크 변경 이벤트 후크 등록 (macOS LaunchAgent / Windows 작업 스케줄러 / Linux systemd user timer)
proxyset auto-hook install
proxyset auto-hook status
```

---

## 주요 명령어 요약

| 명령어 | 설명 |
| --- | --- |
| `proxyset init [profile]` | 대화형 프로필 생성 마법사 |
| `proxyset on [profile] [options]` | 프로필 활성화 (인라인 옵션 지정 가능) |
| `proxyset off [--purge-certs]` | 프록시 및 도구 설정 비활성화 (원본 복원) |
| `proxyset status` | 현재 활성 프로필, 마스킹된 프록시, 인증서 만료일 확인 |
| `proxyset doctor [--url <url>] [--offline]` | 프록시 도달성, 인증서, 실제 HTTPS 동작 종합 진단 |
| `proxyset auto` / `auto-hook` | 네트워크 자동 감지 전환 및 OS 후크 관리 |
| `proxyset profile save\|list\|show\|delete` | 프로필 관리 |
| `proxyset cert extract\|import\|export-os\|rebuild\|list\|uninstall` | 인증서 추출·가져오기·빌드·조회·삭제 |
| `proxyset env` / `init-shell` / `uninstall-shell` | 현재 셸 환경변수 즉시 동기화 설정 |
| `proxyset restore [baseline\|<id>]` / `backups` | 스냅샷 복원 및 백업 목록 확인 |
| `proxyset import-windows [profile]` | WSL에서 Windows 호스트 프록시 가져오기 |

---

## 라이선스

[MIT](LICENSE)

---

## 후원

`proxyset`이 도움이 되셨다면 커피 한 잔으로 응원해 주세요!

<a href="https://buymeacoffee.com/lungo" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50"></a>
